//! The rules, applied to one [`Body`] at a time.
//!
//! Every rule reads instructions and nothing else, so each result is a
//! statement about the instructions listed in the report:
//!
//! - `forbid_division`: no integer or floating-point division instruction and no call to a
//!   division routine of the compiler's support library.
//! - `forbid_mnemonics`: none of the listed mnemonics.
//! - `no_branches`: no conditional branch, indirect control flow or variable-time comparison.
//! - `slice_ct_eq`: guarded single-loop comparison.
//! - `require_wipe`: at least the stated number of zeroing stores and wipe
//!   calls, each of which the report lists.
//! - `min_wipe_bytes`: at least the stated number of distinct bytes of one
//!   object (an argument's pointee or the stack frame) proven zero on every
//!   path that returns.
//!
//! The operation-counting wipe rule scans reachable instructions. It knows a
//! register holds zero only from instructions since the last point where
//! control can join from elsewhere, and it does not follow calls. It can tell
//! that a store writes zero. It cannot tell what the store overwrites; the
//! byte floor (`min_wipe_bytes`) can, for the objects it tracks.

mod bytes;
mod fill;
pub(crate) mod flow;
mod riscv;
mod slice;
pub mod timing;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use crate::demangle::{plain_target, spellings};
use crate::model::{Arch, Body, Format, Insn, Mode};
use crate::policy::SymbolRule;

/// Structured byte-interval coverage produced by `min_wipe_bytes` and
/// `required_zero_ranges`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WipeCoverage {
    /// Target object evaluated (`"arg0"`..`"arg5"`, `"stack"`, or `"any"`).
    pub target: String,
    /// Distinct bytes of `target` proven zero at the weakest reachable exit.
    pub proven_bytes: u64,
    /// Byte floor requested by `min_wipe_bytes`, when configured.
    pub floor_bytes: Option<u32>,
    /// Sorted, disjoint half-open byte intervals `[lo, hi)` proven zero at the
    /// weakest exit (or across all exits for `required_zero_ranges`).
    pub zero_intervals: Vec<(i64, i64)>,
    /// Requested half-open intervals `[lo, hi)` checked against `zero_intervals`.
    pub required_intervals: Vec<(i64, i64)>,
    /// Half-open intervals `[lo, hi)` not established as zero.
    pub missing_intervals: Vec<(i64, i64)>,
    /// Location and text of the weakest return or tail-call exit, when reachable.
    pub weakest_exit: Option<String>,
    /// Last relevant non-zero store, clobbering call, or stack-pointer repoint
    /// on a path reaching the weakest exit, when observed.
    pub last_clobber: Option<String>,
    /// Compact ASCII byte-coverage diagram lines shown when `--explain-wipe` is
    /// passed.
    pub ascii_map: Vec<String>,
}

/// The result of one rule on one symbol.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Check {
    /// The policy key of the rule.
    pub rule: &'static str,
    /// Whether the rule held.
    pub passed: bool,
    /// One line saying what was counted.
    pub summary: String,
    /// The instructions the result rests on, one per line.
    pub observed: Vec<String>,
    /// Structured byte-interval wipe coverage, present on `min_wipe_bytes` and
    /// `required_zero_ranges` checks.
    pub wipe_coverage: Option<WipeCoverage>,
}

/// One instruction that breaks a rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finding {
    /// The symbol, as shown in the report.
    pub symbol: String,
    /// The policy key of the rule.
    pub rule: &'static str,
    /// Where the instruction is: an address, or a file and line.
    pub at: String,
    /// The instruction, mnemonic then operands.
    pub instruction: String,
    /// What is wrong with it.
    pub detail: String,
    /// Source file path from `.file`/`.loc` or `llvm-objdump --line-numbers`,
    /// when debug line information was available.
    pub source_file: Option<String>,
    /// 1-based source line number, when debug line information was available.
    pub source_line: Option<u32>,
}

/// Everything the rules of one policy entry say about one body.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Outcome {
    /// One result per rule the entry turns on.
    pub checks: Vec<Check>,
    /// A bounded data-flow check exhausted its analysis budget.
    pub incomplete: bool,
    /// Every instruction that breaks a rule.
    pub findings: Vec<Finding>,
}

const X86_DIVISION: &[&str] = &[
    "div", "divb", "divw", "divl", "divq", "idiv", "idivb", "idivw", "idivl", "idivq",
];

const AARCH64_DIVISION: &[&str] = &["udiv", "sdiv", "udivr", "sdivr"];

/// Integer division and remainder routines of compiler support libraries.
const DIVISION_ROUTINES: &[&str] = &[
    "__udivti3",
    "__divti3",
    "__umodti3",
    "__modti3",
    "__udivmodti4",
    "__divmodti4",
    "__udivdi3",
    "__divdi3",
    "__umoddi3",
    "__moddi3",
    "__udivmoddi4",
    "__divmoddi4",
    "__udivsi3",
    "__divsi3",
    "__umodsi3",
    "__modsi3",
    "__udivmodsi4",
    "__divmodsi4",
    "__aeabi_uidiv",
    "__aeabi_idiv",
    "__aeabi_uidivmod",
    "__aeabi_idivmod",
    "__aeabi_uldivmod",
    "__aeabi_ldivmod",
    // Integers of any width, `_BitInt(N)` in C.
    "__udivei4",
    "__divei4",
    "__umodei4",
    "__modei4",
    "__divmodbitint4",
];

/// What compilers call to divide floating-point numbers on a target that has no
/// instruction for it, and for the remainder of two of them.
const FLOAT_DIVISION_ROUTINES: &[&str] = &[
    "__divhf3",
    "__divsf3",
    "__divdf3",
    "__divxf3",
    "__divtf3",
    "__divhc3",
    "__divsc3",
    "__divdc3",
    "__divxc3",
    "__divtc3",
    "__aeabi_fdiv",
    "__aeabi_ddiv",
    "fmod",
    "fmodf",
    "fmodl",
    "fmodf16",
    "fmodf128",
];

/// How an instruction can make control flow depend on data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BranchKind {
    /// A branch taken or not depending on flags or a register.
    Conditional,
    /// A jump to an address held in a register or in memory.
    IndirectJump,
    /// A call to an address held in a register or non-GOT memory slot.
    IndirectCall,
    /// A repeated string instruction that stops early depending on the data
    /// it reads (`repe cmpsb`, `repne scasb`).
    ConditionalRepeat,
}

/// The spelling the rules use for a mnemonic that an assembler file may spell
/// in another way. GCC writes `beq` where LLVM writes `b.eq`, and x86 takes a
/// hint after a branch (`jne,pt`).
pub(crate) fn canonical(arch: Arch, mnemonic: String) -> String {
    const CONDITIONS: &[&str] = &[
        "eq", "ne", "cs", "hs", "cc", "lo", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt", "gt",
        "le", "al", "nv",
    ];
    match arch {
        Arch::Aarch64 => match mnemonic.strip_prefix('b') {
            Some(condition) if CONDITIONS.contains(&condition) => format!("b.{condition}"),
            _ => mnemonic,
        },
        Arch::X86_64 => [",pt", ",pn"]
            .iter()
            .find_map(|hint| mnemonic.strip_suffix(hint))
            .map_or_else(|| mnemonic.clone(), str::to_owned),
        Arch::Riscv64 => mnemonic,
    }
}

/// The last word of a mnemonic, which is the instruction itself when a
/// prefix such as `rep` or `lock` was joined in front of it.
pub(crate) fn base_mnemonic(mnemonic: &str) -> &str {
    mnemonic.rsplit(' ').next().unwrap_or(mnemonic)
}

fn x86_repeat(mnemonic: &str) -> bool {
    mnemonic
        .split_whitespace()
        .any(|word| word.starts_with("rep"))
}

fn conditional_repeat(mnemonic: &str) -> bool {
    mnemonic
        .split_whitespace()
        .any(|word| matches!(word, "repe" | "repz" | "repne" | "repnz"))
        || (x86_repeat(mnemonic) && x86_stem(base_mnemonic(mnemonic), &["cmps", "scas"]).is_some())
}

fn bit_test(m: &str) -> bool {
    x86_stem(m, &["bt", "btc", "bts", "btr"]).is_some()
}

// Exact mnemonic sets only. Timing membership supplies known spellings,
// never an exemption from the independent operand and address checks.
pub(crate) fn known_x86(m: &str) -> bool {
    timing::opcodes(crate::policy::TimingProfile::IntelDoit)
        .binary_search(&m)
        .is_ok()
        || X86_DIVISION.contains(&m)
        || X86_NON_WRITERS.contains(&m)
        || X86_VECTOR_MOVES.contains(&m)
        || bit_test(m)
        || x86_stem(
            m,
            &[
                "movs", "cmps", "scas", "lods", "ins", "outs", "stos", "idiv", "div", "lea", "ret",
                "call", "jmp", "loop", "loope", "loopne", "loopz", "loopnz", "xadd", "cmpxchg",
            ],
        )
        .is_some()
        || matches!(
            m,
            "fnop"
                | "endbr32"
                | "std"
                | "ud0"
                | "ud1"
                | "ud2a"
                | "leave"
                | "leaveq"
                | "pushf"
                | "pushfq"
                | "popf"
                | "popfq"
                | "clwb"
                | "prefetch"
                | "prefetchwt1"
                | "prefetchit0"
                | "prefetchit1"
                | "movsd"
                | "cmpsd"
                | "movss"
                | "vmovsd"
                | "vmovss"
                | "jo"
                | "jno"
                | "jb"
                | "jc"
                | "jnae"
                | "jnb"
                | "jnc"
                | "jae"
                | "je"
                | "jz"
                | "jne"
                | "jnz"
                | "jbe"
                | "jna"
                | "ja"
                | "jnbe"
                | "js"
                | "jns"
                | "jp"
                | "jpe"
                | "jnp"
                | "jpo"
                | "jl"
                | "jnge"
                | "jge"
                | "jnl"
                | "jle"
                | "jng"
                | "jg"
                | "jnle"
                | "jcxz"
                | "jecxz"
                | "jrcxz"
        )
}

/// Whether an x86-64 `*...` indirect target goes through a verified linker GOT
/// slot rather than a register, jump table, or mutable memory pointer.
fn is_fixed_got_slot(insn: &Insn) -> bool {
    insn.operands.contains("(%rip)") && insn.slot_symbol.is_some()
}

/// Whether a jump or a call through a register goes to an address that the
/// instructions before it put together, such as the `jalr` of a RISC-V call.
fn has_fixed_target(insn: &Insn) -> bool {
    insn.target_symbol.is_some() || insn.target_local.is_some()
}

/// Classifies `insn` as a conditional branch, indirect jump, indirect call, or
/// neither.
///
/// A jump or call through a verified linker GOT slot (`*sym@GOTPCREL(%rip)` or
/// a resolved dynamic-relocation slot) goes to one fixed symbol whatever the
/// data is, so it is not classified as data-dependent indirect control flow.
/// Neither is a jump or call through a register to an address that the
/// instructions before it put together, such as `auipc` and `jalr`.
#[must_use]
pub fn branch_kind(arch: Arch, insn: &Insn) -> Option<BranchKind> {
    let mnemonic = base_mnemonic(&insn.mnemonic);
    match arch {
        Arch::X86_64 => {
            if conditional_repeat(&insn.mnemonic) {
                Some(BranchKind::ConditionalRepeat)
            } else if mnemonic.starts_with("jmp") || mnemonic.starts_with("ljmp") {
                let through_register_or_table =
                    insn.operands.starts_with('*') && !is_fixed_got_slot(insn);
                through_register_or_table.then_some(BranchKind::IndirectJump)
            } else if mnemonic.starts_with("call") || mnemonic.starts_with("lcall") {
                let through_register_or_slot =
                    insn.operands.starts_with('*') && !is_fixed_got_slot(insn);
                through_register_or_slot.then_some(BranchKind::IndirectCall)
            // A transaction that `xbegin` starts goes on at its operand when the
            // processor gives it up.
            } else if mnemonic.starts_with('j')
                || mnemonic.starts_with("loop")
                || mnemonic == "xbegin"
            {
                Some(BranchKind::Conditional)
            } else {
                None
            }
        }
        Arch::Riscv64 => riscv::branch(insn),
        Arch::Aarch64 => {
            // Every mnemonic that starts with `cb` is a compare-and-branch.
            if mnemonic.starts_with("b.")
                || mnemonic.starts_with("bc.")
                || mnemonic.starts_with("cb")
                || matches!(mnemonic, "tbz" | "tbnz")
            {
                Some(BranchKind::Conditional)
            } else if has_fixed_target(insn) {
                None
            } else if matches!(mnemonic, "br" | "braa" | "brab" | "braaz" | "brabz") {
                Some(BranchKind::IndirectJump)
            } else if matches!(mnemonic, "blr" | "blraa" | "blrab" | "blraaz" | "blrabz") {
                Some(BranchKind::IndirectCall)
            } else {
                None
            }
        }
    }
}

/// Whether an instruction with this mnemonic names a code address to go to:
/// a branch, a jump or a call.
#[must_use]
pub fn takes_code_target(arch: Arch, mnemonic: &str) -> bool {
    let base = mnemonic.rsplit(' ').next().unwrap_or(mnemonic);
    match arch {
        Arch::X86_64 => {
            base.starts_with('j')
                || base.starts_with("call")
                || base.starts_with("loop")
                || base == "xbegin"
        }
        Arch::Riscv64 => {
            riscv::conditional(base)
                || matches!(base, "j" | "jal" | "c.j" | "call" | "tail" | "jump")
        }
        Arch::Aarch64 => {
            matches!(base, "b" | "bl" | "tbz" | "tbnz")
                || base.starts_with("b.")
                || base.starts_with("bc.")
                || base.starts_with("cb")
        }
    }
}

/// Whether `insn` transfers control to another function and comes back.
pub(crate) fn is_call(arch: Arch, insn: &Insn) -> bool {
    let mnemonic = base_mnemonic(&insn.mnemonic);
    match arch {
        Arch::X86_64 => mnemonic.starts_with("call"),
        Arch::Riscv64 => riscv::call(insn),
        Arch::Aarch64 => matches!(
            mnemonic,
            "bl" | "blr" | "blraa" | "blrab" | "blraaz" | "blrabz"
        ),
    }
}

/// Whether `insn` is an unconditional jump (which is a tail call when it
/// leaves the body).
pub(crate) fn is_jump(arch: Arch, insn: &Insn) -> bool {
    let mnemonic = base_mnemonic(&insn.mnemonic);
    match arch {
        Arch::X86_64 => mnemonic.starts_with("jmp"),
        Arch::Riscv64 => riscv::jump(insn),
        Arch::Aarch64 => matches!(mnemonic, "b" | "br" | "braa" | "brab" | "braaz" | "brabz"),
    }
}

/// Why `rule` cannot be checked in `mode` at all, if it cannot.
#[must_use]
pub fn unsupported_in_mode(rule: &SymbolRule, mode: Mode) -> Option<String> {
    (mode == Mode::Linked && rule.min_barriers > 0).then(|| {
        format!(
            "`{}`: `min_barriers` counts inline-assembly markers, which a linked artifact does not keep; scope this entry with mode = \"asm\"",
            rule.selector
        )
    })
}

/// Why `rule` cannot be checked in `mode` on `arch`, if it cannot.
#[must_use]
pub fn unsupported_in_run(rule: &SymbolRule, mode: Mode, arch: Arch) -> Option<String> {
    if let Some(problem) = unsupported_in_mode(rule, mode) {
        return Some(problem);
    }
    if arch == Arch::Riscv64 && (rule.slice_ct_eq || rule.min_memset_bytes > 0) {
        return Some("slice_ct_eq and min_memset_bytes are not modeled on riscv64".to_owned());
    }
    if let Some(profile) = rule.timing_profile
        && profile.arch() != Some(arch)
    {
        return Some(format!(
            "`{}`: `timing_profile = \"{profile}\"` does not match run architecture `{arch}` (scope this entry with the matching `arch` or choose the profile for `{arch}`)",
            rule.selector
        ));
    }
    None
}

/// Applies every rule `rule` turns on to `body`. `shown` is the symbol name
/// to use in findings. This isolated check has no verified callees. Use
/// the inspection APIs for policies that delegate wipes.
#[must_use]
pub fn check(arch: Arch, format: Format, body: &Body, rule: &SymbolRule, shown: &str) -> Outcome {
    check_with_helpers(arch, format, body, rule, shown, &BTreeSet::new())
}

pub(crate) fn check_with_helpers(
    arch: Arch,
    format: Format,
    body: &Body,
    rule: &SymbolRule,
    shown: &str,
    verified: &BTreeSet<&str>,
) -> Outcome {
    let mut outcome = Outcome::default();
    if rule.forbid_division || rule.no_float_div {
        division(
            arch,
            format,
            body,
            shown,
            rule.forbid_division,
            &mut outcome,
        );
    }
    if !rule.forbid_mnemonics.is_empty() {
        mnemonics(arch, body, rule, shown, &mut outcome);
    }
    if rule.no_branches {
        branches(arch, body, rule, shown, &mut outcome);
    }
    if rule.no_branches || rule.slice_ct_eq {
        compare_helpers(arch, format, body, shown, &mut outcome);
    }
    if rule.slice_ct_eq {
        slice::check(arch, body, shown, &mut outcome);
    }
    if rule.fixed_addresses {
        let start = body
            .insns
            .first()
            .map_or_else(String::new, |i| i.at.clone());
        bytes::check_fixed_addresses(arch, format, body, rule, shown, &start, &mut outcome);
    }
    if let Some(profile) = rule.timing_profile {
        timing::check(profile, body, shown, &mut outcome);
    }
    if rule.require_wipe {
        wipe(arch, format, body, rule, shown, verified, &mut outcome);
    }
    outcome
}

fn finding(shown: &str, rule: &'static str, insn: &Insn, detail: impl Into<String>) -> Finding {
    Finding {
        symbol: shown.to_owned(),
        rule,
        at: insn.at.clone(),
        instruction: insn.text(),
        detail: detail.into(),
        source_file: insn.source_file.clone(),
        source_line: insn.source_line,
    }
}

fn body_source(body: &Body) -> (Option<String>, Option<u32>) {
    body.insns
        .iter()
        .find_map(|insn| {
            insn.source_file
                .as_ref()
                .map(|file| (Some(file.clone()), insn.source_line))
        })
        .unwrap_or((None, None))
}

fn division_routine(
    routines: &[&'static str],
    format: Format,
    insn: &Insn,
) -> Option<&'static str> {
    let named = [insn.target_symbol.as_deref(), insn.slot_symbol.as_deref()];
    for raw in named.into_iter().flatten() {
        let plain = plain_target(raw);
        let plain = match format {
            Format::MachO => plain.strip_prefix('_').unwrap_or(plain),
            Format::Elf => plain,
        };
        if let Some(found) = routines.iter().find(|name| **name == plain) {
            return Some(found);
        }
    }
    // The operands of assembly are in lower case, and `shown` has them as written.
    let written = insn.shown.len().checked_sub(insn.operands.len());
    let written = written
        .and_then(|at| insn.shown.get(at..))
        .filter(|written| written.eq_ignore_ascii_case(&insn.operands))
        .unwrap_or(&insn.operands);
    written
        .split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '.')))
        .find_map(|token| {
            let token = match format {
                Format::MachO => token.strip_prefix('_').unwrap_or(token),
                Format::Elf => token,
            };
            routines.iter().copied().find(|name| *name == token)
        })
}

/// Comparison routines that return early at the first difference, including
/// the C library's tuned variants (`__memcmp_avx2_movbe`, `__strcmp_sse42`).
fn is_vt_compare_helper(leaf: &str) -> bool {
    let bare = leaf.strip_prefix('_').unwrap_or(leaf);
    matches!(
        leaf,
        "memcmp" | "bcmp" | "__memcmpeq" | "wmemcmp" | "strcmp" | "strncmp"
    ) || matches!(
        bare,
        "memcmp" | "bcmp" | "__memcmpeq" | "wmemcmp" | "strcmp" | "strncmp"
    ) || ["__memcmp_", "__strcmp_", "__strncmp_"]
        .iter()
        .any(|prefix| leaf.starts_with(prefix) || bare.starts_with(prefix))
}

fn compare_helpers(arch: Arch, format: Format, body: &Body, shown: &str, outcome: &mut Outcome) {
    let before = outcome.findings.len();
    for insn in &body.insns {
        if !is_call(arch, insn) && !is_jump(arch, insn) {
            continue;
        }
        let mut names = insn.target_symbol.iter().chain(&insn.slot_symbol);
        if let Some(raw) = names.find(|raw| {
            spellings(plain_target(raw), format).iter().any(|name| {
                let leaf = name.rsplit("::").next().unwrap_or(name);
                is_vt_compare_helper(leaf)
            })
        }) {
            outcome.findings.push(finding(
                shown,
                "forbid_vt_compare",
                insn,
                format!("variable-time comparison helper `{raw}`"),
            ));
        }
    }
    let found = outcome.findings.len().saturating_sub(before);
    outcome.checks.push(Check {
        rule: "forbid_vt_compare",
        passed: found == 0,
        summary: format!("{found} variable-time comparison calls or tail calls"),
        observed: Vec::new(),
        wipe_coverage: None,
    });
}

fn division(
    arch: Arch,
    format: Format,
    body: &Body,
    shown: &str,
    integer: bool,
    outcome: &mut Outcome,
) {
    let rule = if integer {
        "forbid_division"
    } else {
        "no_float_div"
    };
    let before = outcome.findings.len();
    for insn in &body.insns {
        let op = base_mnemonic(&insn.mnemonic);
        let (float, hardware) = match arch {
            Arch::X86_64 => (
                matches!(op, "divss" | "divsd" | "divps" | "divpd")
                    || op.starts_with("vdiv")
                    // x87: fdiv, fdivp, fdivr, fdivrp, fidiv, fidivr and their size
                    // suffixes, and the remainder in fprem and fprem1.
                    || op.starts_with("fdiv")
                    || op.starts_with("fidiv")
                    || op.starts_with("fprem"),
                X86_DIVISION.contains(&op),
            ),
            Arch::Riscv64 => (riscv::float_division(op), riscv::integer_division(op)),
            // `fdivr` is the SVE reversed form.
            Arch::Aarch64 => (
                matches!(op, "fdiv" | "fdivr") || op.starts_with("fdiv."),
                AARCH64_DIVISION.contains(&op),
            ),
        };
        if float {
            outcome.findings.push(finding(
                shown,
                rule,
                insn,
                "floating-point division instruction",
            ));
        } else if let Some(routine) = division_routine(FLOAT_DIVISION_ROUTINES, format, insn) {
            outcome.findings.push(finding(
                shown,
                rule,
                insn,
                format!("reference to the floating-point division routine `{routine}`"),
            ));
        } else if integer && hardware {
            outcome
                .findings
                .push(finding(shown, rule, insn, "integer division instruction"));
        } else if integer && let Some(routine) = division_routine(DIVISION_ROUTINES, format, insn) {
            outcome.findings.push(finding(
                shown,
                rule,
                insn,
                format!("reference to the division routine `{routine}`"),
            ));
        }
    }
    let found = outcome.findings.len().saturating_sub(before);
    outcome.checks.push(Check {
        rule,
        passed: found == 0,
        summary: format!(
            "{found} division instructions or division-routine calls in {} instructions",
            body.insns.len()
        ),
        observed: Vec::new(),
        wipe_coverage: None,
    });
}

fn mnemonics(arch: Arch, body: &Body, rule: &SymbolRule, shown: &str, outcome: &mut Outcome) {
    let before = outcome.findings.len();
    let listed = rule.forbid_mnemonics.iter();
    let forbidden: Vec<String> = listed.map(|m| canonical(arch, m.clone())).collect();
    for insn in &body.insns {
        let listed = forbidden.iter().any(|m| {
            let mut pattern = m.split_whitespace();
            pattern.next_back() == Some(base_mnemonic(&insn.mnemonic))
                && pattern.all(|prefix| insn.mnemonic.split_whitespace().any(|p| p == prefix))
        });
        if listed {
            outcome.findings.push(finding(
                shown,
                "forbid_mnemonics",
                insn,
                "mnemonic listed in forbid_mnemonics",
            ));
        }
    }
    let found = outcome.findings.len().saturating_sub(before);
    outcome.checks.push(Check {
        rule: "forbid_mnemonics",
        passed: found == 0,
        summary: format!(
            "{found} uses of [{}] in {} instructions",
            rule.forbid_mnemonics.join(", "),
            body.insns.len()
        ),
        observed: Vec::new(),
        wipe_coverage: None,
    });
}

fn branches(arch: Arch, body: &Body, rule: &SymbolRule, shown: &str, outcome: &mut Outcome) {
    let before = outcome.findings.len();
    let mut back_edges = Vec::new();
    for (idx, insn) in body.insns.iter().enumerate() {
        match branch_kind(arch, insn) {
            Some(BranchKind::Conditional) => {
                let backward = insn.target_local.is_some_and(|target| target < idx);
                if rule.allow_loop_back_edges && backward {
                    back_edges.push(format!("loop back-edge at {}: {}", insn.at, insn.text()));
                } else {
                    outcome.findings.push(finding(
                        shown,
                        "no_branches",
                        insn,
                        "conditional branch",
                    ));
                }
            }
            Some(BranchKind::IndirectJump) => {
                outcome
                    .findings
                    .push(finding(shown, "no_branches", insn, "indirect jump"));
            }
            Some(BranchKind::IndirectCall) => {
                outcome
                    .findings
                    .push(finding(shown, "no_branches", insn, "indirect call"));
            }
            Some(BranchKind::ConditionalRepeat) => {
                outcome.findings.push(finding(
                    shown,
                    "no_branches",
                    insn,
                    "repeat that stops early depending on data",
                ));
            }
            None => {}
        }
    }
    let found = outcome.findings.len().saturating_sub(before);
    let mut summary = format!(
        "{found} conditional branches or indirect jumps in {} instructions",
        body.insns.len()
    );
    if rule.allow_loop_back_edges {
        let _ = write!(summary, "; {} loop back-edges accepted", back_edges.len());
    }
    outcome.checks.push(Check {
        rule: "no_branches",
        passed: found == 0,
        summary,
        observed: back_edges,
        wipe_coverage: None,
    });
}

/// What one pass over a body found for the wipe rule.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct WipeScan {
    /// Stores of zero to memory.
    zero_stores: Vec<String>,
    /// Calls counted as wipes.
    wipe_calls: Vec<String>,
    /// Things seen and not counted, with the reason.
    notes: Vec<String>,
    max_fill: u64,
    loop_wipe: bool,
    loop_call: bool,
}

struct WipeContext<'a> {
    arch: Arch,
    format: Format,
    body: &'a Body,
    rule: &'a SymbolRule,
    flow: flow::Flow,
    verified: &'a BTreeSet<&'a str>,
}

impl WipeScan {
    fn record_store(&mut self, ctx: &WipeContext<'_>, i: usize, line: String) {
        self.loop_wipe |= ctx.flow.cyclic.contains(&i);
        self.zero_stores.push(line);
        if ctx.rule.min_memset_bytes > 0
            && let Some(bytes) = fill::store(ctx.arch, ctx.body, i)
        {
            self.max_fill = self.max_fill.max(bytes);
        }
    }
}

fn wipe(
    arch: Arch,
    format: Format,
    body: &Body,
    rule: &SymbolRule,
    shown: &str,
    verified: &BTreeSet<&str>,
    outcome: &mut Outcome,
) {
    let ctx = WipeContext {
        arch,
        format,
        body,
        rule,
        verified,
        flow: flow::Flow::new(
            arch,
            body,
            rule.require_wipe_in_loop || rule.require_call_in_loop.is_some(),
        ),
    };
    let mut scan = match arch {
        Arch::X86_64 => scan_x86_64(&ctx),
        Arch::Aarch64 => scan_aarch64(&ctx),
        Arch::Riscv64 => riscv::scan(&ctx),
    };
    let dead = body.insns.len().saturating_sub(ctx.flow.reachable.len());
    if dead > 0 {
        scan.notes
            .push(format!("not counted: {dead} unreachable instructions"));
    }
    let ops = scan.zero_stores.len().saturating_add(scan.wipe_calls.len());
    let floor = usize::try_from(rule.min_wipe_ops).unwrap_or(usize::MAX);
    let barrier_floor = usize::try_from(rule.min_barriers).unwrap_or(usize::MAX);
    let ops_ok = ops >= floor;
    let barriers_ok = body.barriers >= barrier_floor;
    let mut summary = format!(
        "{} zeroing stores and {} wipe calls observed; the floor is {floor}",
        scan.zero_stores.len(),
        scan.wipe_calls.len()
    );
    if rule.min_barriers > 0 {
        let _ = write!(
            summary,
            "; {} inline-assembly barriers observed, the floor is {barrier_floor}",
            body.barriers
        );
    }
    let start = body
        .insns
        .first()
        .map_or_else(String::new, |i| i.at.clone());
    let (source_file, source_line) = body_source(body);
    if !ops_ok {
        outcome.findings.push(Finding {
            symbol: shown.to_owned(),
            rule: "require_wipe",
            at: start.clone(),
            instruction: format!("(whole body, {} instructions)", body.insns.len()),
            detail: format!(
                "{} zeroing stores and {} wipe calls observed, below the floor of {floor}",
                scan.zero_stores.len(),
                scan.wipe_calls.len()
            ),
            source_file: source_file.clone(),
            source_line,
        });
    }
    if !barriers_ok {
        outcome.findings.push(Finding {
            symbol: shown.to_owned(),
            rule: "require_wipe",
            at: start.clone(),
            instruction: format!("(whole body, {} instructions)", body.insns.len()),
            detail: format!(
                "{} inline-assembly barriers observed, below the floor of {barrier_floor}",
                body.barriers
            ),
            source_file: source_file.clone(),
            source_line,
        });
    }
    let mut observed = std::mem::take(&mut scan.zero_stores);
    observed.append(&mut scan.wipe_calls);
    observed.append(&mut scan.notes);
    outcome.checks.push(Check {
        rule: "require_wipe",
        passed: ops_ok && barriers_ok,
        summary,
        observed,
        wipe_coverage: None,
    });

    wipe_details(body, rule, shown, &start, &scan, outcome);
    if rule.min_wipe_bytes > 0 || !rule.required_zero_ranges.is_empty() {
        bytes::check(arch, format, body, rule, shown, &start, outcome);
    }
}

fn wipe_details(
    body: &Body,
    rule: &SymbolRule,
    shown: &str,
    start: &str,
    scan: &WipeScan,
    outcome: &mut Outcome,
) {
    let (source_file, source_line) = body_source(body);
    let mut detail = |name: &'static str, passed: bool, message: String| {
        if !passed {
            outcome.findings.push(Finding {
                symbol: shown.to_owned(),
                rule: name,
                at: start.to_owned(),
                instruction: format!("(whole body, {} instructions)", body.insns.len()),
                detail: message.clone(),
                source_file: source_file.clone(),
                source_line,
            });
        }
        outcome.checks.push(Check {
            rule: name,
            passed,
            summary: message,
            observed: Vec::new(),
            wipe_coverage: None,
        });
    };
    if rule.min_memset_bytes > 0 {
        detail(
            "min_memset_bytes",
            scan.max_fill >= u64::from(rule.min_memset_bytes),
            format!(
                "largest proven zero fill is {} bytes, floor {}",
                scan.max_fill, rule.min_memset_bytes
            ),
        );
    }
    if rule.require_wipe_in_loop {
        detail(
            "require_wipe_in_loop",
            scan.loop_wipe,
            format!("counted wipe on a reachable cycle: {}", scan.loop_wipe),
        );
    }
    if let Some(helper) = &rule.require_call_in_loop {
        detail(
            "require_call_in_loop",
            scan.loop_call,
            format!(
                "counted call to `{helper}` on a reachable cycle: {}",
                scan.loop_call
            ),
        );
    }
}

/// What a call does for the wipe rule.
enum CallKind {
    /// `memset` or a routine with the same arguments: a wipe when the fill
    /// value is zero.
    Memset,
    /// A routine that always writes zeros.
    Zeroing(&'static str),
    /// A function the policy lists in `wipe_calls`.
    Listed,
    /// Anything else.
    Other,
}

fn call_kind(format: Format, rule: &SymbolRule, raw: &str) -> CallKind {
    let names = spellings(plain_target(raw), format);
    let has = |wanted: &str| names.iter().any(|name| name == wanted);
    if has("memset")
        || has("explicit_memset")
        || has("memset_explicit")
        || has("compiler_builtins::mem::memset")
    {
        return CallKind::Memset;
    }
    for zeroing in ["bzero", "__bzero", "explicit_bzero"] {
        if has(zeroing) {
            return CallKind::Zeroing(zeroing);
        }
    }
    if rule
        .wipe_calls
        .iter()
        .chain(&rule.require_call_in_loop)
        .any(|listed| has(listed))
    {
        return CallKind::Listed;
    }
    CallKind::Other
}

/// Records a call for the wipe rule. `fill_is_zero` says whether the
/// register that carries `memset`'s fill value is known to hold zero.
fn record_call(
    ctx: &WipeContext<'_>,
    i: usize,
    insn: &Insn,
    callee: &str,
    fill_is_zero: bool,
    scan: &mut WipeScan,
) {
    let format = ctx.format;
    let rule = ctx.rule;
    let before = scan.wipe_calls.len();
    let line = |why: &str| {
        format!(
            "wipe call at {}: {} -> {} ({why})",
            insn.at,
            insn.text(),
            crate::demangle::display(plain_target(callee), format)
        )
    };
    match call_kind(format, rule, callee) {
        CallKind::Memset if fill_is_zero => {
            let bytes = fill::memset(ctx.arch, ctx.body, i);
            if bytes == Some(0) {
                scan.notes
                    .push(format!("not counted: zero-length memset at {}", insn.at));
                return;
            }
            let mut evidence = line("memset with a zero fill value");
            if let Some(bytes) = bytes {
                scan.max_fill = scan.max_fill.max(bytes);
                let _ = write!(evidence, ", {bytes} bytes");
            }
            scan.wipe_calls.push(evidence);
        }
        CallKind::Memset => scan.notes.push(format!(
            "not counted: call to memset at {}: the fill value is not shown to be zero",
            insn.at
        )),
        CallKind::Zeroing(name) => scan.wipe_calls.push(line(&format!("{name} writes zeros"))),
        CallKind::Listed if ctx.verified.contains(plain_target(callee)) => {
            scan.wipe_calls.push(line("listed in wipe_calls"));
        }
        CallKind::Listed => scan.notes.push(format!(
            "not counted: unverified wipe helper `{callee}` at {}",
            insn.at
        )),
        CallKind::Other => {}
    }
    if scan.wipe_calls.len() > before && ctx.flow.cyclic.contains(&i) {
        scan.loop_wipe = true;
        if let Some(helper) = &rule.require_call_in_loop {
            scan.loop_call |= spellings(plain_target(callee), format).contains(helper);
        }
    }
}

pub(crate) fn split_operands(operands: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut depth = 0_u32;
    let mut start = 0_usize;
    for (idx, ch) in operands.char_indices() {
        match ch {
            '(' | '[' | '{' => depth = depth.saturating_add(1),
            ')' | ']' | '}' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                out.push(operands.get(start..idx).unwrap_or("").trim());
                start = idx.saturating_add(1);
            }
            _ => {}
        }
    }
    let tail = operands.get(start..).unwrap_or("").trim();
    if !tail.is_empty() {
        out.push(tail);
    }
    out
}

/// Whether `text` (after its `$` or `#` marker) is the number zero.
fn is_zero_number(text: &str) -> bool {
    let digits = text
        .strip_prefix("0x")
        .or_else(|| text.strip_prefix("0X"))
        .unwrap_or(text);
    !digits.is_empty() && digits.bytes().all(|b| b == b'0')
}

// ---------------------------------------------------------------- x86-64

const X86_GPR_GROUPS: &[&[&str]] = &[
    &["%rax", "%eax", "%ax", "%al", "%ah"],
    &["%rbx", "%ebx", "%bx", "%bl", "%bh"],
    &["%rcx", "%ecx", "%cx", "%cl", "%ch"],
    &["%rdx", "%edx", "%dx", "%dl", "%dh"],
    &["%rsi", "%esi", "%si", "%sil"],
    &["%rdi", "%edi", "%di", "%dil"],
    &["%rbp", "%ebp", "%bp", "%bpl"],
    &["%rsp", "%esp", "%sp", "%spl"],
    &["%r8", "%r8d", "%r8w", "%r8b"],
    &["%r9", "%r9d", "%r9w", "%r9b"],
    &["%r10", "%r10d", "%r10w", "%r10b"],
    &["%r11", "%r11d", "%r11w", "%r11b"],
    &["%r12", "%r12d", "%r12w", "%r12b"],
    &["%r13", "%r13d", "%r13w", "%r13b"],
    &["%r14", "%r14d", "%r14w", "%r14b"],
    &["%r15", "%r15d", "%r15w", "%r15b"],
];

const X86_CALLER_SAVED: &[&str] = &[
    "%rax", "%rcx", "%rdx", "%rsi", "%rdi", "%r8", "%r9", "%r10", "%r11",
];

/// Instructions that write registers their operands do not name. After one
/// of them nothing is assumed about any register.
const X86_IMPLICIT_WRITERS: &[&str] = &[
    "mul",
    "div",
    "idiv",
    "cltd",
    "cqto",
    "cwtd",
    "cbtw",
    "cwtl",
    "cltq",
    "cdq",
    "cqo",
    "cdqe",
    "cwde",
    "cbw",
    "cwd",
    "cpuid",
    "rdtsc",
    "rdtscp",
    "syscall",
    "sysenter",
    "xgetbv",
    "cmpxchg",
    "cmpxchg8b",
    "cmpxchg16b",
    "xadd",
    "xchg",
    "movs",
    "lods",
    "scas",
    "cmps",
    "mulx",
    "enter",
    "leave",
    "rdrand",
    "rdseed",
    "pcmpestri",
    "pcmpistri",
    "pcmpestrm",
    "pcmpistrm",
    "popf",
    "lahf",
    "vzeroall",
    "fxrstor",
    "fxrstor64",
    "xrstor",
    "xrstor64",
    "xrstors",
    "xrstors64",
    "frstor",
    "xlat",
    "rdmsr",
    "rdpmc",
];

/// Instructions that write no general or vector register.
const X86_NON_WRITERS: &[&str] = &[
    "cmp",
    "test",
    "push",
    "nop",
    "ret",
    "bt",
    "ucomiss",
    "ucomisd",
    "comiss",
    "comisd",
    "vucomiss",
    "vucomisd",
    "vcomiss",
    "vcomisd",
    "mfence",
    "lfence",
    "sfence",
    "pause",
    "ud2",
    "endbr64",
    "int3",
    "hlt",
    "prefetcht0",
    "prefetcht1",
    "prefetcht2",
    "prefetchnta",
    "prefetchw",
    "clflush",
    "clflushopt",
    "vzeroupper",
];

fn x86_vector_index(reg: &str) -> Option<&str> {
    let idx = reg
        .strip_prefix("%xmm")
        .or_else(|| reg.strip_prefix("%ymm"))
        .or_else(|| reg.strip_prefix("%zmm"))?;
    (!idx.is_empty() && idx.bytes().all(|b| b.is_ascii_digit())).then_some(idx)
}

fn x86_is_register(operand: &str) -> bool {
    operand.starts_with('%') && !operand.contains(':') && !operand.contains('(')
}

fn x86_is_memory(operand: &str) -> bool {
    !operand.is_empty() && !operand.starts_with('$') && !x86_is_register(operand)
}

fn x86_is_zero_immediate(operand: &str) -> bool {
    operand.strip_prefix('$').is_some_and(is_zero_number)
}

/// Strips the size suffix of an AT&T mnemonic that has one of `stems`.
fn x86_stem<'a>(mnemonic: &'a str, stems: &[&'a str]) -> Option<&'a str> {
    stems.iter().copied().find(|stem| {
        mnemonic == *stem
            || mnemonic
                .strip_prefix(stem)
                .is_some_and(|suffix| matches!(suffix, "b" | "w" | "l" | "q"))
    })
}

#[derive(Default)]
struct X86State {
    /// Registers known to hold zero.
    zero: BTreeSet<String>,
    /// Registers known to hold the address of a named function.
    symbols: BTreeMap<String, String>,
}

impl X86State {
    fn forget(&mut self, reg: &str) {
        if let Some(group) = X86_GPR_GROUPS.iter().find(|group| group.contains(&reg)) {
            for alias in *group {
                self.zero.remove(*alias);
                self.symbols.remove(*alias);
            }
        } else if let Some(idx) = x86_vector_index(reg) {
            for width in ["%xmm", "%ymm", "%zmm"] {
                self.zero.remove(&format!("{width}{idx}"));
            }
        } else {
            self.zero.remove(reg);
            self.symbols.remove(reg);
        }
    }

    fn forget_all(&mut self) {
        self.zero.clear();
        self.symbols.clear();
    }

    /// Records that `reg` was just written with zero. `full_vector` says the
    /// write was VEX- or EVEX-encoded, which clears the whole vector
    /// register and not only the part named.
    fn set_zero(&mut self, reg: &str, full_vector: bool) {
        self.forget(reg);
        if let Some(group) = X86_GPR_GROUPS.iter().find(|group| group.contains(&reg)) {
            // Writing the 32- or 64-bit name clears the whole register.
            if group.first() == Some(&reg) || group.get(1) == Some(&reg) {
                for alias in *group {
                    self.zero.insert((*alias).to_owned());
                }
            } else {
                self.zero.insert(reg.to_owned());
            }
        } else if let Some(idx) = x86_vector_index(reg) {
            let widths: &[&str] = if full_vector || reg.starts_with("%zmm") {
                &["%xmm", "%ymm", "%zmm"]
            } else if reg.starts_with("%ymm") {
                &["%xmm", "%ymm"]
            } else {
                &["%xmm"]
            };
            for width in widths {
                self.zero.insert(format!("{width}{idx}"));
            }
        } else {
            self.zero.insert(reg.to_owned());
        }
    }

    fn is_zero(&self, reg: &str) -> bool {
        self.zero.contains(reg)
    }
}

const X86_VECTOR_MOVES: &[&str] = &[
    "movups",
    "movaps",
    "movupd",
    "movapd",
    "movdqu",
    "movdqa",
    "movntdq",
    "movntps",
    "movntpd",
    "vmovups",
    "vmovaps",
    "vmovupd",
    "vmovapd",
    "vmovdqu",
    "vmovdqa",
    "vmovdqu8",
    "vmovdqu16",
    "vmovdqu32",
    "vmovdqu64",
    "vmovdqa32",
    "vmovdqa64",
    "vmovntdq",
    "vmovntps",
    "vmovntpd",
];

const X86_XORS: &[&str] = &[
    "xorps", "xorpd", "pxor", "vxorps", "vxorpd", "vpxor", "vpxord", "vpxorq",
];

fn x86_stos_accumulator(mnemonic: &str) -> Option<&'static str> {
    match mnemonic {
        "stosb" => Some("%al"),
        "stosw" => Some("%ax"),
        "stosl" | "stosd" => Some("%eax"),
        "stosq" => Some("%rax"),
        _ => None,
    }
}

fn x86_is_stack_probe(prev: Option<&Insn>, insn: &Insn) -> bool {
    let Some(prev) = prev else { return false };
    if x86_stem(base_mnemonic(&prev.mnemonic), &["sub"]).is_none() {
        return false;
    }
    let prev_ops = split_operands(&prev.operands);
    let grows_by_a_page = matches!(prev_ops.first().copied(), Some("$4096" | "$0x1000"))
        && prev_ops.get(1).copied() == Some("%rsp");
    let ops = split_operands(&insn.operands);
    grows_by_a_page
        && ops.first().copied().is_some_and(x86_is_zero_immediate)
        && ops.get(1).copied() == Some("(%rsp)")
}

/// The function a call or jump goes to, when the body shows it.
fn x86_callee(insn: &Insn, state: &X86State) -> Option<String> {
    if let Some(target) = &insn.target_symbol {
        return Some(target.clone());
    }
    let through = insn.operands.strip_prefix('*')?;
    if through.contains("(%rip)") {
        return insn.slot_symbol.clone();
    }
    state.symbols.get(through.trim()).cloned()
}

#[allow(
    clippy::too_many_lines,
    reason = "one pass with one arm per instruction family reads best in one place"
)]
fn scan_x86_64(ctx: &WipeContext<'_>) -> WipeScan {
    let body = ctx.body;
    let mut scan = WipeScan::default();
    let mut state = X86State::default();
    let mut prev: Option<&Insn> = None;
    for (idx, insn) in body.insns.iter().enumerate() {
        if !ctx.flow.reachable.contains(&idx) {
            continue;
        }
        if body.join_points.contains(&idx) {
            state.forget_all();
        }
        let before = prev;
        prev = Some(insn);
        let mnemonic = base_mnemonic(&insn.mnemonic);
        let repeated = x86_repeat(&insn.mnemonic);
        let ops = split_operands(&insn.operands);
        let store = |what: &str| format!("{what} at {}: {}", insn.at, insn.text());

        if let Some(accumulator) = x86_stos_accumulator(mnemonic) {
            if state.is_zero(accumulator) {
                scan.record_store(ctx, idx, store("zeroing store"));
            }
            state.forget("%rdi");
            if repeated {
                state.forget("%rcx");
            }
            continue;
        }

        if is_call(Arch::X86_64, insn) || is_jump(Arch::X86_64, insn) {
            let leaves = is_call(Arch::X86_64, insn) || insn.target_local.is_none();
            if leaves && let Some(callee) = x86_callee(insn, &state) {
                let fill_is_zero = state.is_zero("%esi");
                record_call(ctx, idx, insn, &callee, fill_is_zero, &mut scan);
            }
            if is_call(Arch::X86_64, insn) {
                state.zero.clear();
                for reg in X86_CALLER_SAVED {
                    state.forget(reg);
                }
            }
            continue;
        }

        if x86_stem(mnemonic, &["mov"]).is_some() || mnemonic == "movabsq" || mnemonic == "movd" {
            let (Some(&src), Some(&dst)) = (ops.first(), ops.get(1)) else {
                state.forget_all();
                continue;
            };
            if x86_is_memory(dst) {
                let zero = x86_is_zero_immediate(src) || state.is_zero(src);
                if zero && !x86_is_stack_probe(before, insn) {
                    scan.record_store(ctx, idx, store("zeroing store"));
                }
            } else if x86_is_register(dst) {
                if x86_is_zero_immediate(src) || state.is_zero(src) {
                    state.set_zero(dst, false);
                } else {
                    state.forget(dst);
                    if let Some(symbol) = &insn.slot_symbol {
                        state.symbols.insert(dst.to_owned(), symbol.clone());
                    }
                }
            }
            continue;
        }

        if x86_stem(mnemonic, &["and"]).is_some()
            && let (Some(&src), Some(&dst)) = (ops.first(), ops.get(1))
            && x86_is_zero_immediate(src)
        {
            if x86_is_memory(dst) {
                scan.record_store(ctx, idx, store("zeroing store"));
            } else {
                state.set_zero(dst, false);
            }
            continue;
        }

        if X86_VECTOR_MOVES.contains(&mnemonic)
            && let (Some(&src), Some(&dst)) = (ops.first(), ops.get(1))
        {
            if x86_is_memory(dst) {
                if state.is_zero(src) {
                    scan.record_store(ctx, idx, store("zeroing store"));
                }
            } else if state.is_zero(src) {
                state.set_zero(dst, mnemonic.starts_with('v'));
            } else {
                state.forget(dst);
            }
            continue;
        }

        if x86_stem(mnemonic, &["xor", "sub"]).is_some() || X86_XORS.contains(&mnemonic) {
            let same = match ops.as_slice() {
                [a, b] | [a, b, _] => a == b,
                _ => false,
            };
            if let Some(&dst) = ops.last() {
                if same && x86_is_register(dst) {
                    state.set_zero(dst, mnemonic.starts_with('v'));
                } else if x86_is_register(dst) {
                    state.forget(dst);
                }
            }
            continue;
        }

        let stem_matches = |list: &[&str]| {
            list.iter().any(|stem| {
                mnemonic == *stem
                    || mnemonic
                        .strip_prefix(stem)
                        .is_some_and(|suffix| matches!(suffix, "b" | "w" | "l" | "q"))
            })
        };
        if mnemonic.starts_with("loop") {
            // `loop` counts down in %rcx.
            state.forget("%rcx");
            continue;
        }
        if branch_kind(Arch::X86_64, insn).is_some() || stem_matches(X86_NON_WRITERS) {
            continue;
        }
        let one_operand_multiply = mnemonic.starts_with("imul") && ops.len() == 1;
        if repeated || one_operand_multiply || stem_matches(X86_IMPLICIT_WRITERS) {
            state.forget_all();
            continue;
        }
        if ops.len() == 1 {
            if let Some(&only) = ops.first()
                && x86_is_register(only)
            {
                state.forget(only);
            }
            continue;
        }
        if let Some(&dst) = ops.last()
            && x86_is_register(dst)
        {
            state.forget(dst);
        }
    }
    scan
}

// ---------------------------------------------------------------- AArch64

/// The register a name refers to: `g<n>` for `x<n>` and `w<n>`, `v<n>` for
/// every view of vector register `n`.
fn aarch64_key(reg: &str) -> Option<String> {
    let base = reg.split('.').next()?.trim();
    if matches!(base, "xzr" | "wzr" | "sp" | "wsp") {
        return None;
    }
    let numbered = |prefixes: &[char]| {
        prefixes.iter().find_map(|prefix| {
            base.strip_prefix(*prefix)
                .filter(|num| !num.is_empty() && num.bytes().all(|b| b.is_ascii_digit()))
        })
    };
    if let Some(num) = numbered(&['x', 'w']) {
        return Some(format!("g{num}"));
    }
    numbered(&['v', 'q', 'd', 's', 'h', 'b']).map(|num| format!("v{num}"))
}

const AARCH64_STORES: &[&str] = &[
    "str", "strb", "strh", "stur", "sturb", "sturh", "stp", "stnp", "stlr", "stlrb", "stlrh",
];

const AARCH64_NON_WRITERS: &[&str] = &[
    "cmp", "cmn", "tst", "fcmp", "fcmpe", "ccmp", "ccmn", "fccmp", "ret", "nop", "dmb", "dsb",
    "isb", "yield", "prfm", "prfum", "hint", "bti", "msr", "brk", "udf", "dc", "ic", "at", "tlbi",
];

fn aarch64_is_zero_source(operand: &str, zero: &BTreeSet<String>) -> bool {
    matches!(operand, "xzr" | "wzr")
        || operand.strip_prefix('#').is_some_and(is_zero_number)
        || aarch64_key(operand).is_some_and(|key| zero.contains(&key))
}

/// The base register of a memory operand that the instruction also updates
/// (`[x8, #16]!` or `[x8], #16`).
fn aarch64_writeback_base(operands: &str) -> Option<String> {
    let open = operands.find('[')?;
    let close = operands.find(']')?;
    let after = operands.get(close.saturating_add(1)..)?.trim_start();
    if !(after.starts_with('!') || after.starts_with(',')) {
        return None;
    }
    let inside = operands.get(open.saturating_add(1)..close)?;
    aarch64_key(inside.split(',').next()?.trim())
}

fn aarch64_callee(insn: &Insn, symbols: &BTreeMap<String, String>) -> Option<String> {
    if let Some(target) = &insn.target_symbol {
        return Some(target.clone());
    }
    let mnemonic = base_mnemonic(&insn.mnemonic);
    if matches!(mnemonic, "blr" | "br") {
        return aarch64_key(insn.operands.trim()).and_then(|key| symbols.get(&key).cloned());
    }
    None
}

fn scan_aarch64(ctx: &WipeContext<'_>) -> WipeScan {
    let body = ctx.body;
    let mut scan = WipeScan::default();
    let mut zero: BTreeSet<String> = BTreeSet::new();
    let mut symbols: BTreeMap<String, String> = BTreeMap::new();
    for (idx, insn) in body.insns.iter().enumerate() {
        if !ctx.flow.reachable.contains(&idx) {
            continue;
        }
        if body.join_points.contains(&idx) {
            zero.clear();
            symbols.clear();
        }
        let mnemonic = base_mnemonic(&insn.mnemonic);
        let ops = split_operands(&insn.operands);
        let store = |what: &str| format!("{what} at {}: {}", insn.at, insn.text());

        if AARCH64_STORES.contains(&mnemonic) && insn.operands.contains('[') {
            let sources: Vec<&str> = ops
                .iter()
                .copied()
                .take_while(|op| !op.starts_with('['))
                .collect();
            if !sources.is_empty()
                && sources
                    .iter()
                    .all(|source| aarch64_is_zero_source(source, &zero))
            {
                scan.record_store(ctx, idx, store("zeroing store"));
            }
            if let Some(base) = aarch64_writeback_base(&insn.operands) {
                zero.remove(&base);
                symbols.remove(&base);
            }
            continue;
        }

        // `dc zva` zeroes a whole block of memory.
        if mnemonic == "dc" && ops.first().copied() == Some("zva") {
            scan.record_store(ctx, idx, store("zeroing store"));
            continue;
        }

        if is_call(Arch::Aarch64, insn) || is_jump(Arch::Aarch64, insn) {
            let leaves = is_call(Arch::Aarch64, insn) || insn.target_local.is_none();
            if leaves && let Some(callee) = aarch64_callee(insn, &symbols) {
                let fill_is_zero = zero.contains("g1");
                record_call(ctx, idx, insn, &callee, fill_is_zero, &mut scan);
            }
            if is_call(Arch::Aarch64, insn) {
                zero.clear();
                symbols.clear();
            }
            continue;
        }

        if branch_kind(Arch::Aarch64, insn).is_some() || AARCH64_NON_WRITERS.contains(&mnemonic) {
            continue;
        }

        let dst = ops.first().copied().and_then(aarch64_key);
        // Instructions whose written registers are not simply the first
        // operand: atomic swaps and loads, and anything whose first operand
        // is not a plain register (a register list, a system operation).
        let writes_elsewhere = dst.is_none()
            || [
                "swp", "cas", "ldadd", "ldclr", "ldeor", "ldset", "ldsmax", "ldsmin", "ldumax",
                "ldumin",
            ]
            .iter()
            .any(|prefix| mnemonic.starts_with(prefix));
        if writes_elsewhere {
            zero.clear();
            symbols.clear();
            continue;
        }
        let dst_op = ops.first().copied().unwrap_or("");
        let is_lane_write = dst_op.contains('[');
        let writes_zero = !is_lane_write
            && match mnemonic {
                // `msl` shifts ones in.
                "movi" if ops.iter().any(|op| op.starts_with("msl")) => false,
                "mov" | "movz" | "movi" | "dup" | "fmov" => ops
                    .get(1)
                    .is_some_and(|src| aarch64_is_zero_source(src, &zero)),
                "eor" | "sub" => ops.len() == 3 && ops.get(1) == ops.get(2),
                _ => false,
            };
        if let Some(dst) = dst {
            symbols.remove(&dst);
            if writes_zero {
                zero.insert(dst.clone());
            } else {
                zero.remove(&dst);
                if let Some(symbol) = &insn.slot_symbol {
                    symbols.insert(dst, symbol.clone());
                }
            }
        }
        // Pair loads write their second register too.
        if matches!(mnemonic, "ldp" | "ldnp" | "ldxp" | "ldaxp" | "ldpsw")
            && let Some(second) = ops.get(1).copied().and_then(aarch64_key)
        {
            zero.remove(&second);
            symbols.remove(&second);
        }
        if let Some(base) = aarch64_writeback_base(&insn.operands) {
            zero.remove(&base);
            symbols.remove(&base);
        }
    }
    scan
}

#[cfg(test)]
mod tests {
    use super::{BranchKind, branch_kind, check};
    use crate::model::{Arch, Body, Format, Insn};
    use crate::policy::{Policy, SymbolRule};

    fn rule(body: &str) -> SymbolRule {
        let text = format!("version = 1\n[[symbol]]\nname = 'f'\n{body}\n");
        Policy::parse(text.as_bytes()).unwrap().symbols.remove(0)
    }

    fn insn(idx: usize, text: &str) -> Insn {
        let (mnemonic, operands) = text.split_once('\t').unwrap_or((text, ""));
        Insn {
            at: format!("0x{:x}", idx * 4),
            mnemonic: mnemonic.to_owned(),
            operands: operands.to_owned(),
            ..Insn::default()
        }
    }

    fn body(lines: &[&str]) -> Body {
        Body {
            symbol: "f".into(),
            place: "test".into(),
            insns: lines.iter().enumerate().map(|(i, l)| insn(i, l)).collect(),
            ..Body::default()
        }
    }

    fn wipe_ops(
        arch: Arch,
        lines: &[&str],
        extra: &str,
        edit: impl FnOnce(&mut Body),
    ) -> (usize, bool) {
        let mut b = body(lines);
        edit(&mut b);
        let r = rule(&format!("require_wipe = true\n{extra}"));
        let outcome = check(arch, Format::Elf, &b, &r, "f");
        let counted = outcome.checks[0]
            .observed
            .iter()
            .filter(|line| !line.starts_with("not counted"))
            .count();
        (counted, outcome.checks[0].passed)
    }

    #[test]
    fn classifies_branches() {
        let kind = |arch, text: &str| branch_kind(arch, &insn(0, text));
        for text in [
            "je\t0x10",
            "jne\t.lbb0_1",
            "jrcxz\t0x4",
            "loop\t0x4",
            "jae\t0x4",
        ] {
            assert_eq!(
                kind(Arch::X86_64, text),
                Some(BranchKind::Conditional),
                "{text}"
            );
        }
        for text in [
            "jmpq\t*%rax",
            "jmp\t*%rax",
            "jmpq\t*.ljti0_0(,%rax,8)",
            "jmpq\t*0x3bb4b(%rip)",
        ] {
            assert_eq!(
                kind(Arch::X86_64, text),
                Some(BranchKind::IndirectJump),
                "{text}"
            );
        }
        for text in ["callq\t*%rax", "call\t*(%rsi)", "callq\t*slot(%rip)"] {
            assert_eq!(
                kind(Arch::X86_64, text),
                Some(BranchKind::IndirectCall),
                "{text}"
            );
        }
        // A verified GOT slot jump or call has `slot_symbol` populated.
        for text in ["jmpq\t*memset@gotpcrel(%rip)", "callq\t*0x3bb4b(%rip)"] {
            let mut got = insn(0, text);
            got.slot_symbol = Some("memset".into());
            assert_eq!(branch_kind(Arch::X86_64, &got), None, "{text}");
        }
        for text in ["jmp\t0x10", "cmovneq\t%rax, %rcx", "setne\t%al", "retq"] {
            assert_eq!(kind(Arch::X86_64, text), None, "{text}");
        }
        for text in [
            "b.ne\t0x10",
            "cbz\tx1, 0x10",
            "cbgt\tx1, x2, 0x10",
            "tbnz\tw3, #0x0, 0x2c",
            "bc.eq\t0x4",
        ] {
            assert_eq!(
                kind(Arch::Aarch64, text),
                Some(BranchKind::Conditional),
                "{text}"
            );
        }
        assert_eq!(
            kind(Arch::Aarch64, "br\tx16"),
            Some(BranchKind::IndirectJump)
        );
        assert_eq!(
            kind(Arch::Aarch64, "blr\tx8"),
            Some(BranchKind::IndirectCall)
        );
        for text in [
            "b\t0x10",
            "bl\t0x10",
            "ret",
            "csel\tx0, x1, x2, ne",
            "bic\tx0, x1, x2",
        ] {
            assert_eq!(kind(Arch::Aarch64, text), None, "{text}");
        }
    }

    #[test]
    fn wipe_rejects_fxrstor_and_aarch64_lane_only_writes() {
        // fxrstor64 reloads all XMM state from memory, invalidating prior pxor.
        let (ops, passed) = wipe_ops(
            Arch::X86_64,
            &[
                "pxor\t%xmm0, %xmm0",
                "fxrstor64\t(%rsi)",
                "movups\t%xmm0, (%rdi)",
                "retq",
            ],
            "min_wipe_ops = 1",
            |_| {},
        );
        assert_eq!((ops, passed), (0, false));

        // Writing only one lane (v0.d[0]) does not zero the whole q0 register.
        let (ops, passed) = wipe_ops(
            Arch::Aarch64,
            &["mov\tv0.d[0], xzr", "str\tq0, [x0]", "ret"],
            "min_wipe_ops = 1",
            |_| {},
        );
        assert_eq!((ops, passed), (0, false));
    }

    #[test]
    fn division_rule() {
        let r = rule("forbid_division = true");
        let clean = body(&[
            "movq\t%rdi, %rax",
            "mulq\t%rcx",
            "mulsd\t%xmm1, %xmm0",
            "retq",
        ]);
        assert_eq!(
            check(Arch::X86_64, Format::Elf, &clean, &r, "f").findings,
            []
        );
        let leaky = body(&["xorl\t%edx, %edx", "divq\t%rsi", "idivl\t%ecx", "retq"]);
        let outcome = check(Arch::X86_64, Format::Elf, &leaky, &r, "f");
        assert_eq!(outcome.findings.len(), 2);
        assert_eq!(outcome.findings[0].at, "0x4");
        assert_eq!(outcome.findings[0].instruction, "divq %rsi");
        assert!(!outcome.checks[0].passed);

        let arm = body(&["udiv\tx8, x0, x1", "sdiv\tw8, w0, w1", "fdiv\td0, d0, d1"]);
        assert_eq!(
            check(Arch::Aarch64, Format::Elf, &arm, &r, "f")
                .findings
                .len(),
            3
        );

        let mut call = body(&["callq\t0x1000", "callq\t__umodti3@plt"]);
        call.insns[0].target_symbol = Some("__udivti3@plt".into());
        assert_eq!(
            check(Arch::X86_64, Format::Elf, &call, &r, "f")
                .findings
                .len(),
            2
        );
        let mut mach = body(&["bl\t0x40"]);
        mach.insns[0].target_symbol = Some("___udivti3".into());
        assert_eq!(
            check(Arch::Aarch64, Format::MachO, &mach, &r, "f")
                .findings
                .len(),
            1
        );
    }

    #[test]
    fn listed_mnemonics_rule() {
        let r = rule("forbid_mnemonics = ['divsd', 'stosq']");
        let b = body(&[
            "divsd\t%xmm1, %xmm0",
            "rep stosq\t%rax, %es:(%rdi)",
            "divss\t%xmm1, %xmm0",
        ]);
        assert_eq!(
            check(Arch::X86_64, Format::Elf, &b, &r, "f").findings.len(),
            2
        );
    }

    #[test]
    fn branch_rule_and_loop_back_edges() {
        let mut b = body(&[
            "testb\t$0x1, %cl",
            "je\t0x10",
            "incq\t%rax",
            "jne\t0x8",
            "retq",
        ]);
        b.insns[1].target_local = Some(4);
        b.insns[3].target_local = Some(2);
        let strict = check(
            Arch::X86_64,
            Format::Elf,
            &b,
            &rule("no_branches = true"),
            "f",
        );
        assert_eq!(strict.findings.len(), 2);
        let loops = check(
            Arch::X86_64,
            Format::Elf,
            &b,
            &rule("no_branches = true\nallow_loop_back_edges = true"),
            "f",
        );
        assert_eq!(loops.findings.len(), 1);
        assert_eq!(loops.findings[0].at, "0x4");
        assert_eq!(loops.checks[0].observed.len(), 1);
        let repeat = body(&[
            "repe cmpsb\t%es:(%rdi), (%rsi)",
            "rep movsq\t(%rsi), %es:(%rdi)",
        ]);
        let out = check(
            Arch::X86_64,
            Format::Elf,
            &repeat,
            &rule("no_branches = true"),
            "f",
        );
        assert_eq!(out.findings.len(), 1, "only the repeat that stops on data");
        assert_eq!(out.findings[0].instruction, "repe cmpsb %es:(%rdi), (%rsi)");
        let jump = body(&["jmpq\t*%rax"]);
        let out = check(
            Arch::X86_64,
            Format::Elf,
            &jump,
            &rule("no_branches = true"),
            "f",
        );
        assert_eq!(out.findings[0].detail, "indirect jump");
    }

    #[test]
    #[allow(clippy::too_many_lines, reason = "one case per kind of store")]
    fn x86_zeroing_stores() {
        let none = |_: &mut Body| {};
        // Immediate stores, as assembly and as a disassembler print them.
        assert_eq!(
            wipe_ops(
                Arch::X86_64,
                &["movq\t$0, (%rdi)", "movb\t$0x0, 0x8(%rdi)"],
                "",
                none
            )
            .0,
            2
        );
        // A zeroed general register, and a zeroed vector register.
        assert_eq!(
            wipe_ops(
                Arch::X86_64,
                &[
                    "xorl\t%eax, %eax",
                    "movq\t%rax, (%rdi)",
                    "xorps\t%xmm0, %xmm0",
                    "movups\t%xmm0, 0x10(%rdi)"
                ],
                "",
                none
            )
            .0,
            2
        );
        // A register that was overwritten no longer counts.
        assert_eq!(
            wipe_ops(
                Arch::X86_64,
                &["xorl\t%eax, %eax", "addq\t%rsi, %rax", "movq\t%rax, (%rdi)"],
                "",
                none
            )
            .0,
            0
        );
        // A store of anything else never counts, and a load is not a store.
        assert_eq!(
            wipe_ops(
                Arch::X86_64,
                &[
                    "movq\t%rsi, (%rdi)",
                    "movq\t$0x1, (%rdi)",
                    "movq\t(%rdi), %rax"
                ],
                "",
                none
            )
            .0,
            0
        );
        // The legacy encoding clears 128 bits only.
        assert_eq!(
            wipe_ops(
                Arch::X86_64,
                &["xorps\t%xmm0, %xmm0", "vmovups\t%ymm0, (%rdi)"],
                "",
                none
            )
            .0,
            0
        );
        assert_eq!(
            wipe_ops(
                Arch::X86_64,
                &["vxorps\t%xmm0, %xmm0, %xmm0", "vmovups\t%ymm0, (%rdi)"],
                "",
                none
            )
            .0,
            1
        );
        // `rep stos` needs a zero accumulator.
        assert_eq!(
            wipe_ops(
                Arch::X86_64,
                &["xorl\t%eax, %eax", "rep stosq\t%rax, %es:(%rdi)"],
                "",
                none
            )
            .0,
            1
        );
        assert_eq!(
            wipe_ops(Arch::X86_64, &["rep stosq\t%rax, %es:(%rdi)"], "", none).0,
            0
        );
        // The stack probe is not a wipe.
        assert_eq!(
            wipe_ops(
                Arch::X86_64,
                &["subq\t$4096, %rsp", "movq\t$0, (%rsp)"],
                "",
                none
            )
            .0,
            0
        );
        // After a call, or at a join point, nothing is known.
        assert_eq!(
            wipe_ops(
                Arch::X86_64,
                &["xorl\t%eax, %eax", "callq\t0x40", "movq\t%rax, (%rdi)"],
                "",
                none
            )
            .0,
            0
        );
        assert_eq!(
            wipe_ops(
                Arch::X86_64,
                &["xorl\t%eax, %eax", "movq\t%rax, (%rdi)"],
                "",
                |b| {
                    b.join_points.insert(1);
                }
            )
            .0,
            0
        );
        assert_eq!(wipe_ops(Arch::X86_64, &["andq\t$0, (%rdi)"], "", none).0, 1);
    }

    #[test]
    fn x86_register_tracking_is_conservative() {
        let none = |_: &mut Body| {};
        // Instructions that write a register they name last, or do not name.
        for clobber in [
            "popcntq\t%rsi, %rax",
            "popq\t%rax",
            "mulq\t%rcx",
            "cpuid",
            "xlatb",
            "rdmsr",
            "rdpmc",
            "xchgq\t%rax, %rsi",
            "movzbl\t(%rsi), %eax",
            "leaq\t8(%rsi), %rax",
        ] {
            let lines = ["xorl\t%eax, %eax", clobber, "movq\t%rax, (%rdi)"];
            assert_eq!(wipe_ops(Arch::X86_64, &lines, "", none).0, 0, "{clobber}");
        }
        let lines = ["xorl\t%ecx, %ecx", "loop\t0x0", "movq\t%rcx, (%rdi)"];
        assert_eq!(wipe_ops(Arch::X86_64, &lines, "", none).0, 0);
        // Instructions that leave the register alone.
        for keeps in [
            "cmpq\t%rsi, %rax",
            "pushq\t%rax",
            "addq\t%rax, %rsi",
            "nopw\t(%rax)",
        ] {
            let lines = ["xorl\t%eax, %eax", keeps, "movq\t%rax, (%rdi)"];
            assert_eq!(wipe_ops(Arch::X86_64, &lines, "", none).0, 1, "{keeps}");
        }
    }

    #[test]
    fn x86_wipe_calls() {
        let memset =
            |b: &mut Body| b.insns.last_mut().unwrap().target_symbol = Some("memset@plt".into());
        assert_eq!(
            wipe_ops(
                Arch::X86_64,
                &["xorl\t%esi, %esi", "movl\t$0x1000, %edx", "jmp\t0x4000"],
                "",
                memset
            ),
            (1, true)
        );
        // A fill value that is not shown to be zero is not counted.
        assert_eq!(
            wipe_ops(
                Arch::X86_64,
                &["movl\t$0xff, %esi", "callq\t0x4000"],
                "",
                memset
            ),
            (0, false)
        );
        // Through a table slot, and through a register loaded from one.
        assert_eq!(
            wipe_ops(
                Arch::X86_64,
                &["xorl\t%esi, %esi", "jmpq\t*0x3bb4b(%rip)"],
                "",
                |b| {
                    b.insns[1].slot_symbol = Some("memset".into());
                }
            )
            .0,
            1
        );
        assert_eq!(
            wipe_ops(
                Arch::X86_64,
                &[
                    "movq\tmemset@gotpcrel(%rip), %r15",
                    "xorl\t%esi, %esi",
                    "callq\t*%r15"
                ],
                "",
                |b| b.insns[0].slot_symbol = Some("memset".into())
            )
            .0,
            1
        );
        // Neither mangling scheme is sufficient evidence without a checked body.
        for raw in [
            "_ZN8ct_prims10wipe_limbs17h6299051ea4373fa5E",
            "_RNvCsiuPzwDd4vRc_8ct_prims10wipe_limbs",
        ] {
            assert_eq!(
                wipe_ops(
                    Arch::X86_64,
                    &["jmp\t0x13a10"],
                    "wipe_calls = ['ct_prims::wipe_limbs']",
                    |b| {
                        b.insns[0].target_symbol = Some(raw.into());
                    }
                ),
                (0, false)
            );
        }
        // An unlisted helper is not a wipe; a jump inside the body is not a call.
        assert_eq!(
            wipe_ops(Arch::X86_64, &["jmp\t0x13a10"], "", |b| {
                b.insns[0].target_symbol = Some("other".into());
            })
            .0,
            0
        );
        assert_eq!(
            wipe_ops(Arch::X86_64, &["callq\t0x40"], "", |b| {
                b.insns[0].target_symbol = Some("explicit_bzero@plt".into());
            })
            .0,
            1
        );
    }

    #[test]
    fn a_shift_that_moves_ones_in_leaves_no_zero() {
        let store = |setup: &str| {
            let insns = [setup, "str\tq0, [x0]"];
            wipe_ops(Arch::Aarch64, &insns, "", |_: &mut Body| {}).0
        };
        assert_eq!(store("movi\tv0.4s, #0x0, lsl #8"), 1);
        assert_eq!(store("movi\tv0.4s, #0x0, msl #8"), 0);
    }

    #[test]
    fn aarch64_zeroing_stores_and_calls() {
        let none = |_: &mut Body| {};
        assert_eq!(
            wipe_ops(
                Arch::Aarch64,
                &[
                    "str\txzr, [sp, #0x18]",
                    "stp\txzr, xzr, [x0]",
                    "strb\twzr, [x0, #0x1]",
                    "str\txzr, [sp], #0x20"
                ],
                "",
                none
            )
            .0,
            4
        );
        assert_eq!(
            wipe_ops(
                Arch::Aarch64,
                &[
                    "movi\tv0.2d, #0000000000000000",
                    "stp\tq0, q0, [x0]",
                    "mov\tx8, #0x0",
                    "str\tx8, [x0, #0x20]"
                ],
                "",
                none
            )
            .0,
            2
        );
        // A pair store counts only when both registers hold zero.
        assert_eq!(
            wipe_ops(
                Arch::Aarch64,
                &["stp\txzr, x1, [x0]", "str\tx8, [x0]"],
                "",
                none
            )
            .0,
            0
        );
        // Overwritten, loaded over, or updated by write-back: no longer zero.
        assert_eq!(
            wipe_ops(
                Arch::Aarch64,
                &["mov\tx8, xzr", "add\tx8, x8, x1", "str\tx8, [x0]"],
                "",
                none
            )
            .0,
            0
        );
        assert_eq!(
            wipe_ops(
                Arch::Aarch64,
                &["mov\tx9, xzr", "ldp\tx8, x9, [x1]", "str\tx9, [x0]"],
                "",
                none
            )
            .0,
            0
        );
        assert_eq!(
            wipe_ops(
                Arch::Aarch64,
                &["mov\tx8, xzr", "ldr\tx1, [x8], #0x8", "str\tx8, [x0]"],
                "",
                none
            )
            .0,
            0
        );
        assert_eq!(wipe_ops(Arch::Aarch64, &["dc\tzva, x0"], "", none).0, 1);
        let memset =
            |b: &mut Body| b.insns.last_mut().unwrap().target_symbol = Some("memset".into());
        assert_eq!(
            wipe_ops(
                Arch::Aarch64,
                &["mov\tw1, wzr", "mov\tw2, #0x1000", "b\t0x8"],
                "",
                memset
            ),
            (1, true)
        );
        assert_eq!(
            wipe_ops(Arch::Aarch64, &["mov\tw1, #0x5", "bl\t0x8"], "", memset),
            (0, false)
        );
        // Through a register loaded from a table slot.
        assert_eq!(
            wipe_ops(
                Arch::Aarch64,
                &["ldr\tx8, [x8, :got_lo12:memset]", "mov\tw1, wzr", "blr\tx8"],
                "",
                |b| {
                    b.insns[0].slot_symbol = Some("memset".into());
                }
            )
            .0,
            1
        );
    }

    #[test]
    fn aarch64_register_tracking_is_conservative() {
        let none = |_: &mut Body| {};
        // A register list load, and atomic instructions that write their
        // second operand, end what is known about every register.
        for clobber in [
            "ld1\t{ v0.16b }, [x1]",
            "swp\tw9, w8, [x1]",
            "ldadd\tw9, w8, [x1]",
        ] {
            let lines = [
                "movi\tv0.2d, #0000000000000000",
                "mov\tx8, xzr",
                clobber,
                "str\tq0, [x0]",
                "str\tx8, [x0, #0x10]",
            ];
            assert_eq!(wipe_ops(Arch::Aarch64, &lines, "", none).0, 0, "{clobber}");
        }
    }

    #[test]
    fn mach_o_callee_names() {
        let mut b = body(&["mov\tw1, #0x1000", "b\t0x108"]);
        b.insns[1].target_symbol = Some("_bzero".into());
        let out = check(
            Arch::Aarch64,
            Format::MachO,
            &b,
            &rule("require_wipe = true"),
            "f",
        );
        assert!(out.checks[0].passed, "{:?}", out.checks[0]);
        // On ELF the same raw name is some other function.
        let out = check(
            Arch::Aarch64,
            Format::Elf,
            &b,
            &rule("require_wipe = true"),
            "f",
        );
        assert!(!out.checks[0].passed);
    }

    #[test]
    fn wipe_floors() {
        let b = body(&["movq\t$0, (%rdi)", "movq\t$0, 8(%rdi)"]);
        let low = check(
            Arch::X86_64,
            Format::Elf,
            &b,
            &rule("require_wipe = true\nmin_wipe_ops = 2"),
            "f",
        );
        assert_eq!(low.findings, []);
        let high = check(
            Arch::X86_64,
            Format::Elf,
            &b,
            &rule("require_wipe = true\nmin_wipe_ops = 3"),
            "f",
        );
        assert_eq!(high.findings.len(), 1);
        assert!(high.findings[0].detail.contains("below the floor of 3"));
        assert_eq!(high.findings[0].at, "0x0");
        let barrier = check(
            Arch::X86_64,
            Format::Elf,
            &b,
            &rule("require_wipe = true\nmode = 'asm'\nmin_barriers = 1"),
            "f",
        );
        assert_eq!(barrier.findings.len(), 1);
        assert!(barrier.findings[0].detail.contains("barriers"));
    }
}
