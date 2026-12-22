//! End-to-end regressions for instruction classification and reachable exits.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "fixed test inputs"
)]

mod support;

use support::{gate, gate_with, scratch, write};
use toolmark::inspect::inspect_asm;
use toolmark::policy::{Policy, TimingProfile};
use toolmark::report::{Report, Verdict};
use toolmark::rules::timing;

const X86: &str = "x86_64-unknown-linux-gnu";
const ARM: &str = "aarch64-unknown-linux-gnu";
const RV: &str = "riscv64gc-unknown-linux-gnu";
const FIXED: &str = "fixed_addresses = true";
const INTEL: &str = "timing_profile = 'intel-doit'";
const ZKT: &str = "timing_profile = 'riscv-zkt'";
const WIPE: &str = "require_wipe = true\nmin_wipe_bytes = 8\nrequired_zero_ranges = ['0..8']";

fn inspect(triple: &str, rules: &str, body: &str) -> Report {
    let text = format!("version = 1\n[[symbol]]\nname = 'f'\n{rules}");
    let policy = Policy::parse(text.as_bytes()).unwrap();
    let file = format!(".text\nf:\n{body}\nnext_symbol:\nret\n");
    inspect_asm(
        &policy,
        "p.toml",
        triple,
        &[("test.s".to_owned(), file.into_bytes())],
    )
    .unwrap()
}

fn reject(triple: &str, rule: &str, instruction: &str) {
    let r = inspect(triple, rule, instruction);
    assert_eq!(
        r.verdict(),
        Verdict::RuleFailure,
        "{instruction}\n{}",
        r.render()
    );
}

#[test]
fn register_bit_indices_and_implicit_addresses() {
    for stem in ["bt", "bts", "btr", "btc"] {
        for suffix in ["", "b", "w", "l", "q"] {
            reject(X86, FIXED, &format!("{stem}{suffix} %esi,(%rdi)"));
        }
    }
    for instruction in [
        "btsq %rsi,8(%rdi)",
        "lock btcq %rsi, (%rdi)",
        "maskmovdqu %xmm0, %xmm1",
        "maskmovq %mm1, %mm0",
        "clzero",
        "monitor",
        "monitorx",
        "mwait",
        "mwaitx",
        "movdir64b (%rdi), %rsi",
        "enqcmd (%rdi), %rsi",
        "enqcmds (%rdi), %rsi",
        "xsave (%rax)",
        "xrstor64 (%rax)",
        "fxsave (%rax)",
        "fxrstor64 (%rax)",
        "clflushopt (%rax)",
        "clflush (%rdi,%rsi)",
        "clwb (%rax)",
        "prefetcht0 (%rax)",
        "movq (%rdi),%rsi\nmovsb",
        "movq (%rdi),%rdi\ninsb",
        "movq (%rdi),%rsi\noutsb",
        "cs rep stosq",
        "callq *%rsi",
        "call *(%rdi)",
        "jmpq *(%rdi)",
        "mystery %rsi",
        "nop_mystery",
        "jmp_mystery f",
    ] {
        reject(X86, FIXED, instruction);
    }
    for good in [
        "btq $3, (%rdi)",
        "btsq %rsi,%rdi",
        "clflush 8(%rdi)",
        "prefetcht0 (%rdi)",
        "movsb",
    ] {
        let r = inspect(X86, FIXED, &format!("{good}\nretq"));
        assert_eq!(r.verdict(), Verdict::Pass, "{}", r.render());
    }
}

#[test]
fn a64_maintenance_and_indirect_transfers() {
    for instruction in [
        "dc civac, x0",
        "ic ivau, x0",
        "at s1e1r, x0",
        "tlbi vae1is, x0",
        "sys #3,c7,c14,#1,x0",
        "sysl x1,#3,c7,c14,#1,x0",
        "prfm pldl1keep, [x0,x1]",
        "prfum pldl1keep, [x9]",
        "blr x1",
        "blraa x1, x2",
        "blrab x1, x2",
        "blraaz x1",
        "blrabz x1",
        "br x1",
        "mystery x0",
        "b.mystery f",
    ] {
        reject(ARM, FIXED, instruction);
    }
    let r = inspect(
        ARM,
        FIXED,
        "mov x8, #0\ndc civac, x8\nprfm pldl1keep, [x0,#8]\nret",
    );
    assert_eq!(r.verdict(), Verdict::Pass, "{}", r.render());
}

#[test]
fn prefix_chains_preserve_classification_and_repeat_semantics() {
    for line in [
        "cs divq %rsi",
        "{rex} divq %rsi",
        "rex64 divl %esi",
        "rex.W divl %esi",
        "lock; data16; addr32 divl %esi",
        "{vex} divq %rsi",
        "{evex} divq %rsi",
        "notrack bnd divq %rsi",
        "DS REX.W DIVL %esi",
    ] {
        let r = inspect(
            X86,
            "forbid_division = true\nforbid_mnemonics = ['divl', 'divq']\ntiming_profile = 'intel-doit'",
            line,
        );
        assert_eq!(r.failures.len(), 3, "{line}\n{}", r.render());
    }
    for prefix in ["alien", "{future}", "rex.bad"] {
        let r = inspect(
            X86,
            "forbid_division = true",
            &format!("{prefix} divq %rsi"),
        );
        assert_eq!(r.verdict(), Verdict::InspectionError, "{}", r.render());
    }
    reject(X86, "no_branches = true", "cs repne scasb");
    reject(X86, "forbid_mnemonics = ['rep stosq']", "rep cs stosq");
    reject(X86, "no_branches = true", "notrack rex.W callq *%rax");
    reject(X86, FIXED, "cs movq (%rdi,%rsi), %rax");
    let r = inspect(
        X86,
        WIPE,
        "cs xorl %eax,%eax\nmovl $2,%ecx\ncs rep stosl\nretq",
    );
    assert_eq!(r.verdict(), Verdict::Pass, "{}", r.render());
}

#[test]
fn wipe_floors_reject_any_reachable_unmodeled_exit() {
    for tail in [
        "nop",
        "syscall",
        "syscall\nmovq $0,(%rdi)\nretq",
        "sysret",
        "sysretq",
        "iret",
        "iretq",
        "movq $0,(%rdi)\niretq",
        "jmp .Lend\n.Lend:",
        "nop\njne .L6",
    ] {
        let body = format!("test %rax,%rax\nje .L6\nmovq $0,(%rdi)\nretq\n.L6: {tail}");
        let r = inspect(X86, WIPE, &body);
        for key in ["min_wipe_bytes", "required_zero_ranges"] {
            assert!(
                r.failures.iter().any(|f| f.rule == key),
                "{tail}\n{}",
                r.render()
            );
        }
    }
    let r = inspect(X86, WIPE, "je .Ltrap\nmovq $0,(%rdi)\nretq\n.Ltrap: ud2");
    assert_eq!(r.verdict(), Verdict::Pass);
    assert!(
        r.non_claims()
            .iter()
            .any(|s| s.contains("panic") && s.contains("unwinding"))
    );
    reject(ARM, WIPE, "cbz x1,.L6\nstr xzr,[x0]\nret\n.L6: nop");
}

#[test]
fn intel_operand_and_count_guards() {
    for line in [
        "jmpq *%rsi",
        "callq *%rsi",
        "call *slot(%rip)",
        "notrack jmpq *%rax",
        "rep stosb",
        "rep movsq",
        "cs rep stosq",
        "btw $1,(%rdi)",
        "btsq %rax,(%rdi)",
        "btrq %rax,(%rdi)",
        "btcq $1,8(%rdi)",
        "movl $8,%ecx\n.Ljoin: rep stosb",
    ] {
        reject(X86, INTEL, line);
    }
    let r = inspect(
        X86,
        INTEL,
        "btq %rax,%rcx\nmovl $4,%ecx\ncs rep stosq\nretq",
    );
    assert_eq!(r.verdict(), Verdict::Pass, "{}", r.render());
}

#[test]
fn rv64_zkt_is_distinct_from_glue_and_indirect_flow() {
    for op in [
        "lui",
        "auipc",
        "mulhsu",
        "c.add",
        "c.addi",
        "c.sub",
        "c.addw",
        "andn",
        "clmulh",
        "xperm8",
        "aes64es",
        "aes64ds",
        "sha512sig1",
        "sm4ks",
        "sm3p1",
    ] {
        assert!(timing::allows(TimingProfile::RiscvZkt, op), "{op}");
    }
    for op in [
        "ret", "jal", "fence", "jalr", "ld", "sd", "c.ld", "c.sw", "aes32dsi", "clmulr", "divu",
        "rem", "bgeu",
    ] {
        assert!(!timing::allows(TimingProfile::RiscvZkt, op), "{op}");
    }
    for op in [
        "div", "divu", "divw", "divuw", "rem", "remu", "remw", "remuw",
    ] {
        let r = inspect(
            RV,
            &format!("forbid_division = true\n{ZKT}"),
            &format!("{op} a0,a1,a2\nret"),
        );
        assert_eq!(r.failures.len(), 2, "{}", r.render());
    }
    for bad in [
        "c.beqz a1, .Lend",
        "c.bnez a1, .Lend",
        "bgtu a1,a2,.Lend",
        "bnez a1, .Lend",
        "jalr a1",
        "jr a2",
        "c.jalr ra",
        "jalr zero,8(ra)",
        "c.jr t0",
    ] {
        let r = inspect(
            RV,
            &format!("forbid_branches = true\n{ZKT}"),
            &format!("{bad}\n.Lend: ret"),
        );
        assert_eq!(r.failures.len(), 2, "{bad}\n{}", r.render());
    }
    for end in ["ret", "jr ra", "c.jr x1", "jalr zero,0(ra)", "jalr x0,x1,0"] {
        let r = inspect(
            RV,
            &format!("no_branches = true\n{FIXED}\n{ZKT}\n{WIPE}"),
            &format!("sd zero,0(a0)\n{end}"),
        );
        assert_eq!(r.verdict(), Verdict::Pass, "{}", r.render());
    }
    reject(RV, FIXED, "add a0,a0,a1\nld a1,0(a0)\nret");
    for op in ["fence", "jal ra,helper", "fdiv.d fa0,fa1,fa2"] {
        reject(RV, ZKT, op);
    }
}

#[test]
fn rv64_assembly_and_llvm_capture_agree() {
    let dir = scratch("rv64");
    let clean = "tests/captures/riscv64/toolmark.toml";
    let bad = write(
        &dir,
        "bad.toml",
        &std::fs::read_to_string(clean)
            .unwrap()
            .replace("mix", "reduce"),
    );
    let base = "tests/captures/riscv64/scalar";
    for policy in [clean, &bad] {
        let asm = gate(&[
            "asm",
            "--policy",
            policy,
            "--target",
            RV,
            "tests/captures/riscv64/scalar.s",
        ]);
        let linked = gate_with(
            &[
                "linked",
                "--policy",
                policy,
                "--target",
                RV,
                "--objdump",
                "tests/support/replay-objdump.sh",
                "tests/captures/riscv64/scalar.syms.txt",
            ],
            &[("TOOLMARK_REPLAY", base)],
        );
        for run in [asm, linked] {
            if policy == clean {
                run.expect_exit(0)
                    .expect_text("riscv-zkt-v2")
                    .expect_text("3 load/store/return")
                    .expect_text("outside the normative Zkt DIEL guarantee");
            } else {
                run.expect_exit(1)
                    .expect_text("2 division instructions")
                    .expect_text("1 conditional branches")
                    .expect_text("3 non-allowlisted")
                    .expect_text("remuw");
            }
        }
    }
}
