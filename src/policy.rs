//! The `toolmark.toml` policy: which symbols to check, and for what.
//!
//! ```toml
//! version = 1
//!
//! [[symbol]]
//! name = "mycrate::field::select"   # exactly one function
//! forbid_division = true
//! no_branches = true
//!
//! [[symbol]]
//! name = "<mycrate::Key as core::ops::drop::Drop>::drop"
//! require_wipe = true
//! min_wipe_ops = 4
//! allow_inlined = true
//!
//! [[symbol]]
//! name = "mycrate::Secret::wipe"
//! require_wipe = true
//! min_wipe_bytes = 32       # distinct bytes of the object arg0 points to
//! wipe_target = "arg0"
//! ```
//!
//! The reader is strict: an unknown key, a value of the wrong type, an entry
//! that turns no rule on, or two entries that would both apply to the same
//! name is an error, and an error is never a pass.

use std::fmt;

use crate::model::{Arch, Mode};
use crate::sha256;
use crate::toml::{self, Entry, Value};

/// The only policy version this release reads.
pub const POLICY_VERSION: i64 = 1;

/// Matches `text` against `pattern` where `*` matches any sequence of zero or
/// more characters. Runs in deterministic `O(pattern.len() * text.len())` time
/// with no recursion.
#[must_use]
pub fn glob_match(pattern: &str, text: &str) -> bool {
    let p = pattern.as_bytes();
    let t = text.as_bytes();
    let (mut p_idx, mut t_idx) = (0_usize, 0_usize);
    let mut star_pat: Option<usize> = None;
    let mut star_txt = 0_usize;
    while t_idx < t.len() {
        if p.get(p_idx) == t.get(t_idx) {
            p_idx = p_idx.saturating_add(1);
            t_idx = t_idx.saturating_add(1);
        } else if p.get(p_idx) == Some(&b'*') {
            star_pat = Some(p_idx);
            p_idx = p_idx.saturating_add(1);
            star_txt = t_idx;
        } else if let Some(sp) = star_pat {
            p_idx = sp.saturating_add(1);
            star_txt = star_txt.saturating_add(1);
            t_idx = star_txt;
        } else {
            return false;
        }
    }
    while p.get(p_idx) == Some(&b'*') {
        p_idx = p_idx.saturating_add(1);
    }
    p_idx == p.len()
}

/// How an entry picks its symbols.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Selector {
    /// One function, by any accepted spelling of its name.
    Name(String),
    /// Every function whose demangled name starts with this text. The empty
    /// prefix selects every function in the input.
    Prefix(String),
    /// Every Drop implementation on a type in this crate or module.
    DropImpls(String),
}

impl fmt::Display for Selector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Name(name) => write!(f, "{name}"),
            Self::DropImpls(path) => write!(f, "drop_impls \"{path}\""),
            Self::Prefix(prefix) => write!(f, "prefix \"{prefix}\""),
        }
    }
}

impl Selector {
    pub(crate) fn matches(&self, spelling: &str) -> bool {
        match self {
            Self::Name(name) => name == spelling,
            Self::Prefix(prefix) => spelling.starts_with(prefix),
            Self::DropImpls(path) => spelling
                .strip_prefix('<')
                .and_then(|s| {
                    s.strip_suffix(" as core::ops::drop::Drop>::drop")
                        .or_else(|| s.strip_suffix(" as core::ops::Drop>::drop"))
                })
                .and_then(|ty| ty.strip_prefix(path))
                .is_some_and(|rest| rest.starts_with("::")),
        }
    }
}

/// Which object a byte-counted wipe floor (`min_wipe_bytes`) counts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WipeTarget {
    /// The memory the n-th integer argument register points to on entry
    /// (`%rdi`, `%rsi`, `%rdx`, `%rcx`, `%r8`, `%r9`; `x0` to `x5`).
    Arg(u8),
    /// The function's own stack frame, below the stack pointer on entry.
    Stack,
    /// Whichever one of the argument objects or the stack frame has the most
    /// counted bytes.
    Any,
}

impl WipeTarget {
    /// The target a policy file names.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "stack" => Some(Self::Stack),
            "any" => Some(Self::Any),
            _ => name
                .strip_prefix("arg")
                .and_then(|n| n.parse::<u8>().ok())
                .filter(|n| *n <= 5 && name.len() == 4)
                .map(Self::Arg),
        }
    }
}

impl fmt::Display for WipeTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Arg(n) => write!(f, "arg{n}"),
            Self::Stack => f.write_str("stack"),
            Self::Any => f.write_str("any"),
        }
    }
}

/// Hardware data-independent timing opcode allowlist profile.
///
/// A profile checks opcode membership and selected operands. It
/// does not prove that runtime CPU mode bits (`PSTATE.DIT`,
/// `IA32_UARCH_MISC_CTL.DOITM`) are enabled on target hardware.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum TimingProfile {
    /// Armv8.4-A `FEAT_DIT` (Data Independent Timing) allowlist for AArch64.
    ArmDit,
    /// Intel DOIT (`IA32_UARCH_MISC_CTL.DOITM`) allowlist for x86-64.
    IntelDoit,
    /// RISC-V `Zkt` (Data Independent Execution Latency) allowlist.
    RiscvZkt,
}

impl TimingProfile {
    /// The profile a policy file names.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "arm-dit" => Some(Self::ArmDit),
            "intel-doit" => Some(Self::IntelDoit),
            "riscv-zkt" => Some(Self::RiscvZkt),
            _ => None,
        }
    }

    /// The policy and report name of this profile.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ArmDit => "arm-dit",
            Self::IntelDoit => "intel-doit",
            Self::RiscvZkt => "riscv-zkt",
        }
    }

    /// The instruction architecture this profile targets, when supported by the
    /// crate's instruction readers.
    #[must_use]
    pub const fn arch(self) -> Option<Arch> {
        match self {
            Self::ArmDit => Some(Arch::Aarch64),
            Self::IntelDoit => Some(Arch::X86_64),
            Self::RiscvZkt => Some(Arch::Riscv64),
        }
    }
}

impl fmt::Display for TimingProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// One `[[symbol]]` entry.
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "each field mirrors one boolean key of the policy file"
)]
pub struct SymbolRule {
    /// Which symbols the entry covers.
    pub selector: Selector,
    /// Apply the entry to this architecture only.
    pub arch: Option<Arch>,
    /// Apply the entry in this mode only.
    pub mode: Option<Mode>,
    /// Fail on an integer or floating-point division instruction or a call to a division
    /// routine of the compiler's support library.
    pub forbid_division: bool,
    /// Ban floating-point division alone.
    pub no_float_div: bool,
    /// Fail on any of these mnemonics.
    pub forbid_mnemonics: Vec<String>,
    /// Fail on a conditional branch or an indirect jump.
    pub no_branches: bool,
    /// Require the guarded single-loop shape of a slice comparison.
    pub slice_ct_eq: bool,
    /// Require every memory load and store address to resolve to a tracked
    /// entry-argument pointer + constant offset, the tracked stack pointer +
    /// constant offset, or a fixed PC/RIP-relative static symbol address.
    pub fixed_addresses: bool,
    /// Require every instruction mnemonic to belong to a versioned hardware
    /// data-independent timing allowlist (`arm-dit`, `intel-doit`, `riscv-zkt`).
    pub timing_profile: Option<TimingProfile>,
    /// With `no_branches`: accept a conditional branch back to an earlier
    /// instruction of the same symbol (the closing branch of a loop).
    pub allow_loop_back_edges: bool,
    /// Require zeroing stores or wipe calls in the body.
    pub require_wipe: bool,
    /// With `require_wipe`: the least number of zeroing stores and wipe calls
    /// together (1 when not given).
    pub min_wipe_ops: u32,
    /// With `require_wipe`, in assembly mode: the least number of
    /// inline-assembly barrier markers.
    pub min_barriers: u32,
    /// Minimum bytes in one proven zero fill.
    pub min_memset_bytes: u32,
    /// Minimum distinct bytes of [`SymbolRule::wipe_target`] proven zero on
    /// every path that returns (0 when not given).
    pub min_wipe_bytes: u32,
    /// Specific half-open byte intervals `[lo, hi)` of [`SymbolRule::wipe_target`]
    /// that must be proven zero at every reachable return or tail-call exit.
    pub required_zero_ranges: Vec<(i64, i64)>,
    /// The object `min_wipe_bytes` / `required_zero_ranges` counts (`arg0` when not given).
    pub wipe_target: WipeTarget,
    /// Require at least one counted wipe on a reachable cycle.
    pub require_wipe_in_loop: bool,
    /// Require a counted call to this helper on a reachable cycle.
    pub require_call_in_loop: Option<String>,
    /// Helpers whose own wipe must be verified before counting their calls.
    pub wipe_calls: Vec<String>,
    /// Whether the symbol may be absent from the input. When it is absent
    /// the report says it was not checked, and that is not an error.
    pub allow_inlined: bool,
    /// With `name`: check every function the name matches, where otherwise
    /// more than one match is an error.
    pub all_matches: bool,
    /// Transitively inspect direct call and tail-call targets under the same
    /// constant-time rules, failing closed on unchecked external helpers not
    /// listed in [`SymbolRule::allow_callees`].
    pub follow_calls: bool,
    /// With `follow_calls`: exact names or `*` glob patterns for known-safe
    /// external callees exempted from transitive inspection.
    pub allow_callees: Vec<String>,
    /// 1-based line of the entry's header in the policy file.
    pub line: usize,
}

impl SymbolRule {
    /// Whether the entry applies to a run in `mode` on `arch`.
    #[must_use]
    pub fn applies(&self, mode: Mode, arch: Arch) -> bool {
        self.mode.is_none_or(|m| m == mode) && self.arch.is_none_or(|a| a == arch)
    }

    /// Whether the entry turns on at least one non-wipe constant-time or
    /// instruction rule that [`SymbolRule::follow_calls`] propagates to callees.
    #[must_use]
    pub fn has_ct_rules(&self) -> bool {
        self.forbid_division
            || self.no_float_div
            || !self.forbid_mnemonics.is_empty()
            || self.no_branches
            || self.slice_ct_eq
            || self.fixed_addresses
            || self.timing_profile.is_some()
    }

    /// Clones the entry with wipe-specific rules cleared, used when checking
    /// transitive callees discovered by [`SymbolRule::follow_calls`].
    #[must_use]
    pub fn without_wipe(&self) -> Self {
        let mut copy = self.clone();
        copy.require_wipe = false;
        copy.min_wipe_ops = 1;
        copy.min_barriers = 0;
        copy.min_memset_bytes = 0;
        copy.min_wipe_bytes = 0;
        copy.required_zero_ranges.clear();
        copy.require_wipe_in_loop = false;
        copy.require_call_in_loop = None;
        copy.wipe_calls.clear();
        copy
    }

    /// The scope of the entry as text, empty when it applies everywhere.
    #[must_use]
    pub fn scope(&self) -> String {
        let mut parts = Vec::new();
        if let Some(mode) = self.mode {
            parts.push(format!("mode = \"{mode}\""));
        }
        if let Some(arch) = self.arch {
            parts.push(format!("arch = \"{arch}\""));
        }
        parts.join(", ")
    }
}

/// A policy file, read and validated.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Policy {
    /// The entries, in file order.
    pub symbols: Vec<SymbolRule>,
    /// Artifact-wide forbidden symbol patterns (exact match or `*` glob).
    pub forbid_symbols: Vec<String>,
    /// Artifact-wide required symbol patterns (exact match or `*` glob).
    pub require_symbols: Vec<String>,
    /// SHA-256 of the file's bytes, in hexadecimal.
    pub sha256: String,
}

/// Why a policy file was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyError(pub String);

impl fmt::Display for PolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl From<toml::ParseError> for PolicyError {
    fn from(error: toml::ParseError) -> Self {
        Self(error.to_string())
    }
}

fn bad<T>(line: usize, message: impl fmt::Display) -> Result<T, PolicyError> {
    Err(PolicyError(format!("line {line}: {message}")))
}

fn as_str(entry: &Entry) -> Result<&str, PolicyError> {
    match &entry.value {
        Value::Str(text) => Ok(text),
        other => bad(
            entry.line,
            format!("`{}` must be a string, found {}", entry.key, other.kind()),
        ),
    }
}

fn as_bool(entry: &Entry) -> Result<bool, PolicyError> {
    match &entry.value {
        Value::Bool(flag) => Ok(*flag),
        other => bad(
            entry.line,
            format!(
                "`{}` must be true or false, found {}",
                entry.key,
                other.kind()
            ),
        ),
    }
}

fn as_count(entry: &Entry) -> Result<u32, PolicyError> {
    match &entry.value {
        Value::Int(number) => u32::try_from(*number).or_else(|_| {
            bad(
                entry.line,
                format!("`{}` must be between 0 and {}", entry.key, u32::MAX),
            )
        }),
        other => bad(
            entry.line,
            format!("`{}` must be an integer, found {}", entry.key, other.kind()),
        ),
    }
}

fn as_names(entry: &Entry) -> Result<Vec<String>, PolicyError> {
    match &entry.value {
        Value::StrArray(items) => {
            if let Some(empty) = items.iter().find(|item| item.trim().is_empty()) {
                return bad(
                    entry.line,
                    format!("`{}` holds an empty name `{empty}`", entry.key),
                );
            }
            Ok(items.clone())
        }
        other => bad(
            entry.line,
            format!(
                "`{}` must be an array of strings, found {}",
                entry.key,
                other.kind()
            ),
        ),
    }
}

fn as_ranges(entry: &Entry) -> Result<Vec<(i64, i64)>, PolicyError> {
    let items = as_names(entry)?;
    if items.is_empty() {
        return bad(
            entry.line,
            format!(
                "`{}` must list at least one range such as \"0..32\"",
                entry.key
            ),
        );
    }
    let mut ranges = Vec::with_capacity(items.len());
    for item in &items {
        let trimmed = item.trim();
        let Some((lo_text, hi_text)) = trimmed.split_once("..") else {
            return bad(
                entry.line,
                format!(
                    "`{}` range `{item}` must have the form \"lo..hi\" (for example \"0..32\")",
                    entry.key
                ),
            );
        };
        let (Ok(lo), Ok(hi)) = (lo_text.trim().parse::<i64>(), hi_text.trim().parse::<i64>())
        else {
            return bad(
                entry.line,
                format!(
                    "`{}` range `{item}` must use integer byte bounds",
                    entry.key
                ),
            );
        };
        if lo >= hi {
            return bad(
                entry.line,
                format!("`{}` range `{item}` must have start < end", entry.key),
            );
        }
        ranges.push((lo, hi));
    }
    Ok(ranges)
}

impl Policy {
    /// Reads and validates the bytes of a policy file.
    ///
    /// # Errors
    /// Returns the first thing wrong with the file.
    #[allow(
        clippy::too_many_lines,
        reason = "top-level, [artifact], and [[symbol]] table checks read cleanly in one pass"
    )]
    pub fn parse(bytes: &[u8]) -> Result<Self, PolicyError> {
        let Ok(text) = std::str::from_utf8(bytes) else {
            return Err(PolicyError("the file is not UTF-8 text".to_owned()));
        };
        let doc = toml::parse(text)?;
        let mut version = None;
        let mut symbols = Vec::new();
        let mut forbid_symbols: Option<(Vec<String>, usize)> = None;
        let mut require_symbols: Option<(Vec<String>, usize)> = None;
        for table in &doc.tables {
            if table.name.is_empty() {
                for entry in &table.entries {
                    match entry.key.as_str() {
                        "version" => match entry.value {
                            Value::Int(number) => version = Some((number, entry.line)),
                            _ => return bad(entry.line, "`version` must be an integer"),
                        },
                        "forbid_symbols" => {
                            forbid_symbols = Some((as_names(entry)?, entry.line));
                        }
                        "require_symbols" => {
                            require_symbols = Some((as_names(entry)?, entry.line));
                        }
                        other => return bad(entry.line, format!("unknown key `{other}`")),
                    }
                }
            } else if table.name == "artifact" && !table.is_array {
                for entry in &table.entries {
                    match entry.key.as_str() {
                        "forbid_symbols" => {
                            if let Some((_, prev)) = forbid_symbols {
                                return bad(
                                    entry.line,
                                    format!(
                                        "`forbid_symbols` was already set at line {prev}; set it either at top level or in `[artifact]`"
                                    ),
                                );
                            }
                            forbid_symbols = Some((as_names(entry)?, entry.line));
                        }
                        "require_symbols" => {
                            if let Some((_, prev)) = require_symbols {
                                return bad(
                                    entry.line,
                                    format!(
                                        "`require_symbols` was already set at line {prev}; set it either at top level or in `[artifact]`"
                                    ),
                                );
                            }
                            require_symbols = Some((as_names(entry)?, entry.line));
                        }
                        other => {
                            return bad(
                                entry.line,
                                format!("unknown key `{other}` in `[artifact]`"),
                            );
                        }
                    }
                }
            } else if table.name == "symbol" && table.is_array {
                symbols.push(symbol_rule(table)?);
            } else {
                return bad(
                    table.line,
                    format!(
                        "unknown table `{}` (the only tables are `[artifact]` and `[[symbol]]`)",
                        table.name
                    ),
                );
            }
        }
        match version {
            None => {
                return Err(PolicyError(format!(
                    "missing `version = {POLICY_VERSION}` at the top of the file"
                )));
            }
            Some((number, line)) if number != POLICY_VERSION => {
                return bad(
                    line,
                    format!(
                        "unsupported policy version {number} (this release reads version {POLICY_VERSION})"
                    ),
                );
            }
            Some(_) => {}
        }
        let forbid_symbols = forbid_symbols.map_or_else(Vec::new, |(list, _)| list);
        let require_symbols = require_symbols.map_or_else(Vec::new, |(list, _)| list);
        if symbols.is_empty() && forbid_symbols.is_empty() && require_symbols.is_empty() {
            return Err(PolicyError(
                "the policy has no `[[symbol]]` entry or artifact symbol rule, so it would check nothing".to_owned(),
            ));
        }
        for (idx, later) in symbols.iter().enumerate() {
            for earlier in symbols.iter().take(idx) {
                let overlap = earlier.selector == later.selector
                    && (earlier.mode.is_none()
                        || later.mode.is_none()
                        || earlier.mode == later.mode)
                    && (earlier.arch.is_none()
                        || later.arch.is_none()
                        || earlier.arch == later.arch);
                if overlap {
                    return bad(
                        later.line,
                        format!(
                            "this entry and the one at line {} both apply to `{}`; give each a different `mode` or `arch`",
                            earlier.line, later.selector
                        ),
                    );
                }
            }
        }
        Ok(Self {
            symbols,
            forbid_symbols,
            require_symbols,
            sha256: sha256::hex_digest(bytes),
        })
    }
}

#[allow(
    clippy::too_many_lines,
    reason = "one arm per policy key, then the checks between keys, read best in one place"
)]
fn symbol_rule(table: &toml::Table) -> Result<SymbolRule, PolicyError> {
    let mut name = None;
    let mut prefix = None;
    let mut drops = None;
    let mut min_wipe_ops = None;
    let mut target_line = None;
    let mut profile_line = None;
    let mut rule = SymbolRule {
        selector: Selector::Name(String::new()),
        arch: None,
        mode: None,
        forbid_division: false,
        no_float_div: false,
        forbid_mnemonics: Vec::new(),
        no_branches: false,
        allow_loop_back_edges: false,
        slice_ct_eq: false,
        fixed_addresses: false,
        timing_profile: None,
        min_memset_bytes: 0,
        min_wipe_bytes: 0,
        required_zero_ranges: Vec::new(),
        wipe_target: WipeTarget::Arg(0),
        require_wipe_in_loop: false,
        require_call_in_loop: None,
        require_wipe: false,
        min_wipe_ops: 1,
        min_barriers: 0,
        wipe_calls: Vec::new(),
        allow_inlined: false,
        all_matches: false,
        follow_calls: false,
        allow_callees: Vec::new(),
        line: table.line,
    };
    let mut branch_key = false;
    for entry in &table.entries {
        match entry.key.as_str() {
            "name" => name = Some(as_str(entry)?.to_owned()),
            "drop_impls" => drops = Some(as_str(entry)?.to_owned()),
            "prefix" => prefix = Some(as_str(entry)?.to_owned()),
            "arch" => {
                let text = as_str(entry)?;
                let Some(arch) = Arch::from_name(text) else {
                    return bad(
                        entry.line,
                        format!(
                            "unknown arch `{text}` (use \"x86_64\", \"aarch64\" or \"riscv64\")"
                        ),
                    );
                };
                rule.arch = Some(arch);
            }
            "mode" => {
                let text = as_str(entry)?;
                let Some(mode) = Mode::from_name(text) else {
                    return bad(
                        entry.line,
                        format!("unknown mode `{text}` (use \"asm\" or \"linked\")"),
                    );
                };
                rule.mode = Some(mode);
            }
            "forbid_division" => rule.forbid_division = as_bool(entry)?,
            "no_float_div" => rule.no_float_div = as_bool(entry)?,
            "slice_ct_eq" => rule.slice_ct_eq = as_bool(entry)?,
            "fixed_addresses" => rule.fixed_addresses = as_bool(entry)?,
            "timing_profile" => {
                let text = as_str(entry)?;
                let Some(profile) = TimingProfile::from_name(text) else {
                    return bad(
                        entry.line,
                        format!(
                            "unknown timing_profile `{text}` (use \"arm-dit\", \"intel-doit\" or \"riscv-zkt\")"
                        ),
                    );
                };
                rule.timing_profile = Some(profile);
                profile_line = Some(entry.line);
            }
            "require_wipe_in_loop" => rule.require_wipe_in_loop = as_bool(entry)?,
            "require_call_in_loop" => {
                let helper = as_str(entry)?;
                if helper.trim().is_empty() {
                    return bad(entry.line, "expected a helper name");
                }
                rule.require_call_in_loop = Some(helper.to_owned());
            }
            "min_memset_bytes" => {
                rule.min_memset_bytes = as_count(entry)?;
                if rule.min_memset_bytes == 0 {
                    return bad(entry.line, "`min_memset_bytes` must be at least 1");
                }
            }
            "min_wipe_bytes" => {
                rule.min_wipe_bytes = as_count(entry)?;
                if rule.min_wipe_bytes == 0 {
                    return bad(entry.line, "`min_wipe_bytes` must be at least 1");
                }
            }
            "required_zero_ranges" => rule.required_zero_ranges = as_ranges(entry)?,
            "wipe_target" => {
                let text = as_str(entry)?;
                let Some(target) = WipeTarget::from_name(text) else {
                    return bad(
                        entry.line,
                        format!(
                            "unknown wipe_target `{text}` (use \"arg0\" to \"arg5\", \"stack\" or \"any\")"
                        ),
                    );
                };
                rule.wipe_target = target;
                target_line = Some(entry.line);
            }
            "forbid_mnemonics" => {
                rule.forbid_mnemonics = as_names(entry)?
                    .iter()
                    .map(|mnemonic| mnemonic.trim().to_ascii_lowercase())
                    .collect();
            }
            "no_branches" | "forbid_branches" => {
                if branch_key {
                    return bad(
                        entry.line,
                        "duplicate branch policy (no_branches / forbid_branches)",
                    );
                }
                branch_key = true;
                rule.no_branches = as_bool(entry)?;
            }
            "allow_loop_back_edges" => rule.allow_loop_back_edges = as_bool(entry)?,
            "require_wipe" => rule.require_wipe = as_bool(entry)?,
            "min_wipe_ops" => min_wipe_ops = Some((as_count(entry)?, entry.line)),
            "min_barriers" => rule.min_barriers = as_count(entry)?,
            "wipe_calls" => rule.wipe_calls = as_names(entry)?,
            "allow_inlined" => rule.allow_inlined = as_bool(entry)?,
            "all_matches" => rule.all_matches = as_bool(entry)?,
            "follow_calls" => rule.follow_calls = as_bool(entry)?,
            "allow_callees" => rule.allow_callees = as_names(entry)?,
            other => return bad(entry.line, format!("unknown key `{other}`")),
        }
    }
    rule.selector = match (name, prefix, drops) {
        (Some(name), None, None) => {
            if name.trim().is_empty() || name != name.trim() {
                return bad(table.line, "`name` is empty or has spaces around it");
            }
            Selector::Name(name)
        }
        (None, Some(prefix), None) => Selector::Prefix(prefix),
        (None, None, Some(path)) => {
            let path = path.strip_suffix("::").unwrap_or(&path);
            if path.split("::").any(|p| p.is_empty() || p.trim() != p) {
                return bad(
                    table.line,
                    "expected a crate or module path in `drop_impls`",
                );
            }
            Selector::DropImpls(path.to_owned())
        }
        (None, None, None) => {
            return bad(
                table.line,
                "the entry needs a `name` or a `prefix` or `drop_impls`",
            );
        }
        _ => return bad(table.line, "give one selector, not both or all three"),
    };
    if let Some((floor, line)) = min_wipe_ops {
        if floor == 0 {
            return bad(line, "`min_wipe_ops` must be at least 1");
        }
        rule.min_wipe_ops = floor;
    }
    let no_rule = !rule.forbid_division
        && !rule.no_float_div
        && rule.forbid_mnemonics.is_empty()
        && !rule.slice_ct_eq
        && !rule.fixed_addresses
        && rule.timing_profile.is_none()
        && !rule.no_branches
        && !rule.require_wipe;
    if no_rule {
        return bad(
            table.line,
            format!(
                "the entry for `{}` turns no rule on (set forbid_division, forbid_mnemonics, no_branches, slice_ct_eq, fixed_addresses, timing_profile or require_wipe)",
                rule.selector
            ),
        );
    }
    if let (Some(profile), Some(arch)) = (rule.timing_profile, rule.arch)
        && profile.arch() != Some(arch)
    {
        return bad(
            profile_line.unwrap_or(table.line),
            format!("`timing_profile = \"{profile}\"` does not apply to `arch = \"{arch}\"`"),
        );
    }
    if rule.allow_loop_back_edges && !rule.no_branches {
        return bad(
            table.line,
            "`allow_loop_back_edges` needs `no_branches = true`",
        );
    }
    if rule.slice_ct_eq && rule.no_branches {
        return bad(table.line, "choose either `slice_ct_eq` or `no_branches`");
    }
    if let Some(line) = target_line
        && rule.min_wipe_bytes == 0
        && rule.required_zero_ranges.is_empty()
    {
        return bad(
            line,
            "`wipe_target` needs `min_wipe_bytes` or `required_zero_ranges`",
        );
    }
    let wipe_detail = rule.min_memset_bytes > 0
        || rule.min_wipe_bytes > 0
        || !rule.required_zero_ranges.is_empty()
        || rule.require_wipe_in_loop
        || rule.require_call_in_loop.is_some()
        || min_wipe_ops.is_some()
        || rule.min_barriers > 0
        || !rule.wipe_calls.is_empty();
    if wipe_detail && !rule.require_wipe {
        return bad(table.line, "wipe options need `require_wipe = true`");
    }
    if rule.all_matches && !matches!(rule.selector, Selector::Name(_)) {
        return bad(
            table.line,
            "`all_matches` goes with `name`; a group selector always checks every match",
        );
    }
    if !rule.allow_callees.is_empty() && !rule.follow_calls {
        return bad(table.line, "`allow_callees` needs `follow_calls = true`");
    }
    if rule.follow_calls && !rule.has_ct_rules() {
        return bad(
            table.line,
            "`follow_calls` needs at least one constant-time rule (forbid_division, no_float_div, forbid_mnemonics, no_branches, slice_ct_eq, fixed_addresses, or timing_profile)",
        );
    }
    Ok(rule)
}

#[cfg(test)]
mod tests {
    use super::{Policy, Selector, WipeTarget};
    use crate::model::{Arch, Mode};

    const GOOD: &str = r#"
version = 1

[[symbol]]
name = "a::select"
forbid_division = true
no_branches = true
allow_loop_back_edges = true
forbid_mnemonics = ["DIVSD", "fdiv"]

[[symbol]]
name = "a::wipe"
mode = "linked"
arch = "aarch64"
require_wipe = true
min_wipe_ops = 4
wipe_calls = ["memset", "a::zero"]
allow_inlined = true

[[symbol]]
name = "a::wipe"
mode = "asm"
require_wipe = true
min_barriers = 1

[[symbol]]
prefix = "a::"
forbid_division = true
"#;

    #[test]
    fn reads_a_full_policy() {
        let policy = Policy::parse(GOOD.as_bytes()).unwrap();
        assert_eq!(policy.symbols.len(), 4);
        assert_eq!(policy.sha256.len(), 64);
        let select = &policy.symbols[0];
        assert_eq!(select.selector, Selector::Name("a::select".into()));
        assert!(select.forbid_division && select.no_branches && select.allow_loop_back_edges);
        assert_eq!(select.forbid_mnemonics, ["divsd", "fdiv"]);
        assert!(select.applies(Mode::Asm, Arch::X86_64));
        let wipe = &policy.symbols[1];
        assert_eq!(wipe.min_wipe_ops, 4);
        assert!(wipe.allow_inlined);
        assert!(wipe.applies(Mode::Linked, Arch::Aarch64));
        assert!(!wipe.applies(Mode::Linked, Arch::X86_64));
        assert!(!wipe.applies(Mode::Asm, Arch::Aarch64));
        assert_eq!(wipe.scope(), "mode = \"linked\", arch = \"aarch64\"");
        assert_eq!(policy.symbols[2].min_wipe_ops, 1);
        assert_eq!(policy.symbols[3].selector, Selector::Prefix("a::".into()));
    }

    #[test]
    fn refuses_malformed_policies() {
        let entry = |body: &str| format!("version = 1\n[[symbol]]\n{body}\n");
        for (text, needle) in [
            (String::new(), "missing `version"),
            (
                "version = 2\n[[symbol]]\nname='a'\nno_branches=true\n".into(),
                "unsupported policy version",
            ),
            ("version = 1\n".into(), "would check nothing"),
            ("version = 1\nextra = 1\n".into(), "unknown key `extra`"),
            (
                "version = 1\n[other]\nx = 1\n".into(),
                "unknown table `other`",
            ),
            (
                "version = 1\n[symbol]\nname = 'a'\n".into(),
                "unknown table `symbol`",
            ),
            (entry("name = 'a'"), "turns no rule on"),
            (entry("no_branches = true"), "needs a `name` or a `prefix`"),
            (
                entry("name = 'a'\nprefix = 'a'\nno_branches = true"),
                "not both",
            ),
            (entry("name = ' a'\nno_branches = true"), "spaces around"),
            (
                entry("name = 'a'\nno_branches = 1"),
                "must be true or false",
            ),
            (
                entry("name = 'a'\nno_branchez = true"),
                "unknown key `no_branchez`",
            ),
            (
                entry("name = 'a'\nforbid_division = true\nallow_loop_back_edges = true"),
                "needs `no_branches",
            ),
            (
                entry("name = 'a'\nforbid_division = true\nmin_wipe_ops = 2"),
                "need `require_wipe",
            ),
            (
                entry("name = 'a'\nrequire_wipe = true\nmin_wipe_ops = 0"),
                "at least 1",
            ),
            (
                entry("name = 'a'\nrequire_wipe = true\nmin_wipe_ops = -1"),
                "between 0 and",
            ),
            (
                entry("name = 'a'\nrequire_wipe = true\nwipe_calls = 'memset'"),
                "array of strings",
            ),
            (
                entry("name = 'a'\nrequire_wipe = true\nwipe_calls = ['']"),
                "empty name",
            ),
            (
                entry("name = 'a'\nno_branches = true\narch = 'riscv32'"),
                "unknown arch",
            ),
            (
                entry("name = 'a'\nno_branches = true\nmode = 'both'"),
                "unknown mode",
            ),
            (
                entry("prefix = 'a'\nno_branches = true\nall_matches = true"),
                "goes with `name`",
            ),
            (
                entry(
                    "name = 'a'\nno_branches = true\n[[symbol]]\nname = 'a'\nforbid_division = true",
                ),
                "both apply to `a`",
            ),
            (
                entry(
                    "name = 'a'\nno_branches = true\nmode = 'asm'\n[[symbol]]\nname = 'a'\nforbid_division = true\narch = 'x86_64'",
                ),
                "both apply to `a`",
            ),
            (
                entry("name = 'a'\nno_branches = true\nx = {}"),
                "inline tables",
            ),
        ] {
            let error = Policy::parse(text.as_bytes()).unwrap_err();
            assert!(
                error.0.contains(needle),
                "{text:?} gave {error}, wanted {needle}"
            );
        }
        assert!(
            Policy::parse(&[0xff, 0xfe])
                .unwrap_err()
                .0
                .contains("UTF-8")
        );
    }

    #[test]
    fn reads_byte_floors() {
        let entry = |body: &str| format!("version = 1\n[[symbol]]\nname = 'a'\n{body}\n");
        let rule = |body: &str| Policy::parse(entry(body).as_bytes()).map(|p| p.symbols[0].clone());
        let plain = rule("require_wipe = true\nmin_wipe_bytes = 32").unwrap();
        assert_eq!(
            (plain.min_wipe_bytes, plain.wipe_target),
            (32, WipeTarget::Arg(0))
        );
        for (name, target) in [
            ("arg0", WipeTarget::Arg(0)),
            ("arg5", WipeTarget::Arg(5)),
            ("stack", WipeTarget::Stack),
            ("any", WipeTarget::Any),
        ] {
            let parsed = rule(&format!(
                "require_wipe = true\nmin_wipe_bytes = 8\nwipe_target = '{name}'"
            ))
            .unwrap();
            assert_eq!(parsed.wipe_target, target);
            assert_eq!(target.to_string(), name);
        }
        for (body, needle) in [
            ("require_wipe = true\nmin_wipe_bytes = 0", "at least 1"),
            (
                "no_branches = true\nmin_wipe_bytes = 8",
                "need `require_wipe",
            ),
            (
                "require_wipe = true\nwipe_target = 'arg0'",
                "needs `min_wipe_bytes",
            ),
            (
                "require_wipe = true\nmin_wipe_bytes = 8\nwipe_target = 'arg6'",
                "unknown wipe_target",
            ),
            (
                "require_wipe = true\nmin_wipe_bytes = 8\nwipe_target = 'arg01'",
                "unknown wipe_target",
            ),
            (
                "require_wipe = true\nmin_wipe_bytes = 8\nwipe_target = 'heap'",
                "unknown wipe_target",
            ),
        ] {
            let error = rule(body).unwrap_err();
            assert!(error.0.contains(needle), "{body:?} gave {error}");
        }
    }

    #[test]
    fn scoped_entries_for_one_name_do_not_collide() {
        let text = "version = 1\n[[symbol]]\nname = 'a'\nmode = 'asm'\nno_branches = true\n\
                    [[symbol]]\nname = 'a'\nmode = 'linked'\nno_branches = true\n";
        assert_eq!(Policy::parse(text.as_bytes()).unwrap().symbols.len(), 2);
    }

    #[test]
    fn reads_fixed_addresses_zero_ranges_and_timing_profiles() {
        use super::TimingProfile;
        let entry = |body: &str| format!("version = 1\n[[symbol]]\nname = 'a'\n{body}\n");
        let rule = |body: &str| Policy::parse(entry(body).as_bytes()).map(|p| p.symbols[0].clone());

        let fixed = rule("fixed_addresses = true").unwrap();
        assert!(fixed.fixed_addresses);

        let ranges = rule(
            "require_wipe = true\nrequired_zero_ranges = ['0..32', '64..96']\nwipe_target = 'arg1'",
        )
        .unwrap();
        assert_eq!(ranges.required_zero_ranges, vec![(0, 32), (64, 96)]);
        assert_eq!(ranges.wipe_target, WipeTarget::Arg(1));

        let neg =
            rule("require_wipe = true\nrequired_zero_ranges = ['-32..0']\nwipe_target = 'stack'")
                .unwrap();
        assert_eq!(neg.required_zero_ranges, vec![(-32, 0)]);

        for (name, expected) in [
            ("arm-dit", TimingProfile::ArmDit),
            ("intel-doit", TimingProfile::IntelDoit),
            ("riscv-zkt", TimingProfile::RiscvZkt),
        ] {
            let parsed = rule(&format!("timing_profile = '{name}'")).unwrap();
            assert_eq!(parsed.timing_profile, Some(expected));
            assert_eq!(expected.to_string(), name);
        }

        for (body, needle) in [
            (
                "require_wipe = true\nrequired_zero_ranges = []",
                "at least one range",
            ),
            (
                "require_wipe = true\nrequired_zero_ranges = ['32']",
                "lo..hi",
            ),
            (
                "require_wipe = true\nrequired_zero_ranges = ['32..32']",
                "start < end",
            ),
            (
                "require_wipe = true\nrequired_zero_ranges = ['32..0']",
                "start < end",
            ),
            (
                "require_wipe = true\nrequired_zero_ranges = ['a..b']",
                "integer byte bounds",
            ),
            (
                "no_branches = true\nrequired_zero_ranges = ['0..32']",
                "need `require_wipe",
            ),
            ("timing_profile = 'bogus'", "unknown timing_profile"),
            (
                "arch = 'x86_64'\ntiming_profile = 'arm-dit'",
                "does not apply to `arch = \"x86_64\"`",
            ),
            (
                "arch = 'aarch64'\ntiming_profile = 'intel-doit'",
                "does not apply to `arch = \"aarch64\"`",
            ),
            (
                "arch = 'x86_64'\ntiming_profile = 'riscv-zkt'",
                "does not apply to `arch = \"x86_64\"`",
            ),
        ] {
            let error = rule(body).unwrap_err();
            assert!(error.0.contains(needle), "{body:?} gave {error}");
        }
    }

    #[test]
    fn reads_artifact_symbol_closure_follow_calls_and_glob_match() {
        use super::glob_match;

        assert!(glob_match("memcmp", "memcmp"));
        assert!(!glob_match("memcmp", "wmemcmp"));
        assert!(glob_match("*memcmp*", "__memcmp_avx2"));
        assert!(glob_match("crypto::*", "crypto::aes::encrypt"));
        assert!(glob_match("*div*", "__udivti3"));
        assert!(!glob_match("*_div*", "__udivti3"));
        assert!(glob_match("*_div*", "__divti3"));
        assert!(glob_match("a*b*c", "axxxbyyyc"));
        assert!(!glob_match("a*b*c", "axxxbyyy"));
        assert!(glob_match("*", ""));

        // [artifact] table without [[symbol]] is valid.
        let art = Policy::parse(
            b"version = 1\n[artifact]\nforbid_symbols = ['memcmp', '*aes*']\nrequire_symbols = ['main']\n",
        )
        .unwrap();
        assert_eq!(art.symbols.len(), 0);
        assert_eq!(art.forbid_symbols, ["memcmp", "*aes*"]);
        assert_eq!(art.require_symbols, ["main"]);

        // Top-level keys also work.
        let top = Policy::parse(b"version = 1\nforbid_symbols = ['bcmp']\n").unwrap();
        assert_eq!(top.forbid_symbols, ["bcmp"]);

        // Duplicate top-level + [artifact] rejected.
        assert!(
            Policy::parse(
                b"version = 1\nforbid_symbols = ['a']\n[artifact]\nforbid_symbols = ['b']\n"
            )
            .unwrap_err()
            .0
            .contains("already set")
        );

        // follow_calls + allow_callees on [[symbol]]
        let fc = Policy::parse(
            b"version = 1\n[[symbol]]\nname = 'entry'\nforbid_division = true\nfollow_calls = true\nallow_callees = ['core::hint::*']\n",
        )
        .unwrap();
        assert!(fc.symbols[0].follow_calls);
        assert_eq!(fc.symbols[0].allow_callees, ["core::hint::*"]);

        // allow_callees without follow_calls fails; follow_calls with wipe-only fails.
        assert!(
            Policy::parse(
                b"version = 1\n[[symbol]]\nname = 'a'\nforbid_division = true\nallow_callees = ['x']\n"
            )
            .unwrap_err()
            .0
            .contains("needs `follow_calls = true`")
        );
        assert!(
            Policy::parse(
                b"version = 1\n[[symbol]]\nname = 'a'\nrequire_wipe = true\nfollow_calls = true\n"
            )
            .unwrap_err()
            .0
            .contains("needs at least one constant-time rule")
        );
    }
}
