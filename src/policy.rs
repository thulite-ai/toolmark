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
    /// The object `min_wipe_bytes` counts (`arg0` when not given).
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
    /// 1-based line of the entry's header in the policy file.
    pub line: usize,
}

impl SymbolRule {
    /// Whether the entry applies to a run in `mode` on `arch`.
    #[must_use]
    pub fn applies(&self, mode: Mode, arch: Arch) -> bool {
        self.mode.is_none_or(|m| m == mode) && self.arch.is_none_or(|a| a == arch)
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

impl Policy {
    /// Reads and validates the bytes of a policy file.
    ///
    /// # Errors
    /// Returns the first thing wrong with the file.
    pub fn parse(bytes: &[u8]) -> Result<Self, PolicyError> {
        let Ok(text) = std::str::from_utf8(bytes) else {
            return Err(PolicyError("the file is not UTF-8 text".to_owned()));
        };
        let doc = toml::parse(text)?;
        let mut version = None;
        let mut symbols = Vec::new();
        for table in &doc.tables {
            if table.name.is_empty() {
                for entry in &table.entries {
                    if entry.key != "version" {
                        return bad(entry.line, format!("unknown key `{}`", entry.key));
                    }
                    match entry.value {
                        Value::Int(number) => version = Some((number, entry.line)),
                        _ => return bad(entry.line, "`version` must be an integer"),
                    }
                }
            } else if table.name == "symbol" && table.is_array {
                symbols.push(symbol_rule(table)?);
            } else {
                return bad(
                    table.line,
                    format!(
                        "unknown table `{}` (the only table is `[[symbol]]`)",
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
        if symbols.is_empty() {
            return Err(PolicyError(
                "the policy has no `[[symbol]]` entry, so it would check nothing".to_owned(),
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
        min_memset_bytes: 0,
        min_wipe_bytes: 0,
        wipe_target: WipeTarget::Arg(0),
        require_wipe_in_loop: false,
        require_call_in_loop: None,
        require_wipe: false,
        min_wipe_ops: 1,
        min_barriers: 0,
        wipe_calls: Vec::new(),
        allow_inlined: false,
        all_matches: false,
        line: table.line,
    };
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
                        format!("unknown arch `{text}` (use \"x86_64\" or \"aarch64\")"),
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
            "no_branches" => rule.no_branches = as_bool(entry)?,
            "allow_loop_back_edges" => rule.allow_loop_back_edges = as_bool(entry)?,
            "require_wipe" => rule.require_wipe = as_bool(entry)?,
            "min_wipe_ops" => min_wipe_ops = Some((as_count(entry)?, entry.line)),
            "min_barriers" => rule.min_barriers = as_count(entry)?,
            "wipe_calls" => rule.wipe_calls = as_names(entry)?,
            "allow_inlined" => rule.allow_inlined = as_bool(entry)?,
            "all_matches" => rule.all_matches = as_bool(entry)?,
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
        && !rule.no_branches
        && !rule.require_wipe;
    if no_rule {
        return bad(
            table.line,
            format!(
                "the entry for `{}` turns no rule on (set forbid_division, forbid_mnemonics, no_branches, slice_ct_eq or require_wipe)",
                rule.selector
            ),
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
    {
        return bad(line, "`wipe_target` needs `min_wipe_bytes`");
    }
    let wipe_detail = rule.min_memset_bytes > 0
        || rule.min_wipe_bytes > 0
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
                entry("name = 'a'\nno_branches = true\narch = 'riscv64'"),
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
}
