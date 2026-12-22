//! The two inspection modes: resolve the policy's symbols in the input, read
//! their instructions, apply the rules, and build the report.
//!
//! Both modes share one planning step, which decides for every policy entry whether it
//! applies to the run and which functions it selects, and both hand
//! [`crate::rules::check`] the same [`Body`] model.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::Path;

mod follow;

use follow::{Code, Root, follow};

use crate::asm::{self, AsmFunction};
use crate::binsym::{self, BinaryKind, BinarySymbol, BinarySymbols};
use crate::demangle::{display, plain_target, spellings};
use crate::model::{Arch, Body, Format, InputKind, Insn, Mode};
use crate::objdump::{self, Decoded, Range, RangeDump, Symbol};
use crate::policy::{Policy, Selector, SymbolRule, glob_match};
use crate::report::{Input, Report, SymbolReport, count};
use crate::rules::{self, BranchKind, Check, Finding};
use crate::sha256;
use crate::split::{self, Tie};

/// One symbol audited by artifact-wide `forbid_symbols` / `require_symbols`.
struct AuditedSymbol {
    raw: String,
    module: Option<String>,
    section: String,
    defined: bool,
    format: Format,
}

impl AuditedSymbol {
    fn of_file(symbol: &BinarySymbol, format: Format) -> Self {
        // The import and export tables of a program hold the plain name.
        let imported = symbol.module.is_some() && symbol.section != binsym::IMPORT_MEMBER;
        let plain = imported || symbol.section == "export";
        Self {
            raw: symbol.name.clone(),
            module: symbol.module.clone(),
            section: symbol.section.clone(),
            defined: symbol.defined,
            format: if plain { Format::Elf } else { format },
        }
    }
}

/// An audited symbol with everything a pattern may call it.
struct Named<'a> {
    symbol: &'a AuditedSymbol,
    /// Every raw name that leads to it, such as `memcpy@GLIBC_2.14` and
    /// `memcpy@GLIBC_2.2.5`.
    raw: Vec<&'a str>,
    /// Its other spellings.
    spellings: Vec<String>,
}

impl<'a> Named<'a> {
    fn new(symbol: &'a AuditedSymbol) -> Self {
        let plain = plain_target(&symbol.raw);
        let mut spellings = spellings(plain, symbol.format);
        if let Some(module) = &symbol.module {
            spellings.push(format!("{module}::{plain}"));
        }
        Self {
            symbol,
            raw: vec![&symbol.raw],
            spellings,
        }
    }

    /// The raw name under which `pattern` finds this symbol.
    fn found_by(&self, pattern: &str) -> Option<&'a str> {
        let module = self.symbol.module.as_deref();
        let matches = |raw: &&str| {
            glob_match(pattern, raw)
                || module.is_some_and(|module| glob_match(pattern, &format!("{module}::{raw}")))
        };
        let spelled = self.spellings.iter().any(|name| glob_match(pattern, name));
        let raw = self.raw.iter().copied();
        raw.clone()
            .find(|raw| matches(raw))
            .or_else(|| raw.take(1).find(|_| spelled))
    }

    /// The name to show for a symbol found as `raw`.
    fn shown(&self, raw: &str) -> String {
        let shown = display(plain_target(raw), self.symbol.format);
        match &self.symbol.module {
            Some(module) => format!("{module}::{shown}"),
            None => shown,
        }
    }
}

/// A function a policy entry can select.
struct Candidate {
    /// Its raw names (more than one when several symbols share the code).
    raw: Vec<String>,
    /// Every spelling a policy may use for any of its names.
    spellings: Vec<String>,
    /// The archive member or the assembly file it is in.
    home: String,
    /// Where it is, for messages.
    place: String,
}

impl Candidate {
    fn new(raw: Vec<String>, format: Format, home: &str, place: String) -> Self {
        let mut all: Vec<String> = raw
            .iter()
            .flat_map(|name| spellings(name, format))
            .collect();
        all.sort();
        all.dedup();
        Self {
            raw,
            spellings: all,
            home: home.to_owned(),
            place,
        }
    }

    /// Every function that this one was made from according to its names, with
    /// what it is to them.
    fn origins(&self) -> impl Iterator<Item = ((&str, &str), Tie)> {
        self.raw
            .iter()
            .flat_map(|raw| split::origins(raw))
            .map(|(origin, tie)| ((self.home.as_str(), origin), tie))
    }

    /// Its names, each with the place they are unique in.
    fn names(&self) -> impl Iterator<Item = (&str, &str)> {
        self.raw
            .iter()
            .map(|raw| (self.home.as_str(), raw.as_str()))
    }

    fn matches(&self, selector: &Selector) -> bool {
        self.spellings.iter().any(|s| selector.matches(s))
    }

    /// The name to show: the one the selector matched, when there are
    /// several names for the same code.
    fn shown(&self, format: Format, selector: &Selector) -> String {
        let matched = self.raw.iter().find(|raw| {
            spellings(raw, format)
                .iter()
                .any(|spelling| selector.matches(spelling))
        });
        matched
            .or_else(|| self.raw.first())
            .map_or_else(String::new, |raw| display(raw, format))
    }
}

fn entry_text(rule: &SymbolRule) -> String {
    let scope = rule.scope();
    if scope.is_empty() {
        format!("`{}` (policy line {})", rule.selector, rule.line)
    } else {
        format!("`{}` (policy line {}, {scope})", rule.selector, rule.line)
    }
}

/// Decides which candidates each applicable policy entry selects, recording
/// absent, ambiguous and out-of-scope entries in `report`. Returns pairs of
/// (index into the policy, index into `candidates`).
fn plan(policy: &Policy, candidates: &[Candidate], report: &mut Report) -> Vec<(usize, usize)> {
    let input = match report.mode {
        Mode::Asm => "assembly",
        Mode::Linked => "linked artifact",
    };
    let mut pairs = Vec::new();
    let mut applicable = 0_usize;
    for (rule_idx, rule) in policy.symbols.iter().enumerate() {
        if !rule.applies(report.mode, report.arch) {
            report.out_of_scope.push(entry_text(rule));
            continue;
        }
        applicable = applicable.saturating_add(1);
        if let Some(problem) = rules::unsupported_in_run(rule, report.mode, report.arch) {
            report.errors.push(problem);
            continue;
        }
        let selected = select(candidates, &rule.selector);
        if selected.is_empty() {
            if rule.allow_inlined {
                report.not_checked.push(format!(
                    "{}: not present in {input}, not checked (inlined or removed; allow_inlined = true, policy line {})",
                    rule.selector, rule.line
                ));
            } else {
                report.errors.push(format!(
                    "{}: not present in {input}, not checked (policy line {}; if the symbol may be inlined away, say so with allow_inlined = true)",
                    rule.selector, rule.line
                ));
            }
            continue;
        }
        let one_expected = matches!(rule.selector, Selector::Name(_)) && !rule.all_matches;
        if one_expected && selected.len() > 1 {
            let places: Vec<String> = selected
                .iter()
                .filter_map(|idx| candidates.get(*idx))
                .map(|candidate| format!("{} at {}", candidate.raw.join(" = "), candidate.place))
                .collect();
            report.errors.push(format!(
                "{}: ambiguous, the name matches {} different functions in the {input} ({}); name one exactly, or set all_matches = true to check each (policy line {})",
                rule.selector,
                selected.len(),
                places.join("; "),
                rule.line
            ));
            continue;
        }
        pairs.extend(selected.into_iter().map(|idx| (rule_idx, idx)));
    }
    if applicable == 0 && policy.forbid_symbols.is_empty() && policy.require_symbols.is_empty() {
        report.errors.push(format!(
            "no policy entry applies to this run (mode {}, arch {})",
            report.mode, report.arch
        ));
    }
    note_copies(candidates, &pairs, report);
    pairs
}

/// The functions that `selector` names. A part such as `f.cold` is checked with
/// `f` and does not count beside it.
fn select(candidates: &[Candidate], selector: &Selector) -> Vec<usize> {
    let matching = candidates.iter().enumerate();
    let mut found: Vec<(usize, &Candidate)> = matching
        .filter(|(_, candidate)| candidate.matches(selector))
        .collect();
    let names: BTreeSet<(&str, &str)> = found.iter().flat_map(|(_, c)| c.names()).collect();
    found.retain(|(_, candidate)| {
        !candidate
            .origins()
            .any(|(origin, tie)| tie == Tie::Part && names.contains(&origin))
    });
    found.into_iter().map(|(idx, _)| idx).collect()
}

/// A compiler can make a changed copy of a function and call that one. Says so
/// when no policy entry checks the copy.
fn note_copies(candidates: &[Candidate], pairs: &[(usize, usize)], report: &mut Report) {
    let checked: BTreeSet<usize> = pairs.iter().map(|(_, idx)| *idx).collect();
    let selected = checked.iter().filter_map(|idx| candidates.get(*idx));
    let names: BTreeSet<(&str, &str)> = selected.flat_map(Candidate::names).collect();
    for (idx, candidate) in candidates.iter().enumerate() {
        let copied = |((_, origin), tie)| match tie {
            Tie::Copy if names.contains(&(candidate.home.as_str(), origin)) => Some(origin),
            _ => None,
        };
        if !checked.contains(&idx)
            && let Some(origin) = candidate.origins().find_map(copied)
        {
            report.warnings.push(format!(
                "`{}` is a changed copy of `{origin}` that the compiler made, and no policy entry checks it",
                candidate.raw.join("` = `")
            ));
        }
    }
}

#[allow(
    clippy::too_many_lines,
    reason = "forbid_symbols and require_symbols share the deduplicated symbol inventory"
)]
fn audit_symbol_closure(
    policy: &Policy,
    symbols: &[AuditedSymbol],
    source_label: &str,
    report: &mut Report,
) {
    if policy.forbid_symbols.is_empty() && policy.require_symbols.is_empty() {
        return;
    }
    let mut seen: BTreeMap<(&str, Option<&str>, bool), usize> = BTreeMap::new();
    let mut deduped: Vec<Named<'_>> = Vec::new();
    for sym in symbols.iter().filter(|sym| !sym.raw.is_empty()) {
        let key = (plain_target(&sym.raw), sym.module.as_deref(), sym.defined);
        let at = *seen.entry(key).or_insert(deduped.len());
        match deduped.get_mut(at) {
            Some(named) if named.raw.contains(&sym.raw.as_str()) => {}
            Some(named) => named.raw.push(&sym.raw),
            None => deduped.push(Named::new(sym)),
        }
    }
    if deduped.is_empty() {
        report.errors.push(format!(
            "{source_label} has no symbols (stripped?), so artifact symbol-closure rules (forbid_symbols / require_symbols) cannot be verified"
        ));
        return;
    }
    let defined_count = deduped.iter().filter(|s| s.symbol.defined).count();
    let undef_count = deduped.len().saturating_sub(defined_count);
    report.facts.push(format!(
        "symbol closure audited {} ({defined_count} defined, {undef_count} undefined/imported)",
        count(deduped.len(), "symbol")
    ));

    if !policy.forbid_symbols.is_empty() {
        let mut matched = 0_usize;
        let mut observed = Vec::new();
        for pattern in &policy.forbid_symbols {
            for named in &deduped {
                let Some(raw) = named.found_by(pattern) else {
                    continue;
                };
                matched = matched.saturating_add(1);
                let sym = named.symbol;
                let kind = if sym.defined {
                    "defined"
                } else {
                    "undefined/imported"
                };
                let label = named.shown(raw);
                report.failures.push(Finding {
                    symbol: label.clone(),
                    rule: "forbid_symbols",
                    at: format!("{source_label} ({})", sym.section),
                    instruction: raw.to_owned(),
                    detail: format!(
                        "forbidden symbol pattern `{pattern}` matched {kind} symbol `{label}`"
                    ),
                    source_file: None,
                    source_line: None,
                });
                observed.push(format!(
                    "MATCH `{pattern}` -> {label} ({kind}, {})",
                    sym.section
                ));
            }
        }
        report.artifact_checks.push(Check {
            rule: "forbid_symbols",
            passed: matched == 0,
            summary: format!(
                "{} across {} (patterns: {})",
                count(matched, "forbidden symbol match"),
                count(deduped.len(), "audited symbol"),
                policy.forbid_symbols.join(", ")
            ),
            observed,
            wipe_coverage: None,
        });
    }

    if !policy.require_symbols.is_empty() {
        let mut missing = 0_usize;
        let mut observed = Vec::new();
        for pattern in &policy.require_symbols {
            let mut hits = 0_usize;
            let mut first = String::new();
            for named in &deduped {
                if let Some(raw) = named.found_by(pattern) {
                    if hits == 0 {
                        first = named.shown(raw);
                    }
                    hits = hits.saturating_add(1);
                }
            }
            if hits == 0 {
                missing = missing.saturating_add(1);
                report.failures.push(Finding {
                    symbol: pattern.clone(),
                    rule: "require_symbols",
                    at: source_label.to_owned(),
                    instruction: pattern.clone(),
                    detail: format!(
                        "required symbol pattern `{pattern}` was not found across {}",
                        count(deduped.len(), "audited symbol")
                    ),
                    source_file: None,
                    source_line: None,
                });
                observed.push(format!("MISSING `{pattern}`"));
            } else {
                observed.push(format!(
                    "FOUND `{pattern}` ({}, e.g. `{first}`)",
                    count(hits, "match")
                ));
            }
        }
        let found = policy.require_symbols.len().saturating_sub(missing);
        report.artifact_checks.push(Check {
            rule: "require_symbols",
            passed: missing == 0,
            summary: format!(
                "{found} of {} found across {}",
                count(policy.require_symbols.len(), "required symbol pattern"),
                count(deduped.len(), "audited symbol")
            ),
            observed,
            wipe_coverage: None,
        });
    }
}

fn runs_past_end(shown: &str, insn: &Insn) -> String {
    format!(
        "{shown}: {}: `{}` can run past the end of the body into code that was not checked",
        insn.at,
        insn.text()
    )
}

/// Applies the policy to the functions that `pairs` selected: pairs of an index
/// into the policy and one into `candidates`. `code_of` reads the code of a
/// candidate or says why it cannot be read completely.
fn judge(
    policy: &Policy,
    report: &mut Report,
    format: Format,
    candidates: &[Candidate],
    pairs: &[(usize, usize)],
    mut code_of: impl FnMut(usize) -> Result<Code, Vec<String>>,
) {
    let mut codes: BTreeMap<usize, Result<Code, Vec<String>>> = BTreeMap::new();
    for (_, idx) in pairs {
        codes.entry(*idx).or_insert_with(|| code_of(*idx));
    }
    let mut broken = BTreeSet::new();
    let mut selected = Vec::new();
    for (rule_idx, idx) in pairs {
        let (Some(rule), Some(candidate), Some(code)) = (
            policy.symbols.get(*rule_idx),
            candidates.get(*idx),
            codes.get(idx),
        ) else {
            continue;
        };
        match code {
            Ok(code) => selected.push(Selected {
                cand_idx: *idx,
                rule,
                candidate,
                body: &code.body,
            }),
            Err(problems) if broken.insert(*idx) => {
                let shown = candidate.shown(format, &rule.selector);
                for problem in problems {
                    report.errors.push(format!("{shown}: {problem}"));
                }
            }
            Err(_) => {}
        }
    }
    let first = report.symbols.len();
    apply(report, format, candidates, &selected);
    let roots: Vec<Root<'_>> = selected
        .iter()
        .enumerate()
        .map(|(offset, item)| Root {
            report: first.saturating_add(offset),
            candidate: item.cand_idx,
            rule: item.rule,
        })
        .collect();
    drop(selected);
    follow(report, format, candidates, &roots, |idx| {
        codes.entry(idx).or_insert_with(|| code_of(idx)).clone()
    });
}

struct Selected<'p, 'b> {
    cand_idx: usize,
    rule: &'p SymbolRule,
    candidate: &'b Candidate,
    body: &'b Body,
}

// Start without delegated evidence. Only fully checked helpers may add
// evidence to the next pass. A cycle of empty helpers cannot bootstrap itself.
// Bind evidence to exact raw names, never to a shared demangled spelling.
fn apply(
    report: &mut Report,
    format: Format,
    candidates: &[Candidate],
    selected: &[Selected<'_, '_>],
) {
    let mut seen = BTreeSet::new();
    let mut ambiguous = BTreeSet::new();
    for name in candidates.iter().flat_map(|c| &c.raw) {
        if !seen.insert(name) {
            ambiguous.insert(name);
        }
    }
    let mut verified = BTreeSet::new();
    loop {
        let mut next = BTreeMap::new();
        let mut results = Vec::new();
        for Selected {
            rule,
            candidate,
            body,
            ..
        } in selected
        {
            let shown = candidate.shown(format, &rule.selector);
            let outcome =
                rules::check_with_helpers(report.arch, format, body, rule, &shown, &verified);
            if rule.require_wipe {
                for name in &candidate.raw {
                    if !ambiguous.contains(name) {
                        *next.entry(name.as_str()).or_insert(true) &= outcome.findings.is_empty();
                    }
                }
            }
            results.push((shown, outcome));
        }
        let before = verified.len();
        verified.extend(next.into_iter().filter_map(|(name, ok)| ok.then_some(name)));
        if verified.len() == before
            || !selected
                .iter()
                .any(|s| !s.rule.wipe_calls.is_empty() || s.rule.require_call_in_loop.is_some())
        {
            for (item, (shown, outcome)) in selected.iter().zip(results) {
                if outcome.incomplete {
                    report.errors.push(format!(
                        "{shown}: data-flow analysis exceeded its step limit"
                    ));
                }
                if let Some(insn) = rules::flow::runs_off_end(report.arch, item.body) {
                    report.errors.push(runs_past_end(&shown, insn));
                }
                report.symbols.push(SymbolReport {
                    entry: entry_text(item.rule),
                    shown,
                    raw: item.candidate.raw.clone(),
                    place: item.body.place.clone(),
                    instruction_count: item.body.insns.len(),
                    body: item.body.clone(),
                    timing_profile: item.rule.timing_profile,
                    checks: outcome.checks,
                });
                report.failures.extend(outcome.findings);
            }
            break;
        }
    }
}

fn finish(mut report: Report) -> Report {
    if report.symbols.is_empty()
        && report.artifact_checks.is_empty()
        && report.errors.is_empty()
        && report.failures.is_empty()
    {
        report
            .errors
            .push("no symbol was checked, so there is nothing to pass".to_owned());
    }
    report
}

fn new_report(
    mode: Mode,
    input_kind: InputKind,
    target: &str,
    arch: Arch,
    policy: &Policy,
    policy_path: &str,
) -> Report {
    Report {
        mode,
        input_kind,
        target: target.to_owned(),
        arch,
        inputs: Vec::new(),
        facts: Vec::new(),
        disassembler: None,
        caller_supplied_provenance: None,
        policy_path: policy_path.to_owned(),
        policy_sha256: policy.sha256.clone(),
        symbols: Vec::new(),
        artifact_checks: Vec::new(),
        warnings: Vec::new(),
        not_checked: Vec::new(),
        out_of_scope: Vec::new(),
        failures: Vec::new(),
        errors: Vec::new(),
    }
}

fn target_arch(target: &str) -> Result<Arch, String> {
    Arch::from_triple(target).ok_or_else(|| {
        format!(
            "unsupported target `{target}`: the rules cover x86_64, aarch64 and riscv64 targets"
        )
    })
}

/// Inspects compiler-emitted assembly. `files` holds each file's path, as
/// given, and its bytes.
///
/// # Errors
/// Returns a message when the target is not supported or a file is not text.
/// Everything else that goes wrong is an inspection error inside the report.
#[allow(
    clippy::too_many_lines,
    reason = "assembly parsing, symbol-closure audit, rule checks, and follow_calls run sequentially"
)]
pub fn inspect_asm(
    policy: &Policy,
    policy_path: &str,
    target: &str,
    files: &[(String, Vec<u8>)],
) -> Result<Report, String> {
    let arch = target_arch(target)?;
    let format = Format::from_triple(target);
    let mut report = new_report(
        Mode::Asm,
        InputKind::Assembly,
        target,
        arch,
        policy,
        policy_path,
    );
    report
        .facts
        .push(format!("assembly dialect: {} for {arch}", format.name()));
    let mut read: Vec<asm::AsmFile> = Vec::new();
    // Which file and which of its functions each candidate is.
    let mut functions: Vec<(usize, usize)> = Vec::new();
    let mut candidates: Vec<Candidate> = Vec::new();
    for (path, bytes) in files {
        report.inputs.push(Input {
            path: path.clone(),
            sha256: sha256::hex_digest(bytes),
        });
        let text = std::str::from_utf8(bytes)
            .map_err(|_| format!("{path}: the assembly file is not UTF-8 text"))?;
        let file = asm::read(arch, format, path, text);
        let before = candidates.len();
        for (piece, raw, place) in file.functions() {
            functions.push((read.len(), piece));
            candidates.push(Candidate::new(raw, format, path, place));
        }
        if candidates.len() == before {
            report
                .errors
                .push(format!("{path}: no function was found in the file"));
        }
        read.push(file);
    }
    if !policy.forbid_symbols.is_empty() || !policy.require_symbols.is_empty() {
        let audited = |raw: &str, defined: bool| AuditedSymbol {
            raw: raw.to_owned(),
            module: None,
            section: if defined { ".text" } else { "extern" }.to_owned(),
            defined,
            format,
        };
        let names = || candidates.iter().flat_map(|candidate| &candidate.raw);
        let defined: BTreeSet<&str> = names().map(|name| plain_target(name)).collect();
        let mut symbols: Vec<AuditedSymbol> = names().map(|name| audited(name, true)).collect();
        for file in &read {
            let outside = file.outside().into_iter();
            symbols.extend(
                outside
                    .filter(|name| !defined.contains(plain_target(name)))
                    .map(|name| audited(name, false)),
            );
        }
        audit_symbol_closure(policy, &symbols, "assembly", &mut report);
    }

    let pairs = plan(policy, &candidates, &mut report);
    judge(policy, &mut report, format, &candidates, &pairs, |idx| {
        let found = functions
            .get(idx)
            .and_then(|(file, piece)| Some(read.get(*file)?.function(*piece)));
        let Some(AsmFunction { body, problems }) = found else {
            return Err(vec![
                "the function was not found in the assembly".to_owned(),
            ]);
        };
        if !problems.is_empty() {
            return Err(problems);
        }
        if body.insns.is_empty() {
            return Err(vec![format!(
                "no instructions were found for the symbol at {}",
                body.place
            )]);
        }
        Ok(Code {
            body,
            callees: BTreeMap::new(),
        })
    });
    Ok(finish(report))
}

/// The triple of the machine `rustc` runs on, used when a linked run is not
/// told its target.
fn host_triple() -> Option<String> {
    let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
    let output = std::process::Command::new(rustc).arg("-vV").output().ok()?;
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .find_map(|line| line.strip_prefix("host: "))
        .map(|host| host.trim().to_owned())
}

/// Inspects a final linked artifact (an executable, a shared or static
/// library, or an object file) by running `llvm-objdump` on it.
///
/// # Errors
/// Returns a message when the artifact cannot be read, no disassembler is
/// found or it fails, or the artifact's format does not match the target.
/// Each of these is an inspection error; none can become a pass.
pub fn inspect_linked(
    policy: &Policy,
    policy_path: &str,
    target: Option<&str>,
    artifact: &Path,
    objdump_path: Option<&Path>,
) -> Result<Report, String> {
    inspect_linked_with_options(policy, policy_path, target, artifact, objdump_path, false)
}

/// As [`inspect_linked`], with optional `source_lines` correlation via
/// `llvm-objdump --line-numbers`.
///
/// # Errors
/// As [`inspect_linked`].
pub fn inspect_linked_with_options(
    policy: &Policy,
    policy_path: &str,
    target: Option<&str>,
    artifact: &Path,
    objdump_path: Option<&Path>,
    source_lines: bool,
) -> Result<Report, String> {
    let info = read_artifact(artifact)?;
    inspect_artifact(
        policy,
        policy_path,
        target,
        artifact,
        objdump_path,
        source_lines,
        info,
    )
}

pub(crate) fn read_artifact(artifact: &Path) -> Result<(Input, InputKind, Vec<u8>), String> {
    let path = artifact.display().to_string();
    let bytes = std::fs::read(artifact)
        .map_err(|error| format!("cannot read the artifact {path}: {error}"))?;
    let sha = sha256::hex_digest(&bytes);
    let kind = InputKind::from_artifact_bytes(&bytes);
    Ok((Input { path, sha256: sha }, kind, bytes))
}

fn inspect_binary_symbols_only(
    policy: &Policy,
    policy_path: &str,
    target: Option<&str>,
    input: Input,
    parsed: &BinarySymbols,
    source_lines: bool,
) -> Result<Report, String> {
    // No instruction is read, so any file with readable names will do. Where
    // the rules know no name for its architecture, the target says it.
    let named = target.and_then(Arch::from_triple);
    let arch = parsed.arch.or(named).unwrap_or(Arch::X86_64);
    let target_str = match (target, parsed.arch) {
        (Some(target), Some(arch)) if named != Some(arch) => {
            return Err(format!(
                "the artifact is {} but the target `{target}` does not name {arch}",
                parsed.format_label
            ));
        }
        (Some(target), _) => target.to_owned(),
        (None, _) if parsed.kind == BinaryKind::Wasm => "wasm32-unknown-unknown".to_owned(),
        (None, Some(arch)) => arch.name().to_owned(),
        (None, None) => parsed.format_label.clone(),
    };
    let mut report = new_report(
        Mode::Linked,
        parsed.input_kind,
        &target_str,
        arch,
        policy,
        policy_path,
    );
    report.inputs.push(input);
    report
        .facts
        .push(format!("file format: {}", parsed.format_label));
    report.facts.push(format!(
        "symbol reader: built-in zero-dep {} parser",
        parsed.kind.name()
    ));
    if parsed.kind == BinaryKind::Elf && !parsed.elf_has_symtab && parsed.elf_has_dynsym {
        note_unnamed(policy, &mut report, STRIPPED_ELF);
    }
    if source_lines {
        report.warnings.push(
            "--source-lines: no DWARF line info found; set [profile.release] debug = \"line-tables-only\""
                .to_owned(),
        );
    }
    let audited: Vec<AuditedSymbol> = parsed
        .symbols
        .iter()
        .map(|symbol| AuditedSymbol::of_file(symbol, parsed.name_format))
        .collect();
    audit_symbol_closure(policy, &audited, "symbol table", &mut report);
    Ok(finish(report))
}

const STRIPPED_ELF: &str = "ELF .symtab is absent (stripped); symbol closure audited .dynsym dynamic symbols only and does not cover stripped internal symbols";

/// Says which symbols the file no longer names. `forbid_symbols` cannot hold for
/// those, unless the policy accepts a stripped file.
fn note_unnamed(policy: &Policy, report: &mut Report, note: &str) {
    if policy.forbid_symbols.is_empty() || policy.allow_stripped {
        report.facts.push(format!("non-claim: {note}"));
        report.warnings.push(note.to_owned());
    } else {
        report.errors.push(format!(
            "{note}, so forbid_symbols cannot be verified. Inspect the file before it is stripped, or set allow_stripped = true (--allow-stripped) to check imports and exports only"
        ));
    }
}

/// Whether `symbol` marks a place where code and data meet (`$x`, `$d`) and
/// names neither.
fn is_mark(arch: Arch, symbol: &Symbol) -> bool {
    arch != Arch::X86_64 && !symbol.is_function && binsym::is_mapping_symbol(&symbol.name)
}

/// A symbol the reader could not read, or that has no name, may be the one a
/// closure rule forbids.
fn report_gaps(policy: &Policy, report: &mut Report, gaps: &binsym::Gaps) {
    for note in &gaps.unnamed {
        note_unnamed(policy, report, note);
    }
    for limit in &gaps.limits {
        report.facts.push(format!("non-claim: {limit}"));
    }
    for part in &gaps.unread {
        report.errors.push(format!(
            "{part}, so artifact symbol-closure rules cannot be verified"
        ));
    }
    if gaps.more > 0 {
        report.errors.push(format!(
            "{} of the symbol tables could not be read",
            count(gaps.more, "more part")
        ));
    }
}

pub(crate) fn inspect_artifact(
    policy: &Policy,
    policy_path: &str,
    target: Option<&str>,
    artifact: &Path,
    objdump_path: Option<&Path>,
    source_lines: bool,
    (input, mut input_kind, bytes): (Input, InputKind, Vec<u8>),
) -> Result<Report, String> {
    let mut gaps = binsym::Gaps::default();
    let bin_syms = binsym::parse_checked(&bytes, &mut gaps);
    let closure_rules = !policy.forbid_symbols.is_empty() || !policy.require_symbols.is_empty();
    if policy.symbols.is_empty()
        && closure_rules
        && let Some(parsed) = bin_syms.as_ref()
    {
        let mut report =
            inspect_binary_symbols_only(policy, policy_path, target, input, parsed, source_lines)?;
        report_gaps(policy, &mut report, &gaps);
        return Ok(report);
    }
    if !policy.symbols.is_empty()
        && let Some(parsed) = bin_syms.as_ref()
        && matches!(parsed.kind, BinaryKind::Pe | BinaryKind::Wasm)
    {
        return Err(format!(
            "disassembly rules (`[[symbol]]`) are not supported for {} artifacts (`{}`); only ELF and Mach-O support instruction disassembly, while PE and WebAssembly support artifact symbol-closure rules (`forbid_symbols` / `require_symbols`)",
            parsed.kind.name(),
            parsed.format_label
        ));
    }

    let objdump = objdump::find(objdump_path)?;
    let version = objdump::version(&objdump)?;
    if version.to_ascii_lowercase().contains("replay") {
        input_kind = InputKind::ReplayedListing;
    }
    let symbols = objdump::capture(&objdump, &["--syms"], Some(artifact))?;
    // Only dynamically linked files have these; a failure here loses the
    // names of calls through table slots, which can only make a wipe floor
    // harder to meet.
    let (dynamic, dynamic_note) =
        match objdump::capture(&objdump, &["--dynamic-reloc"], Some(artifact)) {
            Ok(text) => (text, "read"),
            Err(_) => (String::new(), "none readable"),
        };
    let (target, target_note) = match target {
        Some(target) => (target.to_owned(), "given with --target"),
        None => (
            host_triple().ok_or_else(|| {
                "no --target was given and the host triple could not be read from `rustc -vV`; pass --target".to_owned()
            })?,
            "the host of rustc; pass --target to state it",
        ),
    };
    let disasm_args = if source_lines {
        objdump::DISASSEMBLE_SOURCE_LINE_ARGS
    } else {
        objdump::DISASSEMBLE_ARGS
    };
    let facts = vec![
        format!("target source: {target_note}"),
        format!("disassembler: {} ({version})", objdump.display()),
        format!(
            "disassembler runs: --syms, --dynamic-reloc ({dynamic_note}), {}",
            disasm_args.join(" ")
        ),
    ];
    let mut report = inspect_linked_text_internal(
        policy,
        policy_path,
        &target,
        input_kind,
        input,
        facts,
        &symbols,
        &dynamic,
        bin_syms.as_ref(),
        |ranges| objdump::disassemble_with_source_lines(&objdump, artifact, ranges, source_lines),
    )?;
    if closure_rules {
        report_gaps(policy, &mut report, &gaps);
    }
    if source_lines && !report.symbols.is_empty() {
        let has_source_lines = report
            .symbols
            .iter()
            .any(|sym| sym.body.insns.iter().any(|i| i.source_file.is_some()));
        if !has_source_lines {
            report.warnings.push(
                "--source-lines: no DWARF line info found; set [profile.release] debug = \"line-tables-only\""
                    .to_owned(),
            );
        }
    }
    report.disassembler = Some(crate::report::Disassembler {
        tool: objdump.display().to_string(),
        version,
        invocations: vec![
            "--version".to_owned(),
            "--syms".to_owned(),
            "--dynamic-reloc".to_owned(),
            disasm_args.join(" "),
        ],
    });
    Ok(report)
}

fn infer_text_input_kind(path: &str, members: usize) -> InputKind {
    let ext = Path::new(path)
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase);
    if members > 1 || matches!(ext.as_deref(), Some("a" | "rlib")) {
        InputKind::StaticArchive
    } else if matches!(ext.as_deref(), Some("o" | "obj")) {
        InputKind::RelocatableObject
    } else if matches!(ext.as_deref(), Some("so" | "dylib")) {
        InputKind::SharedLibrary
    } else {
        InputKind::ReplayedListing
    }
}

/// The linked inspection on text `llvm-objdump` already printed: `symbols`
/// from `--syms`, `dynamic` from `--dynamic-reloc` (may be empty), and
/// `disassemble`, which returns the instructions of the ranges it is given
/// (see [`objdump::parse_disassembly`]).
///
/// # Errors
/// As [`inspect_linked`].
#[allow(
    clippy::too_many_arguments,
    reason = "each argument is one separate input"
)]
pub fn inspect_linked_text(
    policy: &Policy,
    policy_path: &str,
    target: &str,
    input: Input,
    facts: Vec<String>,
    symbols: &str,
    dynamic: &str,
    disassemble: impl FnOnce(&[Range]) -> Result<Vec<RangeDump>, String>,
) -> Result<Report, String> {
    let table = objdump::parse_symbol_table(symbols)?;
    let input_kind = infer_text_input_kind(&input.path, table.members);
    inspect_linked_text_with_kind(
        policy,
        policy_path,
        target,
        input_kind,
        input,
        facts,
        symbols,
        dynamic,
        disassemble,
    )
}

/// As [`inspect_linked_text`], with an explicit [`InputKind`].
///
/// # Errors
/// As [`inspect_linked`].
#[allow(
    clippy::too_many_arguments,
    reason = "each argument is one separate input"
)]
pub fn inspect_linked_text_with_kind(
    policy: &Policy,
    policy_path: &str,
    target: &str,
    input_kind: InputKind,
    input: Input,
    facts: Vec<String>,
    symbols: &str,
    dynamic: &str,
    disassemble: impl FnOnce(&[Range]) -> Result<Vec<RangeDump>, String>,
) -> Result<Report, String> {
    inspect_linked_text_internal(
        policy,
        policy_path,
        target,
        input_kind,
        input,
        facts,
        symbols,
        dynamic,
        None,
        disassemble,
    )
}

#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "each argument is one separate input, and the steps from symbol table to report read best in order"
)]
fn inspect_linked_text_internal(
    policy: &Policy,
    policy_path: &str,
    target: &str,
    input_kind: InputKind,
    input: Input,
    facts: Vec<String>,
    symbols: &str,
    dynamic: &str,
    bin_syms: Option<&BinarySymbols>,
    disassemble: impl FnOnce(&[Range]) -> Result<Vec<RangeDump>, String>,
) -> Result<Report, String> {
    let arch = target_arch(target)?;
    let table = objdump::parse_symbol_table(symbols)?;
    let mut kinds = table.formats.iter().map(|name| {
        objdump::classify_format(name)
            .ok_or_else(|| format!("unsupported file format `{name}`: the gate reads 64-bit ELF and Mach-O for x86_64, aarch64 and riscv64"))
    });
    let (file_arch, format) = kinds
        .next()
        .ok_or_else(|| "the artifact has no file format".to_owned())??;
    for other in kinds {
        if other? != (file_arch, format) {
            return Err(format!(
                "the artifact mixes file formats ({})",
                table.formats.join(", ")
            ));
        }
    }
    if file_arch != arch || format != Format::from_triple(target) {
        return Err(format!(
            "the artifact is {} but the target `{target}` names {} {}",
            table.formats.join(", "),
            Format::from_triple(target).name(),
            arch
        ));
    }

    let mut report = new_report(Mode::Linked, input_kind, target, arch, policy, policy_path);
    report.inputs.push(input);
    report.facts.push(format!(
        "file format: {} ({})",
        table.formats.join(", "),
        count(table.members, "file or archive member")
    ));
    report.facts.extend(facts);

    let slots = objdump::parse_dynamic_relocs(dynamic);

    // Artifact-wide symbol closure audit across objdump --syms, dynamic relocs,
    // and native ELF/Mach-O symbol tables (.symtab + .dynsym / LC_SYMTAB).
    if !policy.forbid_symbols.is_empty() || !policy.require_symbols.is_empty() {
        let mut audited: Vec<AuditedSymbol> = Vec::new();
        for sym in &table.symbols {
            if !is_mark(arch, sym) {
                audited.push(AuditedSymbol {
                    raw: sym.name.clone(),
                    module: None,
                    section: sym.section.clone(),
                    defined: sym.section != "*UND*",
                    format,
                });
            }
        }
        for name in slots.values() {
            audited.push(AuditedSymbol {
                raw: name.clone(),
                module: None,
                section: "*UND*".to_owned(),
                defined: false,
                format,
            });
        }
        if let Some(parsed) = bin_syms {
            if parsed.kind == BinaryKind::Elf && !parsed.elf_has_symtab && parsed.elf_has_dynsym {
                note_unnamed(policy, &mut report, STRIPPED_ELF);
            }
            let symbols = parsed.symbols.iter();
            audited.extend(symbols.map(|symbol| AuditedSymbol::of_file(symbol, format)));
        }
        audit_symbol_closure(policy, &audited, "symbol table", &mut report);
    }

    // Functions that share member, section and address share one body.
    let mut groups: BTreeMap<(&str, &str, u64), Vec<&Symbol>> = BTreeMap::new();
    let mut addresses: BTreeMap<(&str, &str), Vec<u64>> = BTreeMap::new();
    for symbol in &table.symbols {
        if symbol.is_function {
            groups
                .entry((&symbol.member, &symbol.section, symbol.address))
                .or_default()
                .push(symbol);
        }
        if !is_mark(arch, symbol) && symbol.section != "*UND*" {
            addresses
                .entry((&symbol.member, &symbol.section))
                .or_default()
                .push(symbol.address);
        }
    }
    for list in addresses.values_mut() {
        list.sort_unstable();
        list.dedup();
    }
    if policy.symbols.is_empty() {
        return Ok(finish(report));
    }
    if groups.is_empty() {
        report.errors.push(
            "the artifact's symbol table names no function (is it stripped?), so no code can be attributed to a symbol"
                .to_owned(),
        );
        return Ok(finish(report));
    }

    let mut candidates = Vec::with_capacity(groups.len());
    let mut all_ranges = Vec::with_capacity(groups.len());
    let mut end_notes = Vec::with_capacity(groups.len());
    for ((member, section, start), members) in &groups {
        let size = members.iter().filter_map(|symbol| symbol.size).max();
        let (end, note) = if let Some(size) = size {
            (start.checked_add(size), "size from the symbol table")
        } else {
            let next = addresses.get(&(*member, *section)).and_then(|list| {
                let after = list.partition_point(|address| address <= start);
                list.get(after).copied()
            });
            match next {
                Some(next) => (Some(next), "up to the next symbol"),
                None => (None, "up to the end of the section"),
            }
        };
        let mut place = format!("0x{start:x} in {section}");
        if !member.is_empty() {
            let _ = write!(place, " of {member}");
        }
        candidates.push(Candidate::new(
            members.iter().map(|symbol| symbol.name.clone()).collect(),
            format,
            member,
            place,
        ));
        all_ranges.push(Range {
            member: (*member).to_owned(),
            section: (*section).to_owned(),
            start: *start,
            end,
        });
        end_notes.push(note);
    }

    let pairs = plan(policy, &candidates, &mut report);
    let any_follow = pairs.iter().any(|(rule_idx, _)| {
        policy
            .symbols
            .get(*rule_idx)
            .is_some_and(|rule| rule.follow_calls)
    });
    let wanted: Vec<usize> = if any_follow {
        // Disassemble all function ranges in the single streaming pass so
        // transitive follow_calls targets decode on demand without re-running objdump.
        (0..candidates.len()).collect()
    } else {
        let mut list: Vec<usize> = pairs.iter().map(|(_, idx)| *idx).collect();
        list.sort_unstable();
        list.dedup();
        list
    };
    let ranges: Vec<Range> = wanted
        .iter()
        .filter_map(|idx| all_ranges.get(*idx).cloned())
        .collect();
    let dumps = if ranges.is_empty() {
        Vec::new()
    } else {
        disassemble(&ranges)?
    };
    let dump_pos: BTreeMap<usize, usize> = wanted
        .iter()
        .enumerate()
        .map(|(pos, idx)| (*idx, pos))
        .collect();

    judge(policy, &mut report, format, &candidates, &pairs, |idx| {
        let dumped = dump_pos.get(&idx);
        let body = match (
            candidates.get(idx),
            dumped.and_then(|pos| ranges.get(*pos)),
            end_notes.get(idx),
            dumped.and_then(|pos| dumps.get(*pos)),
        ) {
            (Some(candidate), Some(range), Some(note), Some(dump)) => {
                linked_body(arch, candidate, range, note, dump, &slots)?
            }
            _ => {
                return Err(vec![
                    "the disassembler returned nothing for the symbol's range".to_owned(),
                ]);
            }
        };
        Ok(Code {
            body,
            callees: BTreeMap::new(),
        })
    });
    Ok(finish(report))
}

/// Builds the body of one symbol from the instructions inside its range, or
/// says why the range was not read completely.
fn linked_body(
    arch: Arch,
    candidate: &Candidate,
    range: &Range,
    end_note: &str,
    dump: &RangeDump,
    slots: &BTreeMap<u64, String>,
) -> Result<Body, Vec<String>> {
    let place = &candidate.place;
    let Some(first) = dump.insns.first() else {
        return Err(vec![format!(
            "unmapped symbol range: the disassembly has no instructions at {place}"
        )]);
    };
    let mut problems = dump.problems.clone();
    if dump.listings > 1 {
        problems.push(format!(
            "ambiguous symbol range: section {} is listed {} times with code at this address",
            range.section, dump.listings
        ));
    }
    if first.address != range.start {
        problems.push(format!(
            "incomplete decode: the first instruction is at 0x{:x}, the symbol starts at 0x{:x}",
            first.address, range.start
        ));
    }
    let mut cursor = first.address;
    for insn in &dump.insns {
        if insn.address != cursor {
            problems.push(format!(
                "incomplete decode: nothing was disassembled between 0x{cursor:x} and 0x{:x}",
                insn.address
            ));
        }
        cursor = insn.address.saturating_add(insn.len);
    }
    if let Some(end) = range.end
        && cursor != end
    {
        problems.push(format!(
            "incomplete decode: the instructions end at 0x{cursor:x}, the symbol ends at 0x{end:x} ({end_note})"
        ));
    }
    if !problems.is_empty() {
        return Err(problems);
    }

    let index_of = |address: u64| {
        dump.insns
            .binary_search_by_key(&address, |insn| insn.address)
            .ok()
    };
    let mut insns: Vec<Insn> = dump
        .insns
        .iter()
        .map(|decoded| convert(arch, decoded, slots))
        .collect();
    for (insn, decoded) in insns.iter_mut().zip(&dump.insns) {
        let branches = rules::takes_code_target(arch, &insn.mnemonic);
        if !branches || insn.target_symbol.is_some() {
            continue;
        }
        if let Some(address) = decoded.target_address
            && address >= range.start
            && address < cursor
        {
            insn.target_local = index_of(address);
        } else if let Some(note) = &decoded.target_note
            && !note.contains("+0x")
        {
            insn.target_symbol = Some(note.clone());
        }
    }
    let mut join_points: BTreeSet<usize> =
        insns.iter().filter_map(|insn| insn.target_local).collect();
    // A jump through a register can land anywhere in the body.
    if insns
        .iter()
        .any(|insn| rules::branch_kind(arch, insn) == Some(BranchKind::IndirectJump))
    {
        join_points = (0..insns.len()).collect();
    }
    let bytes = cursor.saturating_sub(range.start);
    Ok(Body {
        symbol: candidate.raw.first().cloned().unwrap_or_default(),
        aliases: candidate.raw.iter().skip(1).cloned().collect(),
        place: format!(
            "0x{:x}..0x{cursor:x} ({bytes} bytes, {} instructions, {end_note}) in {}{}",
            range.start,
            insns.len(),
            range.section,
            if range.member.is_empty() {
                String::new()
            } else {
                format!(" of {}", range.member)
            }
        ),
        insns,
        parts: Vec::new(),
        join_points,
        barriers: 0,
    })
}

fn convert(arch: Arch, decoded: &Decoded, slots: &BTreeMap<u64, String>) -> Insn {
    let mut insn = Insn {
        at: format!("0x{:x}", decoded.address),
        mnemonic: decoded.mnemonic.clone(),
        operands: decoded.operands.clone(),
        source_file: decoded.source_file.clone(),
        source_line: decoded.source_line,
        ..Insn::default()
    };
    let branches = rules::takes_code_target(arch, &insn.mnemonic);
    for (kind, symbol) in &decoded.relocs {
        if kind.contains("GOT") {
            insn.slot_symbol = Some(symbol.clone());
        } else if branches && insn.target_symbol.is_none() {
            // In an object file the operand is a placeholder and the
            // relocation names the real target.
            insn.target_symbol = Some(symbol.clone());
        }
    }
    if insn.slot_symbol.is_none() && insn.operands.contains("(%rip)") {
        if let Some(symbol) = decoded
            .comment_address
            .and_then(|address| slots.get(&address))
        {
            insn.slot_symbol = Some(symbol.clone());
        } else if let Some(name) = decoded
            .comment_note
            .as_deref()
            .and_then(|note| note.strip_suffix("$got"))
        {
            insn.slot_symbol = Some(name.to_owned());
        }
    }
    insn
}
