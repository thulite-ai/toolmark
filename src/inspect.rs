//! The two inspection modes: resolve the policy's symbols in the input, read
//! their instructions, apply the rules, and build the report.
//!
//! Both modes share one planning step, which decides for every policy entry whether it
//! applies to the run and which functions it selects, and both hand
//! [`crate::rules::check`] the same [`Body`] model.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

mod follow;
mod linked;
mod steps;

use follow::{Code, Root, follow};
use linked::Linked;

use crate::asm::{self, AsmFunction};
use crate::binsym::{self, BinaryKind, BinarySymbol, BinarySymbols, CodeMap};
use crate::demangle::{display, plain_target, spellings};
use crate::model::{Arch, Body, Format, InputKind, Insn, Mode};
use crate::objdump::{self, Artifact, Range, RangeDump};
use crate::policy::{Policy, Selector, SymbolRule, glob_match};
use crate::report::{Input, Report, SymbolReport, count};
use crate::rules::{self, Check, Finding};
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
    /// Those of them that only the file or the member it is in can use.
    private: Vec<String>,
    /// Every spelling a policy may use for any of its names.
    spellings: Vec<String>,
    /// The archive member or the assembly file it is in.
    home: String,
    /// Where it is, for messages.
    place: String,
}

impl Candidate {
    fn new(
        (raw, private): (Vec<String>, Vec<String>),
        format: Format,
        home: &str,
        place: String,
    ) -> Self {
        let mut all: Vec<String> = raw
            .iter()
            .flat_map(|name| spellings(name, format))
            .collect();
        all.sort();
        all.dedup();
        Self {
            raw,
            private,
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

    /// The names by which other files can call it.
    fn public(&self) -> impl Iterator<Item = &String> {
        self.raw.iter().filter(|raw| !self.private.contains(raw))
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
    let mut names: BTreeMap<(&str, &str), Vec<usize>> = BTreeMap::new();
    for (idx, candidate) in &found {
        for name in candidate.names() {
            names.entry(name).or_default().push(*idx);
        }
    }
    found.retain(|(idx, candidate)| {
        !candidate.origins().any(|(origin, tie)| {
            let whole = names.get(&origin).into_iter().flatten();
            tie == Tie::Part && whole.into_iter().any(|other| other != idx)
        })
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

/// Some rules know a routine by its name, such as `memcmp`. Says so when the
/// file does not name the code that a function calls.
fn note_unnamed_calls(report: &mut Report, shown: &str, code: &Code) {
    let mut sites = code
        .unnamed
        .iter()
        .filter_map(|at| code.body.insns.get(*at));
    let Some(first) = sites.next() else { return };
    let more = match sites.count() {
        0 => String::new(),
        more => format!(" and {}", count(more, "more call")),
    };
    let note = format!(
        "{shown}: {}: `{}`{more} goes to code without a name, so no rule can tell whether it is a routine such as memcmp",
        first.at,
        first.text()
    );
    if !report.warnings.contains(&note) {
        report.warnings.push(note);
    }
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
            Ok(code) => {
                if rule.has_ct_rules() {
                    note_unnamed_calls(report, &candidate.shown(format, &rule.selector), code);
                }
                selected.push(Selected {
                    cand_idx: *idx,
                    rule,
                    candidate,
                    body: &code.body,
                });
            }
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
        for (piece, names, place) in file.functions() {
            functions.push((read.len(), piece));
            candidates.push(Candidate::new(names, format, path, place));
        }
        if candidates.len() == before {
            report
                .errors
                .push(format!("{path}: no function was found in the file"));
        }
        report.errors.extend_from_slice(file.problems());
        read.push(file);
    }
    if !policy.forbid_symbols.is_empty() || !policy.require_symbols.is_empty() {
        let audited = |raw: &str, section: &str| AuditedSymbol {
            raw: raw.to_owned(),
            module: None,
            section: section.to_owned(),
            defined: section != "extern",
            format,
        };
        let names = || candidates.iter().flat_map(|candidate| &candidate.raw);
        let others = || read.iter().flat_map(asm::AsmFile::others);
        let defined = names().chain(others()).map(|name| plain_target(name));
        let defined: BTreeSet<&str> = defined.collect();
        let mut symbols: Vec<AuditedSymbol> = names().map(|name| audited(name, ".text")).collect();
        symbols.extend(others().map(|name| audited(name, "data or label")));
        for file in &read {
            let outside = file.outside().into_iter();
            symbols.extend(
                outside
                    .filter(|name| !defined.contains(plain_target(name)))
                    .map(|name| audited(name, "extern")),
            );
            report.errors.extend(file.unread().map(|text| {
                format!("{text}, so artifact symbol-closure rules cannot be verified")
            }));
        }
        audit_symbol_closure(policy, &symbols, "assembly", &mut report);
    }

    let known = functions.iter().zip(0_usize..);
    let known: BTreeMap<(usize, usize), usize> = known.map(|(found, idx)| (*found, idx)).collect();
    let pairs = plan(policy, &candidates, &mut report);
    judge(policy, &mut report, format, &candidates, &pairs, |idx| {
        let found = functions
            .get(idx)
            .and_then(|(file, piece)| Some((*file, read.get(*file)?.function(*piece))));
        let Some((file, function)) = found else {
            return Err(vec![
                "the function was not found in the assembly".to_owned(),
            ]);
        };
        let AsmFunction {
            body,
            callees,
            problems,
        } = function;
        if !problems.is_empty() {
            return Err(problems);
        }
        if body.insns.is_empty() {
            return Err(vec![format!(
                "no instructions were found for the symbol at {}",
                body.place
            )]);
        }
        let callees = callees.into_iter();
        let callees = callees.filter_map(|(at, piece)| Some((at, *known.get(&(file, piece))?)));
        Ok(Code {
            body,
            callees: callees.collect(),
            unnamed: Vec::new(),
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

/// The target of a linked run, and what says so.
fn target_of_run(given: Option<&str>) -> Result<(String, &'static str), String> {
    if let Some(target) = given {
        return Ok((target.to_owned(), "given with --target"));
    }
    let host = host_triple().ok_or(
        "no --target was given and the host triple could not be read from `rustc -vV`; pass --target",
    )?;
    Ok((host, "the host of rustc; pass --target to state it"))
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

/// What the target would have to name for the file, if it names something else.
fn other_target(target: &str, parsed: &BinarySymbols, gaps: &binsym::Gaps) -> Option<String> {
    let machines = &gaps.machines;
    if !machines.is_empty() && !machines.iter().any(|machine| machine.fits(target)) {
        let names: Vec<&str> = machines.iter().map(|machine| machine.name).collect();
        return Some(names.join(" or "));
    }
    if let Some(arch) = parsed.arch
        && Arch::from_triple(target) != Some(arch)
    {
        return Some(arch.to_string());
    }
    let apple = Format::from_triple(target) == Format::MachO;
    let fits = match parsed.kind {
        BinaryKind::MachO => apple,
        BinaryKind::Elf | BinaryKind::Pe | BinaryKind::Wasm => !apple,
        BinaryKind::Archive => true,
    };
    (!fits).then(|| format!("a system with {} files", parsed.kind.name()))
}

fn inspect_binary_symbols_only(
    policy: &Policy,
    policy_path: &str,
    target: Option<&str>,
    input: Input,
    (parsed, gaps): (&BinarySymbols, &binsym::Gaps),
    source_lines: bool,
) -> Result<Report, String> {
    // No instruction is read, so any file with readable names will do. Where
    // the rules know no name for its architecture, the target says it.
    let named = target.and_then(Arch::from_triple);
    if let Some(target) = target
        && let Some(other) = other_target(target, parsed, gaps)
    {
        return Err(format!(
            "the artifact is {} but the target `{target}` does not name {other}",
            parsed.format_label
        ));
    }
    let arch = parsed.arch.or(named).unwrap_or(Arch::X86_64);
    let target_str = match (target, parsed.arch) {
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
    if source_lines {
        report.warnings.push(NO_SOURCE_LINES.to_owned());
    }
    let audited: Vec<AuditedSymbol> = parsed
        .symbols
        .iter()
        .map(|symbol| AuditedSymbol::of_file(symbol, parsed.name_format))
        .collect();
    audit_symbol_closure(policy, &audited, "symbol table", &mut report);
    Ok(finish(report))
}

const NO_SOURCE_LINES: &str =
    "--source-lines: no DWARF line info found; set [profile.release] debug = \"line-tables-only\"";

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

/// Refuses a rule about instructions in a file whose instructions no reader
/// here lists.
fn with_instructions(policy: &Policy, parsed: Option<&BinarySymbols>) -> Result<(), String> {
    if !policy.symbols.is_empty()
        && let Some(parsed) = parsed
        && matches!(parsed.kind, BinaryKind::Pe | BinaryKind::Wasm)
    {
        return Err(format!(
            "disassembly rules (`[[symbol]]`) are not supported for {} artifacts (`{}`); only ELF and Mach-O support instruction disassembly, while PE and WebAssembly support artifact symbol-closure rules (`forbid_symbols` / `require_symbols`)",
            parsed.kind.name(),
            parsed.format_label
        ));
    }
    Ok(())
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
    let closure_rules = !policy.forbid_symbols.is_empty() || !policy.require_symbols.is_empty();
    let mut gaps = binsym::Gaps::default();
    let bin_syms = if closure_rules && let Some(full) = binsym::fill_thin_archive(artifact, &bytes)
    {
        binsym::parse_checked(&full?, &mut gaps)
    } else {
        binsym::parse_checked(&bytes, &mut gaps)
    };
    let programs = binsym::programs(&bytes).filter(|_| bin_syms.is_some());
    if let (Some(programs), Some(target)) = (&programs, target) {
        programs.of(target)?;
    }
    if policy.symbols.is_empty()
        && closure_rules
        && let Some(parsed) = bin_syms.as_ref()
    {
        let mut report = inspect_binary_symbols_only(
            policy,
            policy_path,
            target,
            input,
            (parsed, &gaps),
            source_lines,
        )?;
        report_gaps(policy, &mut report, &gaps);
        return Ok(report);
    }
    with_instructions(policy, bin_syms.as_ref())?;
    let objdump = objdump::find(objdump_path)?;
    let version = objdump::version(&objdump)?;
    let (target, target_note) = target_of_run(target)?;
    let mut facts = vec![format!("target source: {target_note}")];
    let mut source = Artifact::File(artifact);
    let mut code = bytes.as_slice();
    if let Some(programs) = &programs {
        let (program, bytes) = programs.of(&target)?;
        facts.push(format!(
            "universal file: holds programs for {}, and the instructions of the one for {} were read",
            programs.names(),
            program.name
        ));
        input_kind = InputKind::from_artifact_bytes(bytes);
        (source, code) = (Artifact::Program(bytes), bytes);
    }
    if version.to_ascii_lowercase().contains("replay") {
        input_kind = InputKind::ReplayedListing;
    }
    let symbols = objdump::print(&objdump, &["--syms"], Some(source))?;
    // Only dynamically linked files have these; a failure here loses the
    // names of calls through table slots, which can only make a wipe floor
    // harder to meet.
    let (dynamic, dynamic_note) = match objdump::print(&objdump, &["--dynamic-reloc"], Some(source))
    {
        Ok(text) => (text, "read"),
        Err(_) => (String::new(), "none readable"),
    };
    let disasm_args = if source_lines {
        objdump::DISASSEMBLE_SOURCE_LINE_ARGS
    } else {
        objdump::DISASSEMBLE_ARGS
    };
    let map = target_arch(&target)
        .map_or_else(|_| CodeMap::default(), |arch| binsym::code_map(code, arch));
    facts.push(format!("disassembler: {} ({version})", objdump.display()));
    facts.push(format!(
        "disassembler runs: --syms, --dynamic-reloc ({dynamic_note}), {}",
        disasm_args.join(" ")
    ));
    let mut report = inspect_linked_text_internal(
        policy,
        policy_path,
        &target,
        input_kind,
        input,
        facts,
        &symbols,
        &dynamic,
        (bin_syms.as_ref(), map),
        |ranges| objdump::list(&objdump, source, ranges, source_lines),
    )?;
    if closure_rules {
        report_gaps(policy, &mut report, &gaps);
    }
    if source_lines && !report.symbols.is_empty() {
        let mut insns = report.symbols.iter().flat_map(|sym| &sym.body.insns);
        if !insns.any(|insn| insn.source_file.is_some()) {
            report.warnings.push(NO_SOURCE_LINES.to_owned());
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
/// (see [`objdump::parse_disassembly`]). It runs again when a function turns
/// out to go on in code that was not listed.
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
    disassemble: impl FnMut(&[Range]) -> Result<Vec<RangeDump>, String>,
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
    disassemble: impl FnMut(&[Range]) -> Result<Vec<RangeDump>, String>,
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
        (None, CodeMap::default()),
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
    (bin_syms, map): (Option<&BinarySymbols>, CodeMap),
    mut disassemble: impl FnMut(&[Range]) -> Result<Vec<RangeDump>, String>,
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

    let slots = objdump::dynamic_slots(dynamic, &map.table);

    // Artifact-wide symbol closure audit across objdump --syms, dynamic relocs,
    // and native ELF/Mach-O symbol tables (.symtab + .dynsym / LC_SYMTAB).
    if !policy.forbid_symbols.is_empty() || !policy.require_symbols.is_empty() {
        let mut audited: Vec<AuditedSymbol> = Vec::new();
        for sym in &table.symbols {
            if !objdump::is_mark(arch, sym) {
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
            let symbols = parsed.symbols.iter();
            audited.extend(symbols.map(|symbol| AuditedSymbol::of_file(symbol, format)));
        }
        audit_symbol_closure(policy, &audited, "symbol table", &mut report);
    }

    if policy.symbols.is_empty() {
        return Ok(finish(report));
    }
    let mut linked = Linked::new(arch, format, input_kind, &table, slots, map);
    if linked.functions.is_empty() {
        report.errors.push(
            "the artifact's symbol table names no function (is it stripped?), so no code can be attributed to a symbol"
                .to_owned(),
        );
        return Ok(finish(report));
    }
    let candidates: Vec<Candidate> = linked
        .functions
        .iter()
        .map(|function| {
            let owned = |names: &[&str]| names.iter().map(|name| (*name).to_owned()).collect();
            let names = (owned(&function.names), owned(&function.private));
            Candidate::new(names, format, &function.range.member, function.place())
        })
        .collect();
    let pairs = plan(policy, &candidates, &mut report);
    let rules = || pairs.iter().filter_map(|(idx, _)| policy.symbols.get(*idx));
    let wanted: BTreeSet<usize> = if rules().any(|rule| rule.follow_calls) {
        // Any function can be called, and one run of the disassembler for all
        // of them is faster than one for each.
        (0..candidates.len()).collect()
    } else {
        let selected: Vec<usize> = pairs.iter().map(|(_, idx)| *idx).collect();
        linked.first(&selected, rules().any(SymbolRule::has_ct_rules))
    };
    linked.load(wanted, &mut disassemble)?;
    judge(policy, &mut report, format, &candidates, &pairs, |idx| {
        linked.code(idx, &mut disassemble)
    });
    Ok(finish(report))
}

#[cfg(test)]
mod tests {
    use super::inspect_linked_text_internal;
    use crate::binsym::{CodeMap, code_map, library, riscv};
    use crate::model::{Arch, InputKind};
    use crate::objdump::parse_disassembly;
    use crate::policy::Policy;
    use crate::report::{Input, Report, Verdict};

    /// Judges what `llvm-objdump` printed for a finished file.
    fn inspect(target: &str, entry: &str, listing: &str, map: CodeMap) -> Report {
        let policy = format!("version=1\n[[symbol]]\n{entry}\n");
        let policy = Policy::parse(policy.as_bytes()).unwrap();
        let input = Input {
            path: "probe".to_owned(),
            sha256: String::new(),
        };
        let code = listing.find("Disassembly of section").unwrap();
        let head = listing.lines().find(|line| !line.is_empty()).unwrap();
        let code_text = format!("{head}\n{}", &listing[code..]);
        let slots = listing.find("DYNAMIC RELOCATION").unwrap_or(code);
        inspect_linked_text_internal(
            &policy,
            "policy",
            target,
            InputKind::SharedLibrary,
            input,
            Vec::new(),
            &listing[..slots],
            &listing[slots..code],
            (None, map),
            |ranges| parse_disassembly(code_text.as_bytes(), ranges),
        )
        .unwrap()
    }

    /// The listings are for `tests/captures/linked/macos.ll`, built by `llc` and
    /// `ld64.lld`. The stubs and slots are where that linker put them.
    #[test]
    fn a_call_in_a_finished_macos_file_has_the_name_of_its_import() {
        let names = ["_memcmp", "___udivti3"];
        for (arch, target, listing, stubs, slots) in [
            (
                Arch::Aarch64,
                "aarch64-apple-darwin",
                include_str!("../tests/captures/linked/macos-arm64.dylib.txt"),
                (0x540, 12),
                0x7ff8,
            ),
            (
                Arch::X86_64,
                "x86_64-apple-darwin",
                include_str!("../tests/captures/linked/macos-x86_64.dylib.txt"),
                (0x52c, 6),
                0x2ff8,
            ),
        ] {
            let map = || code_map(&library(arch, &names, stubs, slots), arch);
            for (entry, rule, callee) in [
                (
                    "name='tag_eq'\nno_branches=true",
                    "forbid_vt_compare",
                    names[0],
                ),
                (
                    "name='reduce'\nforbid_division=true",
                    "forbid_division",
                    names[1],
                ),
            ] {
                let report = inspect(target, entry, listing, map());
                assert_eq!(report.verdict(), Verdict::RuleFailure, "{report:?}");
                assert_eq!(report.failures[0].rule, rule);
                let mut insns = report.symbols[0].body.insns.iter();
                assert!(insns.any(|insn| insn.target_symbol.as_deref() == Some(callee)));
                // Without the map, the report says that a name is missing.
                let report = inspect(target, entry, listing, CodeMap::default());
                assert_eq!(report.verdict(), Verdict::Pass, "{report:?}");
                assert_eq!(report.warnings.len(), 1, "{report:?}");
            }
        }
    }

    #[test]
    fn a_riscv_slot_has_the_name_of_its_import() {
        let judge = |slot: u32, map| {
            let listing = format!(
                "f.so:\tfile format elf64-littleriscv\n\nSYMBOL TABLE:\n\
                 00000000000012b0 g     F .text\t000000000000000c f\n\n\
                 DYNAMIC RELOCATION RECORDS\n{slot:016x} R_RISCV_64 __divdf3\n\n\
                 Disassembly of section .text:\n\n\
                 00000000000012b0 <f>:\n    12b0: 00001317     \tauipc\tt1, 0x1\n    \
                 12b4: 0b833303     \tld\tt1, {:#x}(t1)\n    12b8: 00030067     \tjr\tt1\n",
                slot - 0x22b0
            );
            let entry = "name='f'\nforbid_division=true";
            inspect("riscv64gc-unknown-linux-gnu", entry, &listing, map)
        };
        let map = || code_map(&riscv(), Arch::Riscv64);
        let report = judge(0x2368, map());
        assert_eq!(report.verdict(), Verdict::RuleFailure, "{report:?}");
        // Any other pointer can change while the program runs.
        let report = judge(0x2358, map());
        assert_eq!(report.verdict(), Verdict::Pass, "{report:?}");
    }

    #[test]
    fn a_macos_file_lists_functions_without_a_name() {
        let listing = "f.dylib:\tfile format mach-o 64-bit x86-64\n\nSYMBOL TABLE:\n\
            0000000000000010 g     F __TEXT,__text _f\n\n\
            Disassembly of section __TEXT,__text:\n\n\
            0000000000000010 <_f>:\n  10: eb 0e \tjmp\t0x20 <_f+0x10>\n\
            12: 66 2e 0f 1f 84 00 00 00 00 00 0f 1f 40 00 \tnop\n\
            20: f7 f1 \tdivl\t%ecx\n  22: c3 \tretq\n";
        let entry = "name='f'\nforbid_division=true";
        let judge_with = |listing: &str, starts: Vec<u64>| {
            let map = CodeMap {
                starts,
                ..CodeMap::default()
            };
            inspect("x86_64-apple-darwin", entry, listing, map)
        };
        let judge = |starts| judge_with(listing, starts);
        // The division belongs to `_f` only as far as anyone can tell.
        let report = judge(Vec::new());
        assert_eq!(report.verdict(), Verdict::RuleFailure, "{report:?}");
        let report = judge(vec![0x10, 0x20]);
        assert_eq!(report.verdict(), Verdict::Pass, "{report:?}");
        assert_eq!(report.warnings.len(), 1, "{report:?}");
        assert!(
            report.symbols[0].place.contains("up to the next function"),
            "{report:?}"
        );
        // The nearest end counts, from either list.
        for (at, end) in [(0x22, "function"), (0x12, "symbol")] {
            let symbol = format!("{at:016x} g     F __TEXT,__text _g\n\nDisassembly");
            let listing = listing.replacen("\nDisassembly", &symbol, 1);
            let report = judge_with(&listing, vec![0x10, 0x20]);
            let place = &report.symbols[0].place;
            assert!(place.contains(&format!("up to the next {end}")), "{place}");
        }
    }
}
