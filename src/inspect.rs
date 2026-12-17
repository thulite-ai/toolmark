//! The two inspection modes: resolve the policy's symbols in the input, read
//! their instructions, apply the rules, and build the report.
//!
//! Both modes share one planning step, which decides for every policy entry whether it
//! applies to the run and which functions it selects, and both hand
//! [`crate::rules::check`] the same [`Body`] model.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::Path;

use crate::asm;
use crate::demangle::{display, spellings};
use crate::model::{Arch, Body, Format, InputKind, Insn, Mode};
use crate::objdump::{self, Decoded, Range, RangeDump, Symbol};
use crate::policy::{Policy, Selector, SymbolRule};
use crate::report::{Input, Report, SymbolReport};
use crate::rules::{self, BranchKind};
use crate::sha256;

/// A function a policy entry can select.
struct Candidate {
    /// Its raw names (more than one when several symbols share the code).
    raw: Vec<String>,
    /// Every spelling a policy may use for any of its names.
    spellings: Vec<String>,
    /// Where it is, for messages.
    place: String,
}

impl Candidate {
    fn new(raw: Vec<String>, format: Format, place: String) -> Self {
        let mut all: Vec<String> = raw
            .iter()
            .flat_map(|name| spellings(name, format))
            .collect();
        all.sort();
        all.dedup();
        Self {
            raw,
            spellings: all,
            place,
        }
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
        let selected: Vec<usize> = candidates
            .iter()
            .enumerate()
            .filter(|(_, candidate)| candidate.matches(&rule.selector))
            .map(|(idx, _)| idx)
            .collect();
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
    if applicable == 0 {
        report.errors.push(format!(
            "no policy entry applies to this run (mode {}, arch {})",
            report.mode, report.arch
        ));
    }
    pairs
}

struct Selected<'a> {
    rule: &'a SymbolRule,
    candidate: &'a Candidate,
    body: &'a Body,
}

// Start without delegated evidence. Only fully checked helpers may add
// evidence to the next pass. A cycle of empty helpers cannot bootstrap itself.
// Bind evidence to exact raw names, never to a shared demangled spelling.
fn apply(report: &mut Report, format: Format, candidates: &[Candidate], selected: &[Selected<'_>]) {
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
    if report.symbols.is_empty() && report.errors.is_empty() && report.failures.is_empty() {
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
    let mut functions = Vec::new();
    for (path, bytes) in files {
        report.inputs.push(Input {
            path: path.clone(),
            sha256: sha256::hex_digest(bytes),
        });
        let text = std::str::from_utf8(bytes)
            .map_err(|_| format!("{path}: the assembly file is not UTF-8 text"))?;
        if text.lines().any(|line| {
            let line = line.trim_start();
            line.starts_with(".intel_syntax") || line.starts_with(".syntax")
        }) {
            report.errors.push(format!(
                "{path}: the file switches assembler syntax (`.intel_syntax`); x86-64 assembly is read in AT&T syntax only"
            ));
            continue;
        }
        let found = asm::parse(arch, format, path, text);
        if found.is_empty() {
            report
                .errors
                .push(format!("{path}: no function was found in the file"));
        }
        functions.extend(found);
    }
    let candidates: Vec<Candidate> = functions
        .iter()
        .map(|function| {
            let mut raw = vec![function.body.symbol.clone()];
            raw.extend(function.body.aliases.iter().cloned());
            Candidate::new(raw, format, function.body.place.clone())
        })
        .collect();
    let mut selected = Vec::new();
    for (rule_idx, idx) in plan(policy, &candidates, &mut report) {
        let (Some(rule), Some(candidate), Some(function)) = (
            policy.symbols.get(rule_idx),
            candidates.get(idx),
            functions.get(idx),
        ) else {
            continue;
        };
        let shown = candidate.shown(format, &rule.selector);
        if function.body.insns.is_empty() {
            report.errors.push(format!(
                "{shown}: no instructions were found for the symbol at {}",
                function.body.place
            ));
            continue;
        }
        if !function.problems.is_empty() {
            for problem in &function.problems {
                report.errors.push(format!("{shown}: {problem}"));
            }
            continue;
        }
        selected.push(Selected {
            rule,
            candidate,
            body: &function.body,
        });
    }
    apply(&mut report, format, &candidates, &selected);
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
    let (input, kind) = read_artifact(artifact)?;
    inspect_artifact(
        policy,
        policy_path,
        target,
        artifact,
        objdump_path,
        source_lines,
        (input, kind),
    )
}

pub(crate) fn read_artifact(artifact: &Path) -> Result<(Input, InputKind), String> {
    let path = artifact.display().to_string();
    let bytes = std::fs::read(artifact)
        .map_err(|error| format!("cannot read the artifact {path}: {error}"))?;
    Ok((
        Input {
            path,
            sha256: sha256::hex_digest(&bytes),
        },
        InputKind::from_artifact_bytes(&bytes),
    ))
}

pub(crate) fn inspect_artifact(
    policy: &Policy,
    policy_path: &str,
    target: Option<&str>,
    artifact: &Path,
    objdump_path: Option<&Path>,
    source_lines: bool,
    (input, mut input_kind): (Input, InputKind),
) -> Result<Report, String> {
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
    let mut report = inspect_linked_text_with_kind(
        policy,
        policy_path,
        &target,
        input_kind,
        input,
        facts,
        &symbols,
        &dynamic,
        |ranges| objdump::disassemble_with_source_lines(&objdump, artifact, ranges, source_lines),
    )?;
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
    clippy::too_many_lines,
    reason = "each argument is one separate input, and the steps from symbol table to report read best in order"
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
        "file format: {} ({} file or archive member(s))",
        table.formats.join(", "),
        table.members
    ));
    report.facts.extend(facts);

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
        // Mapping symbols (`$x`, `$d`) mark code and data, not symbol starts.
        if !symbol.name.starts_with('$') && symbol.section != "*UND*" {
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
    let mut wanted: Vec<usize> = pairs.iter().map(|(_, idx)| *idx).collect();
    wanted.sort_unstable();
    wanted.dedup();
    let ranges: Vec<Range> = wanted
        .iter()
        .filter_map(|idx| all_ranges.get(*idx).cloned())
        .collect();
    let dumps = if ranges.is_empty() {
        Vec::new()
    } else {
        disassemble(&ranges)?
    };
    let slots = objdump::parse_dynamic_relocs(dynamic);

    let mut bodies: BTreeMap<usize, Result<Body, Vec<String>>> = BTreeMap::new();
    for (position, idx) in wanted.iter().enumerate() {
        let (Some(candidate), Some(range), Some(note)) = (
            candidates.get(*idx),
            ranges.get(position),
            end_notes.get(*idx),
        ) else {
            continue;
        };
        let body = match dumps.get(position) {
            Some(dump) => linked_body(arch, candidate, range, note, dump, &slots),
            None => Err(vec![
                "the disassembler returned nothing for the symbol's range".to_owned(),
            ]),
        };
        bodies.insert(*idx, body);
    }
    let mut reported_broken: Vec<usize> = Vec::new();
    let mut selected = Vec::new();
    for (rule_idx, idx) in pairs {
        let (Some(rule), Some(candidate)) = (policy.symbols.get(rule_idx), candidates.get(idx))
        else {
            continue;
        };
        match bodies.get(&idx) {
            Some(Ok(body)) => selected.push(Selected {
                rule,
                candidate,
                body,
            }),
            Some(Err(problems)) if !reported_broken.contains(&idx) => {
                reported_broken.push(idx);
                let shown = candidate.shown(format, &rule.selector);
                for problem in problems {
                    report.errors.push(format!("{shown}: {problem}"));
                }
            }
            Some(Err(_)) | None => {}
        }
    }
    apply(&mut report, format, &candidates, &selected);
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
