//! The report of one run, and the three ways a run can end.
//!
//! Renders human-readable text (optionally with `--explain-wipe` ASCII byte
//! maps), schema 1 JSON, SARIF 2.1.0, and the `thulite-evidence-v1` envelope.

use std::collections::BTreeSet;
use std::fmt::Write as _;

use crate::json::{self, Value as Json, field};
use crate::model::{Arch, InputKind, Mode};
use crate::rules::{Check, Finding, WipeCoverage};

/// How a run ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Every rule held on every symbol that was checked, and nothing stood
    /// in the way of checking. Exit code 0.
    Pass,
    /// At least one instruction breaks a rule. Exit code 1.
    RuleFailure,
    /// No rule was seen broken, but the inspection was incomplete, so no
    /// pass is claimed. Exit code 2.
    InspectionError,
}

impl Verdict {
    /// The process exit code for this verdict.
    #[must_use]
    pub const fn exit_code(self) -> u8 {
        match self {
            Self::Pass => 0,
            Self::RuleFailure => 1,
            Self::InspectionError => 2,
        }
    }
}

/// One inspected file and its digest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Input {
    /// The path as given.
    pub path: String,
    /// SHA-256 of the file's bytes, in hexadecimal.
    pub sha256: String,
}

/// `llvm-objdump` as one linked run invoked it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Disassembler {
    /// Path of the binary that was run.
    pub tool: String,
    /// The version line from `--version`.
    pub version: String,
    /// Argument lists, in the order the tool was invoked.
    pub invocations: Vec<String>,
}

/// Sentence stored next to [`Report::caller_supplied_provenance`].
pub const CALLER_SUPPLIED_PROVENANCE_NOTE: &str = "caller_supplied_provenance is the text of the --compiler-provenance flag, recorded as the caller wrote it. Observed input digests, the policy digest, the target triple, listed facts and any disassembler output are under observed.";

/// Schema tag of the `thulite-evidence-v1` envelope.
pub const EVIDENCE_SCHEMA: &str = "thulite-evidence-v1";

/// What was resolved and observed for one symbol.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SymbolReport {
    /// The policy entry that selected it, as written (with its line).
    pub entry: String,
    /// The symbol's demangled name.
    pub shown: String,
    /// The raw name and any other raw names for the same code.
    pub raw: Vec<String>,
    /// The resolved range.
    pub place: String,
    /// Number of instructions inspected in the resolved symbol body.
    pub instruction_count: usize,
    /// Original decoded instructions and targets for offline visualization.
    pub body: crate::model::Body,
    /// Profile used to classify the instructions, if requested.
    pub timing_profile: Option<crate::policy::TimingProfile>,
    /// One result per rule.
    pub checks: Vec<Check>,
}

/// Everything one run found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Report {
    /// Which input the run inspected.
    pub mode: Mode,
    /// The exact kind of artifact that was read (executable, shared library,
    /// static archive, relocatable object, assembly, or replayed listing).
    pub input_kind: InputKind,
    /// The target triple the run was told.
    pub target: String,
    /// The architecture the rules were applied for.
    pub arch: Arch,
    /// The inspected files.
    pub inputs: Vec<Input>,
    /// Extra facts about the inputs (file format, disassembler).
    pub facts: Vec<String>,
    /// `llvm-objdump` as a linked run invoked it. `None` for an `asm` run,
    /// which does not run a disassembler.
    pub disassembler: Option<Disassembler>,
    /// Text of the `--compiler-provenance` flag, recorded as the caller wrote
    /// it. Input digests, the policy digest, the target and disassembler
    /// output live on the other fields of this report.
    pub caller_supplied_provenance: Option<String>,
    /// The policy file as given.
    pub policy_path: String,
    /// SHA-256 of the policy file.
    pub policy_sha256: String,
    /// The symbols that were checked.
    pub symbols: Vec<SymbolReport>,
    /// Artifact-wide symbol-closure checks (`forbid_symbols` / `require_symbols`).
    pub artifact_checks: Vec<Check>,
    /// Non-fatal diagnostic warnings (for example `--source-lines` without DWARF info).
    pub warnings: Vec<String>,
    /// Policy symbols that were absent and allowed to be.
    pub not_checked: Vec<String>,
    /// Policy entries that belong to another mode or architecture.
    pub out_of_scope: Vec<String>,
    /// Instructions that break a rule.
    pub failures: Vec<Finding>,
    /// Reasons the inspection is incomplete.
    pub errors: Vec<String>,
}

impl Report {
    /// Architecture label for display and JSON: [`Arch::name`], `"wasm"` for
    /// WebAssembly modules, and another short name when the run read symbol
    /// tables for an architecture that no instruction rule covers.
    #[must_use]
    pub fn arch_name(&self) -> &'static str {
        const OTHERS: [(&str, &str); 7] = [
            ("i386", "i386"),
            ("i586", "i386"),
            ("i686", "i386"),
            ("arm", "arm"),
            ("thumb", "arm"),
            ("riscv32", "riscv32"),
            ("powerpc", "powerpc"),
        ];
        if self.input_kind == InputKind::WasmModule {
            return "wasm";
        }
        if !self.names_only() || Arch::from_triple(&self.target).is_some() {
            return self.arch.name();
        }
        OTHERS
            .iter()
            .find(|(part, _)| self.target.contains(part))
            .map_or("unknown", |(_, name)| name)
    }

    /// Whether the run read names from symbol tables and no instructions.
    const fn names_only(&self) -> bool {
        matches!(self.mode, Mode::Linked) && self.disassembler.is_none() && self.symbols.is_empty()
    }

    /// How the run ended. A broken rule is reported as such even when
    /// something else could not be inspected.
    #[must_use]
    pub fn verdict(&self) -> Verdict {
        if !self.failures.is_empty() {
            Verdict::RuleFailure
        } else if !self.errors.is_empty() {
            Verdict::InspectionError
        } else {
            Verdict::Pass
        }
    }

    /// The sentence that says which kind of claim this report makes, tailored
    /// strictly to [`Report::input_kind`] so an object file, archive, or
    /// replayed listing never over-claims final post-LTO executable coverage.
    #[must_use]
    pub const fn claim(&self) -> &'static str {
        match self.input_kind {
            InputKind::Executable if self.names_only() => {
                "linked: this run read the symbol tables of the final linked artifact, after link-time optimization. It covers the names that still exist there and says nothing about the code behind them."
            }
            InputKind::SharedLibrary if self.names_only() => {
                "linked: this run read the symbol tables of a linked shared library, after link-time optimization. It covers the names that still exist there and says nothing about the code behind them."
            }
            InputKind::StaticArchive if self.names_only() => {
                "static-archive: this run read the symbol tables of members in a static archive before final linking. It says nothing about the code behind the names, or about what final linking does afterwards."
            }
            InputKind::RelocatableObject if self.names_only() => {
                "relocatable-object: this run read the symbol table of a relocatable object file before final linking. It says nothing about the code behind the names, or about what final linking does afterwards."
            }
            InputKind::Assembly => {
                "pre-LTO: this run read compiler-emitted assembly of single crates. It says nothing about what link-time optimization and inlining into callers do afterwards."
            }
            InputKind::Executable => {
                "linked: this run read the disassembly of the final linked artifact, after link-time optimization. It covers only the symbols that still exist there."
            }
            InputKind::SharedLibrary => {
                "linked: this run read the disassembly of a linked shared library, after link-time optimization. It covers only the symbols that still exist there."
            }
            InputKind::StaticArchive => {
                "static-archive: this run read the disassembly of members in a static archive before final linking. It says nothing about what final linking or link-time optimization into callers does afterwards."
            }
            InputKind::RelocatableObject => {
                "relocatable-object: this run read the disassembly of a relocatable object file before final linking. It says nothing about what final linking or link-time optimization into callers does afterwards."
            }
            InputKind::WasmModule => {
                "wasm-module: this run audited the WebAssembly module's import, export, and custom name sections for symbol-closure policy rules."
            }
            InputKind::ReplayedListing => {
                "replayed-listing: this run read captured disassembler text replayed by a stand-in tool rather than a live binary. Claims apply only to the captured listing."
            }
        }
    }

    /// Explicit machine-readable statements of what this run established.
    #[must_use]
    pub fn claims(&self) -> Vec<String> {
        let mut out = vec![self.claim().to_owned()];
        out.push(format!(
            "checked {} in {} ({}) under policy sha256 {}",
            count(self.symbols.len(), "symbol"),
            self.input_kind,
            self.arch_name(),
            self.policy_sha256
        ));
        let passed_rules: BTreeSet<&str> = self
            .symbols
            .iter()
            .flat_map(|s| &s.checks)
            .chain(&self.artifact_checks)
            .filter(|c| c.passed)
            .map(|c| c.rule)
            .collect();
        for rule in passed_rules {
            let line = match rule {
                "forbid_division" => {
                    "no integer or floating-point division instructions or known division helper calls in passing symbols"
                }
                "no_float_div" => "no floating-point division instructions in passing symbols",
                "no_branches" => {
                    "passing symbols met the configured branch policy including any allowed loop back-edges"
                }
                "forbid_vt_compare" => {
                    "no calls or tail calls to variable-time comparison helpers in passing symbols"
                }
                "fixed_addresses" => {
                    "every reachable memory access in passing symbols resolved to a tracked argument pointer, tracked stack pointer, or fixed PC/RIP-relative/static address plus a constant offset"
                }
                "require_wipe" => {
                    "reachable zeroing stores or verified wipe calls met the configured floor in passing symbols"
                }
                "min_wipe_bytes" => {
                    "distinct bytes of the configured wipe_target were proven zero at every reachable return and tail-call exit in passing symbols"
                }
                "required_zero_ranges" => {
                    "every requested byte interval of wipe_target was proven zero at every reachable return and tail-call exit in passing symbols"
                }
                "timing_profile" => {
                    "passing symbols met the configured instruction profile including its permitted glue"
                }
                "forbid_symbols" => {
                    "none of the forbidden symbol patterns appeared in the artifact's audited symbol table"
                }
                "require_symbols" => {
                    "every required symbol pattern matched at least one symbol in the artifact's audited symbol table"
                }
                "follow_calls" => {
                    "every non-allowlisted direct callee reachable from passing symbols satisfied the caller's constant-time rules within the call-depth bound"
                }
                "split_code" => {
                    "code that the compiler took out of passing symbols and that they call satisfied the same constant-time rules"
                }
                _ => continue,
            };
            out.push(line.to_owned());
        }
        out
    }

    /// Explicit machine-readable statements of what this run does **not** prove.
    #[must_use]
    pub fn non_claims(&self) -> Vec<String> {
        let mut out = Vec::new();
        match self.input_kind {
            InputKind::Assembly => out.push(
                "pre-LTO assembly inspection does not establish what link-time optimization, linker relaxation, or inlining into callers produces afterwards"
                    .to_owned(),
            ),
            InputKind::RelocatableObject | InputKind::StaticArchive => out.push(format!(
                "{} inspection happens before final linking and does not establish final post-LTO executable coverage",
                self.input_kind
            )),
            InputKind::Executable | InputKind::SharedLibrary => out.push(
                "linked inspection covers only symbols still present in the artifact; functions inlined away or stripped cannot be checked"
                    .to_owned(),
            ),
            InputKind::WasmModule => out.push(
                "WebAssembly inspection audits module imports, exports, and optional name sections only; bytecode instruction bodies are not disassembled"
                    .to_owned(),
            ),
            InputKind::ReplayedListing => out.push(
                "replayed-listing inspection verified captured disassembler text only, not a live binary on disk"
                    .to_owned(),
            ),
        }
        out.push(
            "instruction-level rules do not prove full constant-time execution, absence of cache or speculative execution side channels, or microarchitectural timing invariance"
                .to_owned(),
        );
        out.push("Wipe floors exclude trap paths (ud2, brk), panic termination and unwinding. Calls, including panic calls, are assumed to be able to return. No cleanup during unwinding is established.".to_owned());
        let any_without_fixed = self
            .symbols
            .iter()
            .any(|s| !s.checks.iter().any(|c| c.rule == "fixed_addresses"));
        if any_without_fixed {
            out.push(
                "memory access addresses were not checked for data-dependent indexing on symbols without fixed_addresses = true"
                    .to_owned(),
            );
        }
        // Surface timing-profile non-claims (e.g. PSTATE.DIT / IA32_UARCH_MISC_CTL.DOITM).
        let mut seen_non_claims = BTreeSet::new();
        for check in self.symbols.iter().flat_map(|s| &s.checks) {
            if check.rule == "timing_profile" {
                for note in &check.observed {
                    if let Some(nc) = note.strip_prefix("non-claim: ")
                        && seen_non_claims.insert(nc.to_owned())
                    {
                        out.push(nc.to_owned());
                    }
                }
            }
        }
        if !self.not_checked.is_empty() {
            out.push(format!(
                "did not check {} marked allow_inlined and absent",
                count(self.not_checked.len(), "policy symbol")
            ));
        }
        if !self.errors.is_empty() {
            out.push(format!(
                "inspection was incomplete ({}); no pass is claimed",
                count(self.errors.len(), "error")
            ));
        }
        if self.caller_supplied_provenance.is_some() {
            out.push(CALLER_SUPPLIED_PROVENANCE_NOTE.to_owned());
        }
        for fact in &self.facts {
            if let Some(nc) = fact.strip_prefix("non-claim: ") {
                out.push(nc.to_owned());
            }
        }
        out
    }

    /// The report as text (without `--explain-wipe` byte diagrams).
    #[must_use]
    pub fn render(&self) -> String {
        self.render_with_explain(false)
    }

    /// The report as text, optionally including the `--explain-wipe` visual
    /// ASCII byte-coverage diagrams under byte-wipe checks.
    #[must_use]
    #[allow(
        clippy::too_many_lines,
        reason = "the report is written top to bottom in the order it is read"
    )]
    pub fn render_with_explain(&self, explain_wipe: bool) -> String {
        let mut out = String::new();
        let _ = writeln!(out, "toolmark {}", env!("CARGO_PKG_VERSION"));
        let _ = writeln!(out, "mode: {}", self.mode);
        let _ = writeln!(out, "input kind: {}", self.input_kind);
        let _ = writeln!(out, "claim: {}", self.claim());
        let _ = writeln!(
            out,
            "target: {} ({})",
            one_line(&self.target),
            self.arch_name()
        );
        for input in &self.inputs {
            let _ = writeln!(out, "input: {}", one_line(&input.path));
            let _ = writeln!(out, "input sha256: {}", one_line(&input.sha256));
        }
        for fact in &self.facts {
            let _ = writeln!(out, "{}", one_line(fact));
        }
        let _ = writeln!(out, "policy: {}", one_line(&self.policy_path));
        let _ = writeln!(out, "policy sha256: {}", one_line(&self.policy_sha256));
        if let Some(text) = &self.caller_supplied_provenance {
            let _ = writeln!(out, "caller_supplied_provenance: {}", one_line(text));
        }
        for warning in &self.warnings {
            let _ = writeln!(out, "warning: {}", one_line(warning));
        }

        if !self.artifact_checks.is_empty() {
            let _ = writeln!(
                out,
                "\nartifact symbol closure ({} checks):",
                self.artifact_checks.len()
            );
            for check in &self.artifact_checks {
                let state = if check.passed { "ok" } else { "FAILED" };
                let _ = writeln!(
                    out,
                    "  {}: {state}: {}",
                    one_line(check.rule),
                    one_line(&check.summary)
                );
                for line in &check.observed {
                    let _ = writeln!(out, "    {}", one_line(line));
                }
            }
        }

        let _ = writeln!(
            out,
            "\nchecked ({} claims, {} symbols):",
            self.mode,
            self.symbols.len()
        );
        for symbol in &self.symbols {
            let _ = writeln!(out, "  symbol {}", one_line(&symbol.shown));
            let raw: Vec<&str> = symbol
                .raw
                .iter()
                .map(String::as_str)
                .filter(|raw| *raw != symbol.shown)
                .collect();
            if !raw.is_empty() {
                let _ = writeln!(out, "    raw: {}", one_line(&raw.join(", ")));
            }
            let _ = writeln!(out, "    policy: {}", one_line(&symbol.entry));
            let _ = writeln!(out, "    resolved: {}", one_line(&symbol.place));
            for check in &symbol.checks {
                let state = if check.passed { "ok" } else { "FAILED" };
                let _ = writeln!(
                    out,
                    "    {}: {state}: {}",
                    one_line(check.rule),
                    one_line(&check.summary)
                );
                if explain_wipe && let Some(cov) = &check.wipe_coverage {
                    for line in &cov.ascii_map {
                        let _ = writeln!(out, "      {}", one_line(line));
                    }
                }
                for line in &check.observed {
                    let _ = writeln!(out, "      {}", one_line(line));
                }
            }
        }
        if !self.not_checked.is_empty() {
            let _ = writeln!(out, "\nnot checked ({}):", self.not_checked.len());
            for line in &self.not_checked {
                let _ = writeln!(out, "  {}", one_line(line));
            }
        }
        if !self.out_of_scope.is_empty() {
            let _ = writeln!(
                out,
                "\npolicy entries outside this run ({}):",
                self.out_of_scope.len()
            );
            for line in &self.out_of_scope {
                let _ = writeln!(out, "  {}", one_line(line));
            }
        }
        if !self.failures.is_empty() {
            let _ = writeln!(out, "\nrule failures ({}):", self.failures.len());
            for failure in &self.failures {
                let src = match (&failure.source_file, failure.source_line) {
                    (Some(file), Some(line)) => format!(" ({}:{line})", one_line(file)),
                    (Some(file), None) => format!(" ({})", one_line(file)),
                    _ => String::new(),
                };
                let _ = writeln!(
                    out,
                    "  RULE FAILURE: {}: {}: `{}` at {}{src}: {}",
                    one_line(&failure.symbol),
                    one_line(failure.rule),
                    one_line(&failure.instruction),
                    one_line(&failure.at),
                    one_line(&failure.detail)
                );
            }
        }
        if !self.errors.is_empty() {
            let _ = writeln!(out, "\ninspection errors ({}):", self.errors.len());
            for error in &self.errors {
                let _ = writeln!(out, "  INSPECTION ERROR: {}", one_line(error));
            }
        }
        let pass_claim = match self.input_kind {
            InputKind::Assembly => "This is a pre-LTO claim only.",
            InputKind::Executable | InputKind::SharedLibrary => {
                "This is a linked-artifact claim only."
            }
            InputKind::StaticArchive => {
                "This is a static-archive claim only (not a final linked executable)."
            }
            InputKind::RelocatableObject => {
                "This is a relocatable-object claim only (not a final linked executable)."
            }
            InputKind::WasmModule => {
                "This is a WebAssembly symbol-closure claim only (bytecode was not disassembled)."
            }
            InputKind::ReplayedListing => "This is a replayed-listing claim only.",
        };
        let line = match self.verdict() {
            Verdict::Pass if self.symbols.is_empty() && !self.artifact_checks.is_empty() => {
                format!(
                    "PASS: every artifact symbol-closure rule ({}) held on the {} input. {pass_claim}",
                    self.artifact_checks.len(),
                    self.mode,
                )
            }
            Verdict::Pass => format!(
                "PASS: every rule held on {} of the {} input. {pass_claim}",
                count(self.symbols.len(), "symbol"),
                self.mode,
            ),
            Verdict::RuleFailure => format!(
                "RULE FAILURE: {}{}.",
                count(self.failures.len(), "finding"),
                if self.errors.is_empty() {
                    String::new()
                } else {
                    format!(
                        ", and {} listed above",
                        count(self.errors.len(), "inspection error")
                    )
                }
            ),
            Verdict::InspectionError => format!(
                "INSPECTION ERROR: {} kept the inspection from being complete. No pass is claimed.",
                count(self.errors.len(), "problem")
            ),
        };
        let _ = writeln!(
            out,
            "\nresult: {line} (exit {})",
            self.verdict().exit_code()
        );
        out
    }

    /// The report as JSON, schema 1.
    ///
    /// `caller_supplied_provenance` is the `--compiler-provenance` flag.
    /// Digests, facts and the disassembler are under `observed`.
    #[must_use]
    pub fn render_json(&self) -> String {
        self.report_json().render()
    }

    fn report_json(&self) -> Json {
        let verdict = match self.verdict() {
            Verdict::Pass => "pass",
            Verdict::RuleFailure => "rule_failure",
            Verdict::InspectionError => "inspection_error",
        };
        Json::Obj(vec![
            field("schema_version", Json::Uint(1)),
            field("tool", Json::str("toolmark")),
            field("tool_version", Json::str(env!("CARGO_PKG_VERSION"))),
            field("mode", Json::str(self.mode.name())),
            field("input_kind", Json::str(self.input_kind.name())),
            field("claim", Json::str(self.claim())),
            field("target", Json::str(&self.target)),
            field("arch", Json::str(self.arch_name())),
            field(
                "exit_code",
                Json::Uint(u64::from(self.verdict().exit_code())),
            ),
            field("verdict", Json::str(verdict)),
            field(
                "caller_supplied_provenance",
                match &self.caller_supplied_provenance {
                    Some(text) => Json::str(text),
                    None => Json::Null,
                },
            ),
            field(
                "caller_supplied_provenance_note",
                Json::str(CALLER_SUPPLIED_PROVENANCE_NOTE),
            ),
            field(
                "observed",
                Json::Obj(vec![
                    field(
                        "inputs",
                        Json::Arr(self.inputs.iter().map(input_json).collect()),
                    ),
                    field("policy_path", Json::str(&self.policy_path)),
                    field("policy_sha256", Json::str(&self.policy_sha256)),
                    field(
                        "facts",
                        Json::Arr(self.facts.iter().map(Json::str).collect()),
                    ),
                    field(
                        "disassembler",
                        disassembler_json(self.disassembler.as_ref()),
                    ),
                ]),
            ),
            field(
                "coverage",
                Json::Obj(vec![
                    field(
                        "checked",
                        Json::Arr(self.symbols.iter().map(symbol_json).collect()),
                    ),
                    field(
                        "artifact_checks",
                        Json::Arr(self.artifact_checks.iter().map(check_json).collect()),
                    ),
                    field(
                        "allowed_inlined_omitted",
                        Json::Arr(self.not_checked.iter().map(Json::str).collect()),
                    ),
                    field(
                        "out_of_scope",
                        Json::Arr(self.out_of_scope.iter().map(Json::str).collect()),
                    ),
                    field(
                        "incomplete",
                        Json::Arr(self.errors.iter().map(Json::str).collect()),
                    ),
                ]),
            ),
            field(
                "findings",
                Json::Arr(self.failures.iter().map(finding_json).collect()),
            ),
            field(
                "inspection_errors",
                Json::Arr(self.errors.iter().map(Json::str).collect()),
            ),
            field(
                "warnings",
                Json::Arr(self.warnings.iter().map(Json::str).collect()),
            ),
            field(
                "non_claims",
                Json::Arr(self.non_claims().into_iter().map(Json::Str).collect()),
            ),
        ])
    }

    /// The report as SARIF 2.1.0 JSON.
    ///
    /// Sets `runs[0].invocations[0].executionSuccessful = false` whenever any
    /// inspection error occurred (exit 2, or exit 1 with incomplete coverage)
    /// so inspection gaps never masquerade as 0 alerts.
    #[must_use]
    #[allow(
        clippy::too_many_lines,
        reason = "the SARIF 2.1.0 document reads best as one schema"
    )]
    pub fn render_sarif(&self) -> String {
        let mut rule_ids: BTreeSet<&str> = BTreeSet::new();
        for f in &self.failures {
            rule_ids.insert(f.rule);
        }
        let rules_json: Vec<Json> = rule_ids
            .into_iter()
            .map(|id| {
                Json::Obj(vec![
                    field("id", Json::str(id)),
                    field(
                        "shortDescription",
                        Json::Obj(vec![field("text", Json::str(sarif_rule_description(id)))]),
                    ),
                    field(
                        "defaultConfiguration",
                        Json::Obj(vec![field("level", Json::str("error"))]),
                    ),
                ])
            })
            .collect();

        let fallback_uri = self.inputs.first().map_or("", |input| input.path.as_str());
        let results_json: Vec<Json> = self
            .failures
            .iter()
            .map(|f| sarif_result_json(f, fallback_uri))
            .collect();

        let mut notifications_json: Vec<Json> = self
            .errors
            .iter()
            .map(|error| {
                Json::Obj(vec![
                    field("level", Json::str("error")),
                    field("message", Json::Obj(vec![field("text", Json::str(error))])),
                ])
            })
            .collect();
        for warning in &self.warnings {
            notifications_json.push(Json::Obj(vec![
                field("level", Json::str("warning")),
                field(
                    "message",
                    Json::Obj(vec![field("text", Json::str(warning))]),
                ),
            ]));
        }

        let execution_successful = self.errors.is_empty();
        let sarif = Json::Obj(vec![
            field(
                "$schema",
                Json::str("https://json.schemastore.org/sarif-2.1.0.json"),
            ),
            field("version", Json::str("2.1.0")),
            field(
                "runs",
                Json::Arr(vec![Json::Obj(vec![
                    field(
                        "tool",
                        Json::Obj(vec![field(
                            "driver",
                            Json::Obj(vec![
                                field("name", Json::str("toolmark")),
                                field("version", Json::str(env!("CARGO_PKG_VERSION"))),
                                field(
                                    "informationUri",
                                    Json::str("https://github.com/thulite-ai/toolmark"),
                                ),
                                field("rules", Json::Arr(rules_json)),
                            ]),
                        )]),
                    ),
                    field(
                        "invocations",
                        Json::Arr(vec![Json::Obj(vec![
                            field("executionSuccessful", Json::Bool(execution_successful)),
                            field(
                                "exitCode",
                                Json::Uint(u64::from(self.verdict().exit_code())),
                            ),
                            field("toolExecutionNotifications", Json::Arr(notifications_json)),
                            field(
                                "properties",
                                Json::Obj(vec![
                                    field("mode", Json::str(self.mode.name())),
                                    field("input_kind", Json::str(self.input_kind.name())),
                                    field("claim", Json::str(self.claim())),
                                    field("target", Json::str(&self.target)),
                                    field("arch", Json::str(self.arch_name())),
                                    field("policy_path", Json::str(&self.policy_path)),
                                    field("policy_sha256", Json::str(&self.policy_sha256)),
                                    field(
                                        "non_claims",
                                        Json::Arr(
                                            self.non_claims().into_iter().map(Json::Str).collect(),
                                        ),
                                    ),
                                ]),
                            ),
                        ])]),
                    ),
                    field("results", Json::Arr(results_json)),
                ])]),
            ),
        ]);
        sarif.render()
    }

    /// Emits a `thulite-evidence-v1` JSON envelope carrying subject digests,
    /// policy binding, findings, explicit `claims`, and explicit `non_claims`.
    #[must_use]
    pub fn render_evidence(&self) -> String {
        self.evidence().render()
    }

    pub(crate) fn evidence(&self) -> Evidence {
        let mut receipt = Evidence::new("check");
        receipt.exit_code = self.verdict().exit_code();
        receipt.complete = self.errors.is_empty();
        receipt.claims = self.claims();
        receipt.non_claims.extend(self.non_claims());
        receipt.details = self.report_json();
        if self.policy_path != "<cli-flags>" {
            receipt.subject("policy", &self.policy_path, &self.policy_sha256);
        }
        let role = if self.mode == Mode::Asm {
            "assembly"
        } else {
            "binary"
        };
        for input in &self.inputs {
            receipt.subject(role, &input.path, &input.sha256);
        }
        receipt
    }
}

/// A single serializer for checks, comparisons and early failures.
pub(crate) struct Evidence {
    pub command: &'static str,
    pub complete: bool,
    pub exit_code: u8,
    pub claims: Vec<String>,
    pub non_claims: Vec<String>,
    pub details: Json,
    subjects: BTreeSet<(String, String, String)>,
}

impl Evidence {
    pub(crate) fn new(command: &'static str) -> Self {
        Self {
            command,
            complete: false,
            exit_code: 2,
            claims: Vec::new(),
            non_claims: vec!["unsigned receipt does not establish signer authenticity".to_owned()],
            details: Json::Obj(Vec::new()),
            subjects: BTreeSet::new(),
        }
    }

    pub(crate) fn subject(&mut self, role: &str, name: &str, digest: &str) {
        self.subjects
            .insert((role.to_owned(), name.to_owned(), digest.to_owned()));
    }

    pub(crate) fn bind(&mut self, role: &str, name: &str, bytes: &[u8]) {
        self.subject(role, name, &crate::sha256::hex_digest(bytes));
    }

    pub(crate) fn error(&mut self, error: &str) {
        self.complete = false;
        self.exit_code = 2;
        self.claims.clear();
        self.non_claims
            .push("incomplete operation establishes no pass".to_owned());
        self.details = Json::Obj(vec![field("error", Json::str(error))]);
    }

    pub(crate) fn render(self) -> String {
        let outcome = match (self.command, self.exit_code) {
            ("demo", 0) => "info",
            (_, 0) if self.complete => "pass",
            (_, 1) => "fail",
            _ => "unknown",
        };
        let subjects = self
            .subjects
            .iter()
            .map(|(role, name, digest)| {
                Json::Obj(vec![
                    field("role", Json::str(role)),
                    field("name", Json::str(name)),
                    field("sha256", Json::str(digest)),
                ])
            })
            .collect();
        Json::Obj(vec![
            field("schema", Json::str(EVIDENCE_SCHEMA)),
            field("tool", Json::str("toolmark")),
            field("tool_version", Json::str(env!("CARGO_PKG_VERSION"))),
            field("command", Json::str(self.command)),
            field("outcome", Json::str(outcome)),
            field("complete", Json::Bool(self.complete && self.exit_code != 2)),
            field("exit_code", Json::Uint(u64::from(self.exit_code))),
            field("subjects", Json::Arr(subjects)),
            field(
                "claims",
                Json::Arr(self.claims.iter().map(Json::str).collect()),
            ),
            field(
                "non_claims",
                Json::Arr(self.non_claims.iter().map(Json::str).collect()),
            ),
            field("details", self.details),
        ])
        .render()
    }
}

/// Renders a minimal SARIF 2.1.0 error report for an inspection failure that
/// occurred before a [`Report`] could be constructed (`executionSuccessful = false`).
#[must_use]
pub fn render_sarif_error(error: &str) -> String {
    let sarif = Json::Obj(vec![
        field(
            "$schema",
            Json::str("https://json.schemastore.org/sarif-2.1.0.json"),
        ),
        field("version", Json::str("2.1.0")),
        field(
            "runs",
            Json::Arr(vec![Json::Obj(vec![
                field(
                    "tool",
                    Json::Obj(vec![field(
                        "driver",
                        Json::Obj(vec![
                            field("name", Json::str("toolmark")),
                            field("version", Json::str(env!("CARGO_PKG_VERSION"))),
                            field(
                                "informationUri",
                                Json::str("https://github.com/thulite-ai/toolmark"),
                            ),
                            field("rules", Json::Arr(Vec::new())),
                        ]),
                    )]),
                ),
                field(
                    "invocations",
                    Json::Arr(vec![Json::Obj(vec![
                        field("executionSuccessful", Json::Bool(false)),
                        field("exitCode", Json::Uint(2)),
                        field(
                            "toolExecutionNotifications",
                            Json::Arr(vec![Json::Obj(vec![
                                field("level", Json::str("error")),
                                field("message", Json::Obj(vec![field("text", Json::str(error))])),
                            ])]),
                        ),
                    ])]),
                ),
                field("results", Json::Arr(Vec::new())),
            ])]),
        ),
    ]);
    sarif.render()
}

/// Renders an inconclusive `thulite-evidence-v1` envelope for an inspection
/// failure that occurred before a [`Report`] could be constructed.
#[must_use]
pub fn render_evidence_error(policy_path: &str, error: &str) -> String {
    let mut receipt = Evidence::new("check");
    receipt.error(error);
    if let Json::Obj(details) = &mut receipt.details {
        details.push(field("policy_path", Json::str(policy_path)));
    }
    receipt.render()
}

fn sarif_rule_description(rule: &str) -> &'static str {
    match rule {
        "forbid_division" => {
            "Disallow integer and floating-point division instructions and division helper calls"
        }
        "no_float_div" => "Disallow floating-point division instructions",
        "forbid_mnemonics" => "Disallow explicitly listed machine instruction mnemonics",
        "no_branches" => {
            "Disallow conditional branches, indirect jumps, indirect calls, and data-dependent repeats"
        }
        "forbid_vt_compare" => {
            "Disallow calls and tail calls to variable-time memory/string comparison helpers"
        }
        "slice_ct_eq" => "Require guarded single-loop constant-time slice comparison shape",
        "fixed_addresses" => {
            "Require all memory loads and stores to use tracked argument, stack, or static fixed addresses"
        }
        "timing_profile" => {
            "Require all instruction mnemonics to belong to a versioned hardware timing allowlist"
        }
        "require_wipe" => "Require reachable zeroing stores or verified wipe calls",
        "min_memset_bytes" => "Require a single proven zero fill meeting the byte floor",
        "min_wipe_bytes" => {
            "Require distinct bytes of wipe_target proven zero on every returning path"
        }
        "required_zero_ranges" => {
            "Require specific byte intervals of wipe_target proven zero on every returning path"
        }
        "require_wipe_in_loop" => "Require a counted wipe operation on a reachable cycle",
        "require_call_in_loop" => "Require a counted wipe helper call on a reachable cycle",
        "forbid_symbols" => "Disallow symbols matching forbidden patterns anywhere in the artifact",
        "require_symbols" => {
            "Require at least one symbol matching each required pattern in the artifact"
        }
        "follow_calls" => {
            "Transitively check direct callees under the caller's constant-time rules"
        }
        "split_code" => {
            "Check code that the compiler split off into other functions under the caller's constant-time rules"
        }
        _ => "Toolmark constant-time or wipe policy rule",
    }
}

fn sarif_result_json(finding: &Finding, fallback_uri: &str) -> Json {
    let (uri, line) = match (&finding.source_file, finding.source_line) {
        (Some(file), line) => (file.as_str(), line),
        (None, _) => {
            if let Some((path, line_str)) = finding.at.rsplit_once(':')
                && let Ok(num) = line_str.parse::<u32>()
                && num > 0
            {
                (path, Some(num))
            } else {
                (fallback_uri, None)
            }
        }
    };
    let mut phys = vec![field(
        "artifactLocation",
        Json::Obj(vec![field("uri", Json::Str(path_uri(uri)))]),
    )];
    if let Some(start_line) = line {
        phys.push(field(
            "region",
            Json::Obj(vec![field("startLine", Json::Uint(u64::from(start_line)))]),
        ));
    }
    let message = format!(
        "{}: {}: `{}` at {}: {}",
        finding.symbol, finding.rule, finding.instruction, finding.at, finding.detail
    );
    Json::Obj(vec![
        field("ruleId", Json::str(finding.rule)),
        field("level", Json::str("error")),
        field(
            "message",
            Json::Obj(vec![field("text", Json::str(message))]),
        ),
        field(
            "locations",
            Json::Arr(vec![Json::Obj(vec![
                field("physicalLocation", Json::Obj(phys)),
                field(
                    "logicalLocations",
                    Json::Arr(vec![Json::Obj(vec![
                        field("name", Json::str(&finding.symbol)),
                        field("kind", Json::str("function")),
                    ])]),
                ),
            ])]),
        ),
        field(
            "properties",
            Json::Obj(vec![
                field("instruction", Json::str(&finding.instruction)),
                field("at", Json::str(&finding.at)),
            ]),
        ),
    ])
}

fn input_json(input: &Input) -> Json {
    Json::Obj(vec![
        field("path", Json::str(&input.path)),
        field("sha256", Json::str(&input.sha256)),
    ])
}

fn symbol_json(symbol: &SymbolReport) -> Json {
    Json::Obj(vec![
        field("symbol", Json::str(&symbol.shown)),
        field("policy", Json::str(&symbol.entry)),
        field("resolved", Json::str(&symbol.place)),
        field(
            "instruction_count",
            Json::Uint(u64::try_from(symbol.instruction_count).unwrap_or(u64::MAX)),
        ),
        field("raw", Json::Arr(symbol.raw.iter().map(Json::str).collect())),
        field(
            "rules",
            Json::Arr(symbol.checks.iter().map(check_json).collect()),
        ),
    ])
}

fn interval_list_json(intervals: &[(i64, i64)]) -> Json {
    Json::Arr(
        intervals
            .iter()
            .map(|&(lo, hi)| Json::Arr(vec![Json::Int(lo), Json::Int(hi)]))
            .collect(),
    )
}

fn wipe_coverage_json(cov: &WipeCoverage) -> Json {
    Json::Obj(vec![
        field("target", Json::str(&cov.target)),
        field("proven_bytes", Json::Uint(cov.proven_bytes)),
        field(
            "floor_bytes",
            match cov.floor_bytes {
                Some(n) => Json::Uint(u64::from(n)),
                None => Json::Null,
            },
        ),
        field("zero_intervals", interval_list_json(&cov.zero_intervals)),
        field(
            "required_intervals",
            interval_list_json(&cov.required_intervals),
        ),
        field(
            "missing_intervals",
            interval_list_json(&cov.missing_intervals),
        ),
        field(
            "weakest_exit",
            match &cov.weakest_exit {
                Some(exit) => Json::str(exit),
                None => Json::Null,
            },
        ),
        field(
            "last_clobber",
            match &cov.last_clobber {
                Some(clobber) => Json::str(clobber),
                None => Json::Null,
            },
        ),
        field(
            "ascii_map",
            Json::Arr(cov.ascii_map.iter().map(Json::str).collect()),
        ),
    ])
}

fn check_json(check: &Check) -> Json {
    let mut fields = vec![
        field("rule", Json::str(check.rule)),
        field("passed", Json::Bool(check.passed)),
        field("summary", Json::str(&check.summary)),
        field(
            "observed",
            Json::Arr(check.observed.iter().map(Json::str).collect()),
        ),
    ];
    if let Some(cov) = &check.wipe_coverage {
        fields.push(field("wipe_coverage", wipe_coverage_json(cov)));
    }
    Json::Obj(fields)
}

fn finding_json(finding: &Finding) -> Json {
    Json::Obj(vec![
        field("symbol", Json::str(&finding.symbol)),
        field("rule", Json::str(finding.rule)),
        field("instruction", Json::str(&finding.instruction)),
        field("at", Json::str(&finding.at)),
        field("detail", Json::str(&finding.detail)),
        field(
            "source_file",
            match &finding.source_file {
                Some(file) => Json::str(file),
                None => Json::Null,
            },
        ),
        field(
            "source_line",
            match finding.source_line {
                Some(line) => Json::Uint(u64::from(line)),
                None => Json::Null,
            },
        ),
    ])
}

fn disassembler_json(disassembler: Option<&Disassembler>) -> Json {
    let Some(disassembler) = disassembler else {
        return Json::Null;
    };
    Json::Obj(vec![
        field("tool", Json::str(&disassembler.tool)),
        field("version", Json::str(&disassembler.version)),
        field(
            "invocations",
            Json::Arr(disassembler.invocations.iter().map(Json::str).collect()),
        ),
    ])
}

/// `1 run`, `2 runs`, `2 matches`, `2 entries`.
pub(crate) fn count(n: impl std::fmt::Display, what: &str) -> String {
    let n = n.to_string();
    if n == "1" {
        return format!("1 {what}");
    }
    let (stem, end) = match what.strip_suffix('y') {
        Some(stem) => (stem, "ies"),
        None if what.ends_with(['s', 'h', 'x']) => (what, "es"),
        None => (what, "s"),
    };
    format!("{n} {stem}{end}")
}

/// Escape untrusted fields before interpolating them into human-readable lines.
/// Text that a CI runner would obey as a command in its log is broken by an
/// escape too.
pub(crate) fn one_line(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    // Runners obey `::error::` only at the start of a line. Elsewhere it is a
    // part of ordinary Rust names such as `a::error::b`.
    let mut first = true;
    for (at, ch) in text.char_indices() {
        let rest = text.get(at..).unwrap_or_default();
        let command = json::starts_log_command(rest) || (first && rest.starts_with("::"));
        first &= !ch.is_ascii_graphic();
        match ch {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if command || json::unsafe_text(c) => json::push_escape(&mut out, c),
            c => out.push(c),
        }
    }
    out
}

/// Encode a path as UTF-8 octets, retaining only unreserved characters
/// and path separators. A double leading slash must not create an authority.
fn path_uri(path: &str) -> String {
    let mut out = String::new();
    for (i, byte) in path.bytes().enumerate() {
        if byte.is_ascii_alphanumeric()
            || matches!(byte, b'-' | b'_' | b'.' | b'~')
            || (byte == b'/' && !(i == 0 && path.starts_with("//")))
        {
            out.push(char::from(byte));
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

/// Whether subtle ANSI colors should be emitted for an output stream.
/// Honors `NO_COLOR` (<https://no-color.org/>), `TERM=dumb`, and non-TTY streams.
#[must_use]
pub(crate) fn should_color(is_tty: bool) -> bool {
    is_tty
        && std::env::var_os("NO_COLOR").is_none_or(|value| value.is_empty())
        && std::env::var_os("TERM").is_none_or(|value| value != "dumb")
}

/// Applies subtle ANSI colors to human-readable text output for TTY terminals
/// (`PASS`, `RULE FAILURE`, `INSPECTION ERROR`, warnings, and wipe-map bytes).
#[must_use]
pub(crate) fn colorize_text(text: &str) -> String {
    const GREEN: &str = "\x1b[32m";
    const BOLD_GREEN: &str = "\x1b[1;32m";
    const RED: &str = "\x1b[31m";
    const BOLD_RED: &str = "\x1b[1;31m";
    const BOLD_AMBER: &str = "\x1b[1;33m";
    const RESET: &str = "\x1b[0m";

    let mut out = String::with_capacity(text.len().saturating_add(128));
    for line in text.split_inclusive('\n') {
        let (body, nl) = line.strip_suffix('\n').map_or((line, ""), |b| (b, "\n"));
        let colored = if let Some(rest) = body.strip_prefix("result: PASS:") {
            format!("result: {BOLD_GREEN}PASS{RESET}:{rest}")
        } else if let Some(rest) = body.strip_prefix("result: RULE FAILURE:") {
            format!("result: {BOLD_RED}RULE FAILURE{RESET}:{rest}")
        } else if let Some(rest) = body.strip_prefix("result: INSPECTION ERROR:") {
            format!("result: {BOLD_AMBER}INSPECTION ERROR{RESET}:{rest}")
        } else if let Some(rest) = body.strip_prefix("result: NO REGRESSIONS") {
            format!("result: {BOLD_GREEN}NO REGRESSIONS{RESET}{rest}")
        } else if let Some(rest) = body.strip_prefix("result: REGRESSION DETECTED") {
            format!("result: {BOLD_RED}REGRESSION DETECTED{RESET}{rest}")
        } else if let Some(rest) = body.strip_prefix("  RULE FAILURE:") {
            format!("  {BOLD_RED}RULE FAILURE{RESET}:{rest}")
        } else if let Some(rest) = body.strip_prefix("  INSPECTION ERROR:") {
            format!("  {BOLD_AMBER}INSPECTION ERROR{RESET}:{rest}")
        } else if let Some(rest) = body.strip_prefix("  REGRESSION:") {
            format!("  {BOLD_RED}REGRESSION{RESET}:{rest}")
        } else if let Some(rest) = body.strip_prefix("  WIPE REGRESSION:") {
            format!("  {BOLD_RED}WIPE REGRESSION{RESET}:{rest}")
        } else if let Some(rest) = body.strip_prefix("  OMITTED:") {
            format!("  {BOLD_AMBER}OMITTED{RESET}:{rest}")
        } else if let Some(rest) = body.strip_prefix("  FIXED:") {
            format!("  {BOLD_GREEN}FIXED{RESET}:{rest}")
        } else if let Some(rest) = body.strip_prefix("warning:") {
            format!("{BOLD_AMBER}warning{RESET}:{rest}")
        } else if let Some(rest) = body.strip_prefix("INSPECTION ERROR:") {
            format!("{BOLD_AMBER}INSPECTION ERROR{RESET}:{rest}")
        } else if is_wipe_map_bar(body) {
            colorize_wipe_bar(body, GREEN, RED, RESET)
        } else if body.contains("█ = proven zero, ? = not established") {
            body.replace(
                "█ = proven zero, ? = not established",
                &format!("{GREEN}█{RESET} = proven zero, {RED}?{RESET} = not established"),
            )
        } else if let Some((left, right)) = body.split_once(": ok: ") {
            format!("{left}: {GREEN}ok{RESET}: {right}")
        } else if let Some((left, right)) = body.split_once(": FAILED: ") {
            format!("{left}: {BOLD_RED}FAILED{RESET}: {right}")
        } else if let Some(prefix) = body.strip_suffix("  held") {
            format!("{prefix}  {GREEN}held{RESET}")
        } else if let Some(prefix) = body.strip_suffix("  caught") {
            format!("{prefix}  {BOLD_RED}caught{RESET}")
        } else {
            body.to_owned()
        };
        out.push_str(&colored);
        out.push_str(nl);
    }
    out
}

fn is_wipe_map_bar(line: &str) -> bool {
    let trimmed = line.trim_start();
    trimmed.starts_with('[')
        && trimmed.contains("..")
        && trimmed.contains(")  ")
        && (trimmed.contains('█') || trimmed.contains('?'))
}

fn colorize_wipe_bar(line: &str, green: &str, red: &str, reset: &str) -> String {
    let Some(split) = line.find(")  ") else {
        return line.to_owned();
    };
    let bar_start = split.saturating_add(3);
    let prefix = line.get(..bar_start).unwrap_or("");
    let tail = line.get(bar_start..).unwrap_or("");
    let bar_end = tail.find("  (").unwrap_or(tail.len());
    let bar = tail.get(..bar_end).unwrap_or("");
    let suffix = tail.get(bar_end..).unwrap_or("");
    let mut out = String::with_capacity(line.len().saturating_add(32));
    out.push_str(prefix);
    let mut active: Option<&str> = None;
    for ch in bar.chars() {
        let want = match ch {
            '█' => Some(green),
            '?' => Some(red),
            _ => None,
        };
        if active != want {
            if active.is_some() {
                out.push_str(reset);
            }
            if let Some(code) = want {
                out.push_str(code);
            }
            active = want;
        }
        out.push(ch);
    }
    if active.is_some() {
        out.push_str(reset);
    }
    out.push_str(suffix);
    out
}

#[cfg(test)]
mod tests {
    use super::{colorize_text, one_line, should_color};

    #[test]
    fn a_name_is_shown_as_it_is_unless_a_ci_runner_would_obey_it() {
        for name in [
            "<mycrate::error::Handler>::debug",
            "std::group::add-mask",
            "#[a] ## b # #[c]",
        ] {
            assert_eq!(one_line(name), name);
        }
        assert_eq!(
            one_line(" ::error::a ##[add-mask]b #\u{ad}#[c] ##vso[d] ::e"),
            " \\u003a:error::a \\u0023#[add-mask]b \\u0023\\u00ad#[c] \\u0023#vso[d] ::e"
        );
    }

    #[test]
    fn colorizer_highlights_verdicts_and_wipe_bars_and_respects_non_tty() {
        assert!(!should_color(false));
        let sample = "\
warning: --source-lines: no DWARF line info found
    min_wipe_bytes: FAILED: 24 bytes
        [0..32)  ????????████████████████████████  (24/32 B zero)
  RULE FAILURE: f: forbid_division: `divq %rsi`
result: PASS: every rule held
result: RULE FAILURE: 1 finding
result: INSPECTION ERROR: 1 problem
  demo_arg_wipe           32/32 B of arg0 proven zero         held
  demo_sbox_lookup        secret-indexed S-box load caught    caught
";
        let colored = colorize_text(sample);
        assert!(colored.contains("\x1b[1;33mwarning\x1b[0m:"));
        assert!(colored.contains("\x1b[1;31mFAILED\x1b[0m:"));
        assert!(colored.contains("\x1b[31m????????\x1b[0m\x1b[32m████████████████████████\x1b[0m"));
        assert!(colored.contains("\x1b[1;31mRULE FAILURE\x1b[0m"));
        assert!(colored.contains("\x1b[1;32mPASS\x1b[0m"));
        assert!(colored.contains("\x1b[1;33mINSPECTION ERROR\x1b[0m"));
        assert!(colored.contains("\x1b[32mheld\x1b[0m"));
        assert!(colored.contains("\x1b[1;31mcaught\x1b[0m"));
    }
}
