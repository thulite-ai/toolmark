//! The report of one run, and the three ways a run can end.
//!
//! Renders human-readable text (optionally with `--explain-wipe` ASCII byte
//! maps), schema 1 JSON, SARIF 2.1.0, and the `thulite-evidence-v1` envelope.

use std::collections::BTreeSet;
use std::fmt::Write as _;

use crate::json::{Value as Json, field, push_string};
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
            "checked {} symbol(s) in {} ({}) under policy sha256 {}",
            self.symbols.len(),
            self.input_kind,
            self.arch,
            self.policy_sha256
        ));
        let passed_rules: BTreeSet<&str> = self
            .symbols
            .iter()
            .flat_map(|s| &s.checks)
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
                    "no conditional branches, indirect jumps, indirect calls, or conditional string repeats in passing symbols"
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
                    "every instruction mnemonic in passing symbols belonged to the configured versioned hardware timing allowlist"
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
            InputKind::ReplayedListing => out.push(
                "replayed-listing inspection verified captured disassembler text only, not a live binary on disk"
                    .to_owned(),
            ),
        }
        out.push(
            "instruction-level rules do not prove full constant-time execution, absence of cache or speculative execution side channels, or microarchitectural timing invariance"
                .to_owned(),
        );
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
                "{} policy symbol(s) marked allow_inlined were absent and not checked",
                self.not_checked.len()
            ));
        }
        if !self.errors.is_empty() {
            out.push(format!(
                "inspection was incomplete ({} error(s)); no pass is claimed",
                self.errors.len()
            ));
        }
        if self.caller_supplied_provenance.is_some() {
            out.push(CALLER_SUPPLIED_PROVENANCE_NOTE.to_owned());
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
        let _ = writeln!(out, "target: {} ({})", self.target, self.arch);
        for input in &self.inputs {
            let _ = writeln!(out, "input: {}", input.path);
            let _ = writeln!(out, "input sha256: {}", input.sha256);
        }
        for fact in &self.facts {
            let _ = writeln!(out, "{fact}");
        }
        let _ = writeln!(out, "policy: {}", self.policy_path);
        let _ = writeln!(out, "policy sha256: {}", self.policy_sha256);
        if let Some(text) = &self.caller_supplied_provenance {
            let _ = writeln!(out, "caller_supplied_provenance: {}", escape_one_line(text));
        }

        let _ = writeln!(
            out,
            "\nchecked ({} claims, {} symbols):",
            self.mode,
            self.symbols.len()
        );
        for symbol in &self.symbols {
            let _ = writeln!(out, "  symbol {}", symbol.shown);
            let raw: Vec<&str> = symbol
                .raw
                .iter()
                .map(String::as_str)
                .filter(|raw| *raw != symbol.shown)
                .collect();
            if !raw.is_empty() {
                let _ = writeln!(out, "    raw: {}", raw.join(", "));
            }
            let _ = writeln!(out, "    policy: {}", symbol.entry);
            let _ = writeln!(out, "    resolved: {}", symbol.place);
            for check in &symbol.checks {
                let state = if check.passed { "ok" } else { "FAILED" };
                let _ = writeln!(out, "    {}: {state}: {}", check.rule, check.summary);
                if explain_wipe && let Some(cov) = &check.wipe_coverage {
                    for line in &cov.ascii_map {
                        let _ = writeln!(out, "      {line}");
                    }
                }
                for line in &check.observed {
                    let _ = writeln!(out, "      {line}");
                }
            }
        }
        if !self.not_checked.is_empty() {
            let _ = writeln!(out, "\nnot checked ({}):", self.not_checked.len());
            for line in &self.not_checked {
                let _ = writeln!(out, "  {line}");
            }
        }
        if !self.out_of_scope.is_empty() {
            let _ = writeln!(
                out,
                "\npolicy entries outside this run ({}):",
                self.out_of_scope.len()
            );
            for line in &self.out_of_scope {
                let _ = writeln!(out, "  {line}");
            }
        }
        if !self.failures.is_empty() {
            let _ = writeln!(out, "\nrule failures ({}):", self.failures.len());
            for failure in &self.failures {
                let src = match (&failure.source_file, failure.source_line) {
                    (Some(file), Some(line)) => format!(" ({file}:{line})"),
                    (Some(file), None) => format!(" ({file})"),
                    _ => String::new(),
                };
                let _ = writeln!(
                    out,
                    "  RULE FAILURE: {}: {}: `{}` at {}{src}: {}",
                    failure.symbol, failure.rule, failure.instruction, failure.at, failure.detail
                );
            }
        }
        if !self.errors.is_empty() {
            let _ = writeln!(out, "\ninspection errors ({}):", self.errors.len());
            for error in &self.errors {
                let _ = writeln!(out, "  INSPECTION ERROR: {error}");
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
            InputKind::ReplayedListing => "This is a replayed-listing claim only.",
        };
        let line = match self.verdict() {
            Verdict::Pass => format!(
                "PASS: every rule held on {} symbol(s) of the {} input. {pass_claim}",
                self.symbols.len(),
                self.mode,
            ),
            Verdict::RuleFailure => format!(
                "RULE FAILURE: {} instruction(s) break a rule{}.",
                self.failures.len(),
                if self.errors.is_empty() {
                    String::new()
                } else {
                    format!(
                        ", and {} inspection error(s) are listed above",
                        self.errors.len()
                    )
                }
            ),
            Verdict::InspectionError => format!(
                "INSPECTION ERROR: {} problem(s) kept the inspection from being complete. No pass is claimed.",
                self.errors.len()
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
    #[allow(
        clippy::too_many_lines,
        reason = "the object is one schema, written in the order a reader sees it"
    )]
    pub fn render_json(&self) -> String {
        let verdict = match self.verdict() {
            Verdict::Pass => "pass",
            Verdict::RuleFailure => "rule_failure",
            Verdict::InspectionError => "inspection_error",
        };
        let value = Json::Obj(vec![
            field("schema_version", Json::Uint(1)),
            field("tool", Json::str("toolmark")),
            field("tool_version", Json::str(env!("CARGO_PKG_VERSION"))),
            field("mode", Json::str(self.mode.name())),
            field("input_kind", Json::str(self.input_kind.name())),
            field("claim", Json::str(self.claim())),
            field("target", Json::str(&self.target)),
            field("arch", Json::str(self.arch.name())),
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
                "non_claims",
                Json::Arr(self.non_claims().into_iter().map(Json::Str).collect()),
            ),
        ]);
        value.render()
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

        let notifications_json: Vec<Json> = self
            .errors
            .iter()
            .map(|error| {
                Json::Obj(vec![
                    field("level", Json::str("error")),
                    field("message", Json::Obj(vec![field("text", Json::str(error))])),
                ])
            })
            .collect();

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
                                    field("arch", Json::str(self.arch.name())),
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
        let outcome = match self.verdict() {
            Verdict::Pass => "pass",
            Verdict::RuleFailure => "fail",
            Verdict::InspectionError => "inconclusive",
        };
        let envelope = Json::Obj(vec![
            field("schema", Json::str(EVIDENCE_SCHEMA)),
            field("tool", Json::str("toolmark")),
            field("version", Json::str(env!("CARGO_PKG_VERSION"))),
            field("claim", Json::str(self.claim())),
            field("outcome", Json::str(outcome)),
            field("complete", Json::Bool(self.errors.is_empty())),
            field(
                "exit_code",
                Json::Uint(u64::from(self.verdict().exit_code())),
            ),
            field(
                "subject",
                Json::Obj(vec![
                    field("mode", Json::str(self.mode.name())),
                    field("input_kind", Json::str(self.input_kind.name())),
                    field("target", Json::str(&self.target)),
                    field("arch", Json::str(self.arch.name())),
                    field(
                        "inputs",
                        Json::Arr(self.inputs.iter().map(input_json).collect()),
                    ),
                    field(
                        "disassembler",
                        disassembler_json(self.disassembler.as_ref()),
                    ),
                    field(
                        "facts",
                        Json::Arr(self.facts.iter().map(Json::str).collect()),
                    ),
                ]),
            ),
            field(
                "policy",
                Json::Obj(vec![
                    field("path", Json::str(&self.policy_path)),
                    field("sha256", Json::str(&self.policy_sha256)),
                ]),
            ),
            field(
                "caller_supplied_provenance",
                match &self.caller_supplied_provenance {
                    Some(text) => Json::str(text),
                    None => Json::Null,
                },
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
                "coverage",
                Json::Obj(vec![
                    field(
                        "checked",
                        Json::Arr(self.symbols.iter().map(symbol_json).collect()),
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
                "claims",
                Json::Arr(self.claims().into_iter().map(Json::Str).collect()),
            ),
            field(
                "non_claims",
                Json::Arr(self.non_claims().into_iter().map(Json::Str).collect()),
            ),
        ]);
        envelope.render()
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
    let envelope = Json::Obj(vec![
        field("schema", Json::str(EVIDENCE_SCHEMA)),
        field("tool", Json::str("toolmark")),
        field("version", Json::str(env!("CARGO_PKG_VERSION"))),
        field(
            "claim",
            Json::str("inconclusive: inspection failed before analysis could complete"),
        ),
        field("outcome", Json::str("inconclusive")),
        field("complete", Json::Bool(false)),
        field("exit_code", Json::Uint(2)),
        field("subject", Json::Null),
        field(
            "policy",
            Json::Obj(vec![
                field("path", Json::str(policy_path)),
                field("sha256", Json::Null),
            ]),
        ),
        field("findings", Json::Arr(Vec::new())),
        field("inspection_errors", Json::Arr(vec![Json::str(error)])),
        field("claims", Json::Arr(Vec::new())),
        field(
            "non_claims",
            Json::Arr(vec![Json::str(
                "inspection could not be completed; no pass or property is claimed",
            )]),
        ),
    ]);
    envelope.render()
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
        Json::Obj(vec![field("uri", Json::str(uri))]),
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

/// One line for the text report: the JSON escapes, without the quotes.
fn escape_one_line(text: &str) -> String {
    let mut encoded = String::new();
    push_string(&mut encoded, text);
    encoded
        .strip_prefix('"')
        .and_then(|body| body.strip_suffix('"'))
        .unwrap_or(&encoded)
        .to_owned()
}
