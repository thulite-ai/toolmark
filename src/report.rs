//! The report of one run, and the three ways a run can end.

use std::fmt::Write as _;

use crate::model::{Arch, Mode};
use crate::rules::{Check, Finding};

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
    /// One result per rule.
    pub checks: Vec<Check>,
}

/// Everything one run found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Report {
    /// Which input the run inspected.
    pub mode: Mode,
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

    /// The sentence that says which kind of claim this report makes.
    #[must_use]
    pub fn claim(&self) -> &'static str {
        match self.mode {
            Mode::Asm => {
                "pre-LTO: this run read compiler-emitted assembly of single crates. It says nothing about what link-time optimization and inlining into callers do afterwards."
            }
            Mode::Linked => {
                "linked: this run read the disassembly of the final linked artifact, after link-time optimization. It covers only the symbols that still exist there."
            }
        }
    }

    /// The report as text.
    #[must_use]
    #[allow(
        clippy::too_many_lines,
        reason = "the report is written top to bottom in the order it is read"
    )]
    pub fn render(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(out, "crypto-ct-gate {}", env!("CARGO_PKG_VERSION"));
        let _ = writeln!(out, "mode: {}", self.mode);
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
                let _ = writeln!(
                    out,
                    "  RULE FAILURE: {}: {}: `{}` at {}: {}",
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
        let line = match self.verdict() {
            Verdict::Pass => format!(
                "PASS: every rule held on {} symbol(s) of the {} input. This is a {} claim only.",
                self.symbols.len(),
                self.mode,
                match self.mode {
                    Mode::Asm => "pre-LTO",
                    Mode::Linked => "linked-artifact",
                }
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
            field("schema_version", Json::Int(1)),
            field("tool", Json::str("crypto-ct-gate")),
            field("tool_version", Json::str(env!("CARGO_PKG_VERSION"))),
            field("mode", Json::str(self.mode.name())),
            field("claim", Json::str(self.claim())),
            field("target", Json::str(&self.target)),
            field("arch", Json::str(self.arch.name())),
            field(
                "exit_code",
                Json::Int(u64::from(self.verdict().exit_code())),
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
        ]);
        let mut out = String::new();
        write_json(&mut out, &value, 0);
        out.push('\n');
        out
    }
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
        field("raw", Json::Arr(symbol.raw.iter().map(Json::str).collect())),
        field(
            "rules",
            Json::Arr(symbol.checks.iter().map(check_json).collect()),
        ),
    ])
}

fn check_json(check: &Check) -> Json {
    Json::Obj(vec![
        field("rule", Json::str(check.rule)),
        field("passed", Json::Bool(check.passed)),
        field("summary", Json::str(&check.summary)),
        field(
            "observed",
            Json::Arr(check.observed.iter().map(Json::str).collect()),
        ),
    ])
}

fn finding_json(finding: &Finding) -> Json {
    Json::Obj(vec![
        field("symbol", Json::str(&finding.symbol)),
        field("rule", Json::str(finding.rule)),
        field("instruction", Json::str(&finding.instruction)),
        field("at", Json::str(&finding.at)),
        field("detail", Json::str(&finding.detail)),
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

enum Json {
    Null,
    Bool(bool),
    Int(u64),
    Str(String),
    Arr(Vec<Json>),
    Obj(Vec<(String, Json)>),
}

impl Json {
    fn str(text: impl AsRef<str>) -> Self {
        Self::Str(text.as_ref().to_owned())
    }
}

fn field(key: &str, value: Json) -> (String, Json) {
    (key.to_owned(), value)
}

fn write_json(out: &mut String, value: &Json, indent: usize) {
    match value {
        Json::Null => out.push_str("null"),
        Json::Bool(true) => out.push_str("true"),
        Json::Bool(false) => out.push_str("false"),
        Json::Int(number) => {
            let _ = write!(out, "{number}");
        }
        Json::Str(text) => push_json_string(out, text),
        Json::Arr(items) => write_list(out, items, indent),
        Json::Obj(fields) => write_object(out, fields, indent),
    }
}

fn write_list(out: &mut String, items: &[Json], indent: usize) {
    if items.is_empty() {
        out.push_str("[]");
        return;
    }
    out.push_str("[\n");
    for (index, item) in items.iter().enumerate() {
        pad(out, indent.saturating_add(1));
        write_json(out, item, indent.saturating_add(1));
        if index.saturating_add(1) != items.len() {
            out.push(',');
        }
        out.push('\n');
    }
    pad(out, indent);
    out.push(']');
}

fn write_object(out: &mut String, fields: &[(String, Json)], indent: usize) {
    if fields.is_empty() {
        out.push_str("{}");
        return;
    }
    out.push_str("{\n");
    for (index, (key, value)) in fields.iter().enumerate() {
        pad(out, indent.saturating_add(1));
        push_json_string(out, key);
        out.push_str(": ");
        write_json(out, value, indent.saturating_add(1));
        if index.saturating_add(1) != fields.len() {
            out.push(',');
        }
        out.push('\n');
    }
    pad(out, indent);
    out.push('}');
}

fn pad(out: &mut String, indent: usize) {
    for _ in 0..indent {
        out.push_str("  ");
    }
}

fn push_json_string(out: &mut String, text: &str) {
    out.push('"');
    for ch in text.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            other if (u32::from(other)) < 0x20 => {
                let _ = write!(out, "\\u{code:04x}", code = u32::from(other));
            }
            other => out.push(other),
        }
    }
    out.push('"');
}

/// One line for the text report: the JSON escapes, without the quotes.
fn escape_one_line(text: &str) -> String {
    let mut encoded = String::new();
    push_json_string(&mut encoded, text);
    encoded
        .strip_prefix('"')
        .and_then(|body| body.strip_suffix('"'))
        .unwrap_or(&encoded)
        .to_owned()
}
