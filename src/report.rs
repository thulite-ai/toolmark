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
}
