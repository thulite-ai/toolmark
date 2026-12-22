//! Diffing two `toolmark --format json` reports across a compiler, LLVM, or
//! code change (`toolmark compare <old-report.json> <new-report.json>`).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use crate::json::{self, Value as Json, field};
use crate::report::count;
use crate::split::{self, Tie};

/// A symbol and rule that newly failed in the new report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleChange {
    /// Demangled symbol name, or `whole artifact` for a rule such as
    /// `forbid_symbols`. When a report checks several functions of one name, the
    /// second is `name (2)`.
    pub symbol: String,
    /// Policy rule key.
    pub rule: String,
    /// Summary from the new report.
    pub summary: String,
}

/// Change in instruction count for a symbol checked in both reports.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InsnDelta {
    /// Demangled symbol name.
    pub symbol: String,
    /// Instruction count in the baseline report.
    pub old_insns: u64,
    /// Instruction count in the candidate report.
    pub new_insns: u64,
    /// Signed change (`new_insns - old_insns`).
    pub delta: i64,
}

/// Decrease in proven wiped bytes for a symbol/rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WipeRegression {
    /// Demangled symbol name.
    pub symbol: String,
    /// Policy rule key (`min_wipe_bytes`, `min_memset_bytes`, or `required_zero_ranges`).
    pub rule: String,
    /// Proven bytes in the baseline report.
    pub old_bytes: u64,
    /// Proven bytes in the candidate report.
    pub new_bytes: u64,
}

/// A symbol that was checked in the baseline report (or not omitted) and is now
/// inlined, omitted, or missing in the new report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OmittedChange {
    /// Symbol name.
    pub symbol: String,
    /// Why it is no longer checked.
    pub detail: String,
}

/// Structured comparison between two schema-1 JSON reports.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Comparison {
    /// Whether both input reports had complete inspection coverage.
    pub complete: bool,
    /// Baseline report path or label.
    pub old_label: String,
    /// Candidate report path or label.
    pub new_label: String,
    /// Baseline mode.
    pub old_mode: String,
    /// Candidate mode.
    pub new_mode: String,
    /// Baseline target.
    pub old_target: String,
    /// Candidate target.
    pub new_target: String,
    /// Baseline verdict string.
    pub old_verdict: String,
    /// Candidate verdict string.
    pub new_verdict: String,
    /// Baseline exit code.
    pub old_exit_code: u64,
    /// Candidate exit code.
    pub new_exit_code: u64,
    /// Baseline policy SHA-256.
    pub old_policy_sha256: String,
    /// Candidate policy SHA-256.
    pub new_policy_sha256: String,
    /// Symbols/rules that newly failed in the candidate report.
    pub newly_failing: Vec<RuleChange>,
    /// Symbols/rules that previously failed and now pass.
    pub fixed: Vec<RuleChange>,
    /// Instruction-count deltas for symbols checked in both reports.
    pub instruction_deltas: Vec<InsnDelta>,
    /// Wipe-byte regressions (`new_bytes < old_bytes`).
    pub wipe_byte_regressions: Vec<WipeRegression>,
    /// Symbols newly inlined away, omitted, or missing from coverage.
    pub newly_omitted: Vec<OmittedChange>,
}

/// What the rules on the whole artifact are listed under.
const ARTIFACT: &str = "whole artifact";

struct ParsedSymbol {
    /// The names of the function in the object file.
    raw: Vec<String>,
    insns: Option<u64>,
    rules: BTreeMap<String, (bool, String, Option<u64>)>,
}

struct ParsedReport {
    mode: String,
    target: String,
    verdict: String,
    exit_code: u64,
    policy_sha256: String,
    checked: BTreeMap<String, ParsedSymbol>,
    omitted: BTreeMap<String, String>,
    incomplete: Vec<String>,
}

fn parse_insns_from_resolved(resolved: &str) -> Option<u64> {
    let idx = resolved.find(" instructions")?;
    let before = resolved.get(..idx)?;
    let token = before
        .rsplit(|c: char| !c.is_ascii_digit())
        .next()
        .filter(|s| !s.is_empty())?;
    token.parse::<u64>().ok()
}

fn parse_wipe_bytes(rule: &str, rule_obj: &Json, summary: &str) -> Option<u64> {
    if let Some(bytes) = rule_obj
        .get("wipe_coverage")
        .and_then(|cov| cov.get("proven_bytes"))
        .and_then(Json::as_u64)
    {
        return Some(bytes);
    }
    if rule == "min_wipe_bytes" {
        return summary.split_whitespace().next()?.parse::<u64>().ok();
    }
    if rule == "min_memset_bytes"
        && let Some(rest) = summary.strip_prefix("largest proven zero fill is ")
    {
        return rest.split_whitespace().next()?.parse::<u64>().ok();
    }
    None
}

fn parse_rules(list: Option<&Json>) -> BTreeMap<String, (bool, String, Option<u64>)> {
    let mut rules = BTreeMap::new();
    for r in list.and_then(Json::as_array).into_iter().flatten() {
        let (Some(name), Some(passed), Some(summary)) = (
            r.get("rule").and_then(Json::as_str),
            r.get("passed").and_then(Json::as_bool),
            r.get("summary").and_then(Json::as_str),
        ) else {
            continue;
        };
        let bytes = parse_wipe_bytes(name, r, summary);
        rules.insert(name.to_owned(), (passed, summary.to_owned(), bytes));
    }
    rules
}

/// The rules of each function and of the whole artifact.
fn parse_checked(label: &str, coverage: &Json) -> Result<BTreeMap<String, ParsedSymbol>, String> {
    let mut checked = BTreeMap::new();
    let checked_arr = coverage
        .get("checked")
        .and_then(Json::as_array)
        .ok_or_else(|| format!("{label}: missing `coverage.checked` array"))?;
    for entry in checked_arr {
        let Some(sym) = entry.get("symbol").and_then(Json::as_str) else {
            continue;
        };
        let insns = entry
            .get("instruction_count")
            .and_then(Json::as_u64)
            .or_else(|| {
                entry
                    .get("resolved")
                    .and_then(Json::as_str)
                    .and_then(parse_insns_from_resolved)
            });
        let raw = entry.get("raw").and_then(Json::as_array).into_iter();
        let raw = raw.flatten().filter_map(Json::as_str).map(str::to_owned);
        let parsed = ParsedSymbol {
            raw: raw.collect(),
            insns,
            rules: parse_rules(entry.get("rules")),
        };
        // Two files can each have a function of this name, and two policy
        // entries can check the same one.
        let mut name = sym.to_owned();
        let mut nth = 1_usize;
        while checked.contains_key(&name) {
            nth = nth.saturating_add(1);
            name = format!("{sym} ({nth})");
        }
        checked.insert(name, parsed);
    }
    let rules = parse_rules(coverage.get("artifact_checks"));
    if !rules.is_empty() {
        let artifact = ParsedSymbol {
            raw: Vec::new(),
            insns: None,
            rules,
        };
        checked.insert(ARTIFACT.to_owned(), artifact);
    }
    Ok(checked)
}

fn parse_report(label: &str, text: &str) -> Result<ParsedReport, String> {
    let root = json::parse(text).map_err(|err| format!("{label}: invalid JSON report: {err}"))?;
    let tool = root.get("tool").and_then(Json::as_str);
    if tool != Some("toolmark") {
        return Err(format!(
            "{label}: not a toolmark JSON report (expected `\"tool\": \"toolmark\"`)"
        ));
    }
    let schema = root.get("schema_version").and_then(Json::as_u64);
    if schema != Some(1) {
        return Err(format!(
            "{label}: unsupported report schema_version (expected 1)"
        ));
    }
    let req_str = |key: &str| -> Result<String, String> {
        root.get(key)
            .and_then(Json::as_str)
            .map(str::to_owned)
            .ok_or_else(|| format!("{label}: missing string field `{key}`"))
    };
    let mode = req_str("mode")?;
    let target = req_str("target")?;
    let verdict = req_str("verdict")?;
    let exit_code = root
        .get("exit_code")
        .and_then(Json::as_u64)
        .ok_or_else(|| format!("{label}: missing integer field `exit_code`"))?;
    let policy_sha256 = root
        .get("observed")
        .and_then(|o| o.get("policy_sha256"))
        .and_then(Json::as_str)
        .unwrap_or("")
        .to_owned();

    let coverage = root
        .get("coverage")
        .ok_or_else(|| format!("{label}: missing `coverage` object"))?;
    let checked = parse_checked(label, coverage)?;
    let mut omitted = BTreeMap::new();
    if let Some(arr) = coverage
        .get("allowed_inlined_omitted")
        .and_then(Json::as_array)
    {
        for item in arr {
            if let Some(line) = item.as_str() {
                let sym = line.split(':').next().unwrap_or(line).trim().to_owned();
                omitted.insert(sym, line.to_owned());
            }
        }
    }
    let mut incomplete = Vec::new();
    if let Some(arr) = coverage.get("incomplete").and_then(Json::as_array) {
        for item in arr {
            if let Some(line) = item.as_str() {
                incomplete.push(line.to_owned());
            }
        }
    }

    Ok(ParsedReport {
        mode,
        target,
        verdict,
        exit_code,
        policy_sha256,
        checked,
        omitted,
        incomplete,
    })
}

/// Compares two `toolmark --format json` reports.
///
/// # Errors
/// Returns an error message if either document is not a valid schema-1
/// `toolmark` JSON report.
pub fn compare_json(
    old_label: &str,
    old_text: &str,
    new_label: &str,
    new_text: &str,
) -> Result<Comparison, String> {
    let old = parse_report(old_label, old_text)?;
    let new = parse_report(new_label, new_text)?;

    let mut newly_failing = Vec::new();
    let mut fixed = Vec::new();
    let mut instruction_deltas = Vec::new();
    let mut wipe_byte_regressions = Vec::new();

    for (sym, new_sym) in &new.checked {
        let old_sym = old.checked.get(sym);
        if let (Some(old_n), Some(new_n)) = (old_sym.and_then(|s| s.insns), new_sym.insns) {
            let delta = i64::try_from(new_n)
                .unwrap_or(i64::MAX)
                .saturating_sub(i64::try_from(old_n).unwrap_or(i64::MAX));
            instruction_deltas.push(InsnDelta {
                symbol: sym.clone(),
                old_insns: old_n,
                new_insns: new_n,
                delta,
            });
        }
        for (rule, (new_ok, new_summary, new_bytes)) in &new_sym.rules {
            let old_rule = old_sym.and_then(|s| s.rules.get(rule));
            match (old_rule, *new_ok) {
                (Some((true, _, _)) | None, false) => newly_failing.push(RuleChange {
                    symbol: sym.clone(),
                    rule: rule.clone(),
                    summary: new_summary.clone(),
                }),
                (Some((false, _, _)), true) => fixed.push(RuleChange {
                    symbol: sym.clone(),
                    rule: rule.clone(),
                    summary: new_summary.clone(),
                }),
                _ => {}
            }
            if let (Some((_, _, Some(old_b))), Some(new_b)) = (old_rule, *new_bytes)
                && new_b < *old_b
            {
                wipe_byte_regressions.push(WipeRegression {
                    symbol: sym.clone(),
                    rule: rule.clone(),
                    old_bytes: *old_b,
                    new_bytes: new_b,
                });
            }
        }
    }

    let newly_omitted = omissions(&old, &new);
    Ok(Comparison {
        complete: old.incomplete.is_empty()
            && new.incomplete.is_empty()
            && old.exit_code < 2
            && new.exit_code < 2,
        old_label: old_label.to_owned(),
        new_label: new_label.to_owned(),
        old_mode: old.mode,
        new_mode: new.mode,
        old_target: old.target,
        new_target: new.target,
        old_verdict: old.verdict,
        new_verdict: new.verdict,
        old_exit_code: old.exit_code,
        new_exit_code: new.exit_code,
        old_policy_sha256: old.policy_sha256,
        new_policy_sha256: new.policy_sha256,
        newly_failing,
        fixed,
        instruction_deltas,
        wipe_byte_regressions,
        newly_omitted,
    })
}

/// What the old report checked and the new one does not.
fn omissions(old: &ParsedReport, new: &ParsedReport) -> Vec<OmittedChange> {
    let mut newly_omitted = Vec::new();
    // Reports from before 0.4.0 list a part such as `f.cold` by itself, and later
    // ones count it to `f`.
    let new_names = new.checked.values().flat_map(|symbol| &symbol.raw);
    let new_names: BTreeSet<&str> = new_names.map(String::as_str).collect();
    let absorbed = |symbol: &ParsedSymbol| {
        let mut origins = symbol.raw.iter().flat_map(|raw| split::origins(raw));
        origins.any(|(origin, tie)| tie == Tie::Part && new_names.contains(origin))
    };
    let mut seen_omitted = BTreeSet::new();
    for (sym, old_sym) in &old.checked {
        if !new.checked.contains_key(sym) && !absorbed(old_sym) {
            let detail = if let Some(line) = new.omitted.get(sym) {
                line.clone()
            } else if let Some(err) = new.incomplete.iter().find(|line| line.starts_with(sym)) {
                err.clone()
            } else {
                format!("{sym}: was checked in baseline, absent from new report")
            };
            seen_omitted.insert(sym.clone());
            newly_omitted.push(OmittedChange {
                symbol: sym.clone(),
                detail,
            });
        }
    }
    for (sym, line) in &new.omitted {
        if !old.omitted.contains_key(sym) && seen_omitted.insert(sym.clone()) {
            newly_omitted.push(OmittedChange {
                symbol: sym.clone(),
                detail: line.clone(),
            });
        }
    }
    newly_omitted
}

impl Comparison {
    /// Whether any regression was detected between the baseline and candidate reports.
    #[must_use]
    pub fn has_regressions(&self) -> bool {
        !self.newly_failing.is_empty()
            || !self.wipe_byte_regressions.is_empty()
            || !self.newly_omitted.is_empty()
            || self.new_exit_code > self.old_exit_code
    }

    /// Exit code: `0` when no regressions were found, `1` when regressions were detected.
    #[must_use]
    pub fn exit_code(&self) -> u8 {
        u8::from(self.has_regressions())
    }

    /// Renders a human-readable comparison report, suppressing unchanged
    /// zero-delta symbols by default.
    #[must_use]
    pub fn render(&self) -> String {
        self.render_with_options(false)
    }

    /// Renders a human-readable comparison report. When `show_all` is `true`,
    /// also lists symbols with zero instruction-count delta (`N -> N (0)`).
    #[must_use]
    #[allow(
        clippy::too_many_lines,
        reason = "each regression section renders top-to-bottom in report order"
    )]
    pub fn render_with_options(&self, show_all: bool) -> String {
        use crate::report::one_line;
        let mut out = self.header();
        let _ = writeln!(out, "\nnewly failing rules ({}):", self.newly_failing.len());
        for item in &self.newly_failing {
            let _ = writeln!(
                out,
                "  REGRESSION: {}: {}: {}",
                one_line(&item.symbol),
                one_line(&item.rule),
                one_line(&item.summary)
            );
        }

        let _ = writeln!(
            out,
            "\nwipe-byte regressions ({}):",
            self.wipe_byte_regressions.len()
        );
        for item in &self.wipe_byte_regressions {
            let _ = writeln!(
                out,
                "  WIPE REGRESSION: {}: {}: {} -> {} bytes",
                one_line(&item.symbol),
                one_line(&item.rule),
                item.old_bytes,
                item.new_bytes
            );
        }

        let _ = writeln!(
            out,
            "\nnewly inlined or omitted symbols ({}):",
            self.newly_omitted.len()
        );
        for item in &self.newly_omitted {
            let _ = writeln!(
                out,
                "  OMITTED: {}: {}",
                one_line(&item.symbol),
                one_line(&item.detail)
            );
        }

        if !self.fixed.is_empty() {
            let _ = writeln!(out, "\nfixed rules ({}):", self.fixed.len());
            for item in &self.fixed {
                let _ = writeln!(
                    out,
                    "  FIXED: {}: {}: {}",
                    one_line(&item.symbol),
                    one_line(&item.rule),
                    one_line(&item.summary)
                );
            }
        }

        let changed: Vec<&InsnDelta> = self
            .instruction_deltas
            .iter()
            .filter(|d| d.delta != 0)
            .collect();
        let unchanged = self.instruction_deltas.len().saturating_sub(changed.len());
        if show_all {
            let _ = writeln!(
                out,
                "\ninstruction-count deltas ({}):",
                self.instruction_deltas.len()
            );
            for item in &self.instruction_deltas {
                let sign = if item.delta > 0 { "+" } else { "" };
                let _ = writeln!(
                    out,
                    "  {}: {} -> {} ({sign}{})",
                    one_line(&item.symbol),
                    item.old_insns,
                    item.new_insns,
                    item.delta
                );
            }
        } else if changed.is_empty() {
            let _ = writeln!(
                out,
                "\ninstruction-count deltas: none ({unchanged} unchanged)"
            );
        } else {
            let _ = writeln!(
                out,
                "\ninstruction-count deltas ({} changed, {unchanged} unchanged):",
                changed.len()
            );
            for item in changed {
                let sign = if item.delta > 0 { "+" } else { "" };
                let _ = writeln!(
                    out,
                    "  {}: {} -> {} ({sign}{})",
                    one_line(&item.symbol),
                    item.old_insns,
                    item.new_insns,
                    item.delta
                );
            }
        }

        if self.has_regressions() {
            let _ = writeln!(
                out,
                "\nresult: REGRESSION DETECTED ({} newly failing, {}, {} newly omitted). (exit 1)",
                self.newly_failing.len(),
                count(self.wipe_byte_regressions.len(), "wipe-byte regression"),
                self.newly_omitted.len()
            );
        } else {
            let _ = writeln!(
                out,
                "\nresult: NO REGRESSIONS across {}. (exit 0)",
                count(self.instruction_deltas.len(), "compared symbol")
            );
        }
        out
    }

    fn header(&self) -> String {
        use crate::report::one_line;
        let mut out = String::new();
        let _ = writeln!(out, "toolmark {} compare", env!("CARGO_PKG_VERSION"));
        let _ = writeln!(
            out,
            "baseline:  {} (mode {}, target {}, verdict {}, exit {})",
            one_line(&self.old_label),
            one_line(&self.old_mode),
            one_line(&self.old_target),
            one_line(&self.old_verdict),
            self.old_exit_code
        );
        let _ = writeln!(
            out,
            "candidate: {} (mode {}, target {}, verdict {}, exit {})",
            one_line(&self.new_label),
            one_line(&self.new_mode),
            one_line(&self.new_target),
            one_line(&self.new_verdict),
            self.new_exit_code
        );
        if self.old_policy_sha256 != self.new_policy_sha256 {
            let _ = writeln!(
                out,
                "note: policy sha256 changed ({} -> {})",
                one_line(&self.old_policy_sha256),
                one_line(&self.new_policy_sha256)
            );
        }

        out
    }

    /// Renders a structured JSON diff.
    #[must_use]
    pub fn render_json(&self) -> String {
        self.details().render()
    }

    #[allow(
        clippy::too_many_lines,
        reason = "the comparison JSON schema reads best as one object literal"
    )]
    pub(crate) fn details(&self) -> Json {
        Json::Obj(vec![
            field("schema_version", Json::Uint(1)),
            field("tool", Json::str("toolmark")),
            field("tool_version", Json::str(env!("CARGO_PKG_VERSION"))),
            field("command", Json::str("compare")),
            field("has_regressions", Json::Bool(self.has_regressions())),
            field("exit_code", Json::Uint(u64::from(self.exit_code()))),
            field(
                "baseline",
                Json::Obj(vec![
                    field("path", Json::str(&self.old_label)),
                    field("mode", Json::str(&self.old_mode)),
                    field("target", Json::str(&self.old_target)),
                    field("verdict", Json::str(&self.old_verdict)),
                    field("exit_code", Json::Uint(self.old_exit_code)),
                    field("policy_sha256", Json::str(&self.old_policy_sha256)),
                ]),
            ),
            field(
                "candidate",
                Json::Obj(vec![
                    field("path", Json::str(&self.new_label)),
                    field("mode", Json::str(&self.new_mode)),
                    field("target", Json::str(&self.new_target)),
                    field("verdict", Json::str(&self.new_verdict)),
                    field("exit_code", Json::Uint(self.new_exit_code)),
                    field("policy_sha256", Json::str(&self.new_policy_sha256)),
                ]),
            ),
            field(
                "newly_failing",
                Json::Arr(
                    self.newly_failing
                        .iter()
                        .map(|r| {
                            Json::Obj(vec![
                                field("symbol", Json::str(&r.symbol)),
                                field("rule", Json::str(&r.rule)),
                                field("summary", Json::str(&r.summary)),
                            ])
                        })
                        .collect(),
                ),
            ),
            field(
                "fixed",
                Json::Arr(
                    self.fixed
                        .iter()
                        .map(|r| {
                            Json::Obj(vec![
                                field("symbol", Json::str(&r.symbol)),
                                field("rule", Json::str(&r.rule)),
                                field("summary", Json::str(&r.summary)),
                            ])
                        })
                        .collect(),
                ),
            ),
            field(
                "wipe_byte_regressions",
                Json::Arr(
                    self.wipe_byte_regressions
                        .iter()
                        .map(|w| {
                            Json::Obj(vec![
                                field("symbol", Json::str(&w.symbol)),
                                field("rule", Json::str(&w.rule)),
                                field("old_bytes", Json::Uint(w.old_bytes)),
                                field("new_bytes", Json::Uint(w.new_bytes)),
                            ])
                        })
                        .collect(),
                ),
            ),
            field(
                "newly_omitted",
                Json::Arr(
                    self.newly_omitted
                        .iter()
                        .map(|o| {
                            Json::Obj(vec![
                                field("symbol", Json::str(&o.symbol)),
                                field("detail", Json::str(&o.detail)),
                            ])
                        })
                        .collect(),
                ),
            ),
            field(
                "instruction_deltas",
                Json::Arr(
                    self.instruction_deltas
                        .iter()
                        .map(|d| {
                            Json::Obj(vec![
                                field("symbol", Json::str(&d.symbol)),
                                field("old_insns", Json::Uint(d.old_insns)),
                                field("new_insns", Json::Uint(d.new_insns)),
                                field("delta", Json::Int(d.delta)),
                            ])
                        })
                        .collect(),
                ),
            ),
        ])
    }
}
