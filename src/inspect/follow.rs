//! Follows calls out of a checked function into the functions they name.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use super::{Candidate, entry_text, runs_past_end};
use crate::demangle::{display, plain_target, spellings};
use crate::model::{Arch, Body, Format, Insn};
use crate::policy::{SymbolRule, glob_match};
use crate::report::{Report, SymbolReport, count};
use crate::rules::{self, Check, Finding, flow::Control};
use crate::split::{self, Tie};

/// Maximum call-chain depth traversed by `follow_calls = true`.
const MAX_CALL_DEPTH: usize = 16;

/// The code of one function.
#[derive(Clone)]
pub(super) struct Code {
    pub(super) body: Body,
    /// The function that an instruction calls or jumps to, where the input says
    /// exactly which one it is.
    pub(super) callees: BTreeMap<usize, usize>,
    /// The calls and jumps to code that has no name.
    pub(super) unnamed: Vec<usize>,
}

/// A checked function whose calls are followed.
pub(super) struct Root<'p> {
    /// Where it is in the report.
    pub(super) report: usize,
    pub(super) candidate: usize,
    pub(super) rule: &'p SymbolRule,
}

/// What following the calls of one function found.
#[derive(Default)]
struct Walk {
    checked: usize,
    allowlisted: usize,
    violations: usize,
    observed: Vec<String>,
}

fn direct_call_sites(arch: Arch, body: &Body) -> Vec<(usize, Option<&str>)> {
    let mut sites = Vec::new();
    for (idx, insn) in body.insns.iter().enumerate() {
        let ctl = rules::flow::control(arch, insn);
        let call = rules::is_call(arch, insn);
        let external_jump = rules::is_jump(arch, insn)
            && insn.target_local.is_none()
            && !matches!(ctl, Control::Return | Control::Stop);
        let external_cond_tail = matches!(ctl, Control::Leave { conditional: true })
            && (insn.target_symbol.is_some() || insn.slot_symbol.is_some());
        if call || external_jump || external_cond_tail {
            let target = insn
                .target_symbol
                .as_deref()
                .or(insn.slot_symbol.as_deref());
            sites.push((idx, target));
        }
    }
    sites
}

/// The functions that a call from any file can reach by name.
struct Callees<'c> {
    candidates: &'c [Candidate],
    format: Format,
    by_name: BTreeMap<&'c str, BTreeSet<usize>>,
}

impl<'c> Callees<'c> {
    fn new(candidates: &'c [Candidate], format: Format) -> Self {
        let mut by_name: BTreeMap<_, BTreeSet<_>> = BTreeMap::new();
        for (idx, candidate) in candidates.iter().enumerate() {
            for raw in candidate.public() {
                by_name.entry(plain_target(raw)).or_default().insert(idx);
            }
        }
        Self {
            candidates,
            format,
            by_name,
        }
    }

    /// The functions with the raw name `target`.
    fn named(&self, target: &str) -> BTreeSet<usize> {
        let plain = plain_target(target);
        let mut names = vec![plain.to_owned()];
        if self.format == Format::MachO {
            names.extend(plain.strip_prefix('_').map(str::to_owned));
            names.push(format!("_{plain}"));
        }
        let found = names
            .iter()
            .filter_map(|name| self.by_name.get(name.as_str()));
        found.flatten().copied().collect()
    }

    fn find(&self, target: &str) -> BTreeSet<usize> {
        let exact = self.named(target);
        if !exact.is_empty() {
            return exact;
        }
        let wanted = spellings(plain_target(target), self.format);
        let all = self.candidates.iter().enumerate();
        all.filter(|(_, candidate)| {
            candidate.spellings.iter().any(|s| wanted.contains(s))
                && candidate.public().any(|raw| {
                    spellings(raw, self.format)
                        .iter()
                        .any(|s| wanted.contains(s))
                })
        })
        .map(|(idx, _)| idx)
        .collect()
    }
}

/// Whether the compiler took the code called `target` out of `function`.
fn split_off(function: &Candidate, target: &str) -> bool {
    let name = plain_target(target);
    split::shared(name)
        || function
            .raw
            .iter()
            .any(|raw| matches!(split::tie(raw, name), Some(Tie::Part | Tie::Callee)))
}

/// Records a call that cannot be followed.
fn refuse(
    report: &mut Report,
    walk: &mut Walk,
    rule: &'static str,
    (caller, insn): (&str, &Insn),
    detail: String,
    observed: String,
) {
    walk.violations = walk.violations.saturating_add(1);
    walk.observed.push(observed);
    let finding = Finding {
        symbol: caller.to_owned(),
        rule,
        at: insn.at.clone(),
        instruction: insn.text(),
        detail,
        source_file: insn.source_file.clone(),
        source_line: insn.source_line,
    };
    if !report.failures.contains(&finding) {
        report.failures.push(finding);
    }
}

/// Checks the functions that each root calls. An entry without `follow_calls`
/// follows only the calls to code that the compiler took out of the function.
pub(super) fn follow(
    report: &mut Report,
    format: Format,
    candidates: &[Candidate],
    roots: &[Root<'_>],
    mut code_of: impl FnMut(usize) -> Result<Code, Vec<String>>,
) {
    let callees = Callees::new(candidates, format);
    let mut emitted_by_candidate: BTreeMap<usize, usize> = BTreeMap::new();
    for root in roots {
        emitted_by_candidate
            .entry(root.candidate)
            .or_insert(root.report);
    }
    for root in roots {
        let own_only = !root.rule.follow_calls;
        if own_only && !root.rule.has_ct_rules() {
            continue;
        }
        let name = if own_only {
            "split_code"
        } else {
            "follow_calls"
        };
        let walk = walk(
            report,
            &callees,
            root,
            name,
            &mut emitted_by_candidate,
            &mut code_of,
        );
        if own_only && walk.checked == 0 && walk.violations == 0 {
            continue;
        }
        let violations = count(walk.violations, "violation");
        let summary = if own_only {
            let checked = count(walk.checked, "split-off function");
            format!("{checked} checked, {violations}")
        } else {
            let checked = count(walk.checked, "transitive callee");
            format!(
                "{checked} checked, {} allowlisted, {violations}",
                walk.allowlisted
            )
        };
        if let Some(symbol) = report.symbols.get_mut(root.report) {
            symbol.checks.push(Check {
                rule: name,
                passed: walk.violations == 0,
                summary,
                observed: walk.observed,
                wipe_coverage: None,
            });
        }
    }
}

#[allow(
    clippy::too_many_lines,
    reason = "BFS call-closure traversal keeps cycle detection, depth limits, and allowlisting in one pass"
)]
fn walk(
    report: &mut Report,
    callees: &Callees<'_>,
    root: &Root<'_>,
    name: &'static str,
    emitted_by_candidate: &mut BTreeMap<usize, usize>,
    code_of: &mut impl FnMut(usize) -> Result<Code, Vec<String>>,
) -> Walk {
    let mut walk = Walk::default();
    let (candidates, format) = (callees.candidates, callees.format);
    let rule = root.rule;
    let Some(root_shown) = report.symbols.get(root.report).map(|s| s.shown.clone()) else {
        return walk;
    };
    let callee_rule = rule.without_wipe();
    let mut visited: BTreeSet<usize> = BTreeSet::from([root.candidate]);
    let mut queue: VecDeque<(usize, String, usize)> = VecDeque::new();
    queue.push_back((root.candidate, root_shown.clone(), 0));

    while let Some((cur_idx, cur_shown, depth)) = queue.pop_front() {
        let Ok(code) = code_of(cur_idx) else {
            continue;
        };
        for (insn_idx, target) in direct_call_sites(report.arch, &code.body) {
            let Some(insn) = code.body.insns.get(insn_idx) else {
                continue;
            };
            let site = (cur_shown.as_str(), insn);
            let exact = code.callees.get(&insn_idx);
            // A part can call the next part, and a call can use another name of
            // it than the one that says where it is from.
            let own = || {
                let found = match (exact, target) {
                    (Some(callee), _) => BTreeSet::from([*callee]),
                    (None, Some(target)) => callees.named(target),
                    (None, None) => BTreeSet::new(),
                };
                let found = found.iter().filter_map(|idx| candidates.get(*idx));
                let names = found.flat_map(|callee| &callee.raw).map(String::as_str);
                let names: Vec<&str> = names.chain(target).collect();
                let functions = [cur_idx, root.candidate];
                let mut functions = functions.iter().filter_map(|idx| candidates.get(*idx));
                functions.any(|function| names.iter().any(|name| split_off(function, name)))
            };
            if !rule.follow_calls && !own() {
                continue;
            }
            let Some(raw_target) = target else {
                refuse(
                    report,
                    &mut walk,
                    name,
                    site,
                    "indirect or unnamed call/jump target cannot be resolved under follow_calls = true".to_owned(),
                    format!(
                        "{cur_shown} -> <unresolved> at {}: FAILED (indirect or unnamed target)",
                        insn.at
                    ),
                );
                continue;
            };
            let plain = plain_target(raw_target);
            let target_spellings = spellings(plain, format);
            let target_shown = display(plain, format);
            let is_allowed = rule.allow_callees.iter().any(|pat| {
                glob_match(pat, raw_target)
                    || glob_match(pat, plain)
                    || target_spellings.iter().any(|s| glob_match(pat, s))
            });
            if is_allowed {
                walk.allowlisted = walk.allowlisted.saturating_add(1);
                walk.observed
                    .push(format!("{cur_shown} -> {target_shown}: allowlisted"));
                continue;
            }

            let matches: Vec<usize> = match exact {
                Some(exact) => vec![*exact],
                None => callees.find(raw_target).into_iter().collect(),
            };
            let callee_idx = match matches.as_slice() {
                [one] => *one,
                [] => {
                    refuse(
                        report,
                        &mut walk,
                        name,
                        site,
                        format!(
                            "calls unchecked external helper `{target_shown}` not present in artifact and not listed in allow_callees"
                        ),
                        format!(
                            "{cur_shown} -> {target_shown}: FAILED (unchecked external helper)"
                        ),
                    );
                    continue;
                }
                several => {
                    refuse(
                        report,
                        &mut walk,
                        name,
                        site,
                        format!(
                            "calls ambiguous helper `{target_shown}` matching {} definitions in artifact",
                            several.len()
                        ),
                        format!("{cur_shown} -> {target_shown}: FAILED (ambiguous callee)"),
                    );
                    continue;
                }
            };
            if !visited.insert(callee_idx) {
                walk.observed.push(format!(
                    "{cur_shown} -> {target_shown}: cycle (already visited)"
                ));
                continue;
            }
            let next_depth = depth.saturating_add(1);
            if next_depth > MAX_CALL_DEPTH {
                refuse(
                    report,
                    &mut walk,
                    name,
                    site,
                    format!(
                        "transitive call depth exceeded limit of {MAX_CALL_DEPTH} at `{target_shown}`"
                    ),
                    format!("{cur_shown} -> {target_shown}: FAILED (depth > {MAX_CALL_DEPTH})"),
                );
                continue;
            }
            let callee_body = match code_of(callee_idx) {
                Ok(code) => code.body,
                Err(problems) => {
                    walk.violations = walk.violations.saturating_add(1);
                    for problem in problems {
                        report.errors.push(format!("{target_shown}: {problem}"));
                    }
                    walk.observed.push(format!(
                        "{cur_shown} -> {target_shown} (depth {next_depth}): ERROR (incomplete decode)"
                    ));
                    continue;
                }
            };
            walk.checked = walk.checked.saturating_add(1);
            if let Some(insn) = rules::flow::runs_off_end(report.arch, &callee_body) {
                walk.violations = walk.violations.saturating_add(1);
                report.errors.push(runs_past_end(&target_shown, insn));
            }
            let outcome = rules::check_with_helpers(
                report.arch,
                format,
                &callee_body,
                &callee_rule,
                &target_shown,
                &BTreeSet::new(),
            );
            if outcome.incomplete {
                walk.violations = walk.violations.saturating_add(1);
                report.errors.push(format!(
                    "{target_shown}: data-flow analysis exceeded its step limit"
                ));
            }
            if !outcome.findings.is_empty() {
                walk.violations = walk.violations.saturating_add(outcome.findings.len());
                walk.observed.push(format!(
                    "{cur_shown} -> {target_shown} (depth {next_depth}): FAILED ({})",
                    count(outcome.findings.len(), "finding")
                ));
            } else if !outcome.incomplete {
                walk.observed.push(format!(
                    "{cur_shown} -> {target_shown} (depth {next_depth}): ok"
                ));
            }
            for finding in outcome.findings {
                if !report.failures.contains(&finding) {
                    report.failures.push(finding);
                }
            }
            if let Some(&existing_idx) = emitted_by_candidate.get(&callee_idx) {
                if let Some(existing) = report.symbols.get_mut(existing_idx) {
                    for check in outcome.checks {
                        if !existing.checks.iter().any(|c| c.rule == check.rule) {
                            existing.checks.push(check);
                        }
                    }
                    if existing.timing_profile.is_none() {
                        existing.timing_profile = callee_rule.timing_profile;
                    }
                }
            } else if let Some(callee_cand) = candidates.get(callee_idx) {
                let sym_idx = report.symbols.len();
                report.symbols.push(SymbolReport {
                    entry: format!(
                        "transitive callee of `{root_shown}` (depth {next_depth}, {})",
                        entry_text(rule)
                    ),
                    shown: target_shown.clone(),
                    raw: callee_cand.raw.clone(),
                    place: callee_body.place.clone(),
                    instruction_count: callee_body.insns.len(),
                    body: callee_body,
                    timing_profile: callee_rule.timing_profile,
                    checks: outcome.checks,
                });
                emitted_by_candidate.insert(callee_idx, sym_idx);
            }
            queue.push_back((callee_idx, target_shown, next_depth));
        }
    }
    walk
}
