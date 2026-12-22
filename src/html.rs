//! Offline report in Thulite's Vein aesthetic. Untrusted strings only enter
//! escaped text nodes. IDs, fragment links, graph coordinates and heatmap
//! attributes are numeric.
mod graph;
mod writes;

use std::collections::BTreeMap;
use std::fmt::Write as _;

use crate::model::Arch;
use crate::report::{Report, SymbolReport, Verdict, count, one_line};
use crate::rules::{Finding, WipeCoverage, timing};

const WORDMARK_SVG: &str = r##"<svg class="mark" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 544 142" role="img" aria-label="thulite"><g fill="#f3f3f3" fill-rule="evenodd"><path d="M14 20Q14 17 17 17H39Q42 17 42 20V41H64Q67 41 67 44V63Q67 66 64 66H42V98Q42 113 57 113Q62 113 67 111V137Q60 140 52 140Q14 140 14 102V66H3Q0 66 0 63V44Q0 41 3 41H14Z"/><path d="M82 2H107Q109 2 109 4V53Q122 39 140 39Q175 39 175 81V138H147V85Q147 64 129 64Q109 64 109 85V138H80V4Q80 2 82 2Z"/><path d="M190 41H214Q217 41 217 44V96Q217 117 237 117Q257 117 257 96V44Q257 41 260 41H284V138H258V126Q246 141 228 141Q189 141 189 100V44Q189 41 190 41Z"/><path d="M299 2H324Q326 2 326 4V136Q326 138 324 138H299Q297 138 297 136V4Q297 2 299 2Z"/><path d="M341 41H366Q368 41 368 43V136Q368 138 366 138H341Q339 138 339 136V43Q339 41 341 41Z"/><path d="M393 20Q393 17 396 17H418Q421 17 421 20V41H443Q446 41 446 44V63Q446 66 443 66H421V98Q421 113 436 113Q441 113 446 111V137Q439 140 431 140Q393 140 393 102V66H382Q379 66 379 63V44Q379 41 382 41H393Z"/><path d="M544 98H476Q479 117 499 117Q513 117 522 107L540 123Q525 142 499 142Q450 142 450 91Q450 39 497 39Q544 39 544 90ZM476 79H516Q512 63 497 63Q481 63 476 79Z"/></g><circle cx="353.5" cy="15.5" r="15.5" fill="#ff2e88"/></svg>"##;

/// Quiet sparse monochrome starfield matching Thulite Vein.
const SKY_SVG: &str = r##"<svg class="sky" viewBox="0 0 1600 1000" preserveAspectRatio="xMidYMid slice" aria-hidden="true">
<circle cx="58" cy="48" r="1.0" fill="#e6e6e6" opacity="0.28"/><circle cx="142" cy="96" r="1.4" fill="#e6e6e6" opacity="0.48"/>
<circle cx="218" cy="162" r="1.5" fill="#e6e6e6" opacity="0.54"/><circle cx="294" cy="42" r="0.9" fill="#e6e6e6" opacity="0.24"/>
<circle cx="368" cy="118" r="1.2" fill="#e6e6e6" opacity="0.38"/><circle cx="446" cy="64" r="1.6" fill="#e6e6e6" opacity="0.58"/>
<circle cx="522" cy="154" r="1.0" fill="#e6e6e6" opacity="0.26"/><circle cx="604" cy="82" r="1.3" fill="#e6e6e6" opacity="0.44"/>
<circle cx="688" cy="36" r="1.7" fill="#e6e6e6" opacity="0.62"/><circle cx="764" cy="134" r="1.1" fill="#e6e6e6" opacity="0.30"/>
<circle cx="848" cy="68" r="0.9" fill="#e6e6e6" opacity="0.22"/><circle cx="932" cy="112" r="1.4" fill="#e6e6e6" opacity="0.46"/>
<circle cx="1018" cy="48" r="1.2" fill="#e6e6e6" opacity="0.36"/><circle cx="1096" cy="146" r="1.6" fill="#e6e6e6" opacity="0.56"/>
<circle cx="1184" cy="74" r="1.0" fill="#e6e6e6" opacity="0.28"/><circle cx="1262" cy="132" r="1.5" fill="#e6e6e6" opacity="0.52"/>
<circle cx="1348" cy="54" r="1.1" fill="#e6e6e6" opacity="0.34"/><circle cx="1432" cy="108" r="1.7" fill="#e6e6e6" opacity="0.64"/>
<circle cx="1526" cy="62" r="1.2" fill="#e6e6e6" opacity="0.40"/><circle cx="1568" cy="176" r="0.9" fill="#e6e6e6" opacity="0.24"/>
<circle cx="46" cy="248" r="1.3" fill="#e6e6e6" opacity="0.44"/><circle cx="128" cy="312" r="1.0" fill="#e6e6e6" opacity="0.26"/>
<circle cx="242" cy="264" r="1.6" fill="#e6e6e6" opacity="0.54"/><circle cx="334" cy="218" r="0.9" fill="#e6e6e6" opacity="0.20"/>
<circle cx="478" cy="242" r="1.2" fill="#e6e6e6" opacity="0.32"/><circle cx="642" cy="214" r="1.0" fill="#e6e6e6" opacity="0.24"/>
<circle cx="816" cy="238" r="1.4" fill="#e6e6e6" opacity="0.38"/><circle cx="994" cy="206" r="1.1" fill="#e6e6e6" opacity="0.28"/>
<circle cx="1162" cy="246" r="1.5" fill="#e6e6e6" opacity="0.46"/><circle cx="1318" cy="216" r="1.0" fill="#e6e6e6" opacity="0.26"/>
<circle cx="1446" cy="278" r="1.3" fill="#e6e6e6" opacity="0.42"/><circle cx="1548" cy="336" r="1.7" fill="#e6e6e6" opacity="0.60"/>
<circle cx="82" cy="414" r="1.5" fill="#e6e6e6" opacity="0.50"/><circle cx="174" cy="468" r="0.9" fill="#e6e6e6" opacity="0.22"/>
<circle cx="286" cy="396" r="1.1" fill="#e6e6e6" opacity="0.30"/><circle cx="512" cy="428" r="1.0" fill="#e6e6e6" opacity="0.22"/>
<circle cx="748" cy="382" r="1.2" fill="#e6e6e6" opacity="0.26"/><circle cx="1064" cy="412" r="0.9" fill="#e6e6e6" opacity="0.20"/>
<circle cx="1296" cy="386" r="1.3" fill="#e6e6e6" opacity="0.36"/><circle cx="1418" cy="458" r="1.6" fill="#e6e6e6" opacity="0.52"/>
<circle cx="1562" cy="494" r="1.1" fill="#e6e6e6" opacity="0.34"/><circle cx="38" cy="564" r="1.2" fill="#e6e6e6" opacity="0.38"/>
<circle cx="116" cy="618" r="1.7" fill="#e6e6e6" opacity="0.62"/><circle cx="224" cy="548" r="1.0" fill="#e6e6e6" opacity="0.26"/>
<circle cx="394" cy="592" r="1.3" fill="#e6e6e6" opacity="0.34"/><circle cx="672" cy="564" r="0.9" fill="#e6e6e6" opacity="0.20"/>
<circle cx="918" cy="608" r="1.1" fill="#e6e6e6" opacity="0.26"/><circle cx="1214" cy="556" r="1.4" fill="#e6e6e6" opacity="0.40"/>
<circle cx="1386" cy="612" r="1.0" fill="#e6e6e6" opacity="0.28"/><circle cx="1512" cy="586" r="1.5" fill="#e6e6e6" opacity="0.48"/>
<circle cx="54" cy="724" r="1.6" fill="#e6e6e6" opacity="0.54"/><circle cx="168" cy="778" r="1.1" fill="#e6e6e6" opacity="0.32"/>
<circle cx="292" cy="712" r="1.4" fill="#e6e6e6" opacity="0.44"/><circle cx="468" cy="756" r="0.9" fill="#e6e6e6" opacity="0.24"/>
<circle cx="614" cy="728" r="1.2" fill="#e6e6e6" opacity="0.34"/><circle cx="792" cy="768" r="1.5" fill="#e6e6e6" opacity="0.46"/>
<circle cx="964" cy="734" r="1.0" fill="#e6e6e6" opacity="0.26"/><circle cx="1142" cy="774" r="1.3" fill="#e6e6e6" opacity="0.40"/>
<circle cx="1328" cy="718" r="1.6" fill="#e6e6e6" opacity="0.56"/><circle cx="1476" cy="762" r="1.1" fill="#e6e6e6" opacity="0.34"/>
<circle cx="1564" cy="704" r="1.4" fill="#e6e6e6" opacity="0.46"/><circle cx="76" cy="912" r="1.3" fill="#e6e6e6" opacity="0.40"/>
<circle cx="212" cy="868" r="1.0" fill="#e6e6e6" opacity="0.28"/><circle cx="386" cy="934" r="1.5" fill="#e6e6e6" opacity="0.50"/>
<circle cx="554" cy="884" r="1.1" fill="#e6e6e6" opacity="0.30"/><circle cx="718" cy="948" r="1.7" fill="#e6e6e6" opacity="0.65"/>
<circle cx="884" cy="896" r="0.9" fill="#e6e6e6" opacity="0.22"/><circle cx="1046" cy="942" r="1.4" fill="#e6e6e6" opacity="0.46"/>
<circle cx="1224" cy="886" r="1.2" fill="#e6e6e6" opacity="0.36"/><circle cx="1378" cy="952" r="1.6" fill="#e6e6e6" opacity="0.58"/>
<circle cx="1518" cy="916" r="1.1" fill="#e6e6e6" opacity="0.34"/>
</svg>"##;

fn escape(s: &str) -> String {
    one_line(s)
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

fn symbol_failed(sym: &SymbolReport, findings: &[Finding]) -> bool {
    sym.checks.iter().any(|c| !c.passed) || findings.iter().any(|f| f.symbol == sym.shown)
}

/// Maps offending instruction indices inside `sym` to `(rule, detail)` pairs
/// from both direct findings and wipe-coverage `last_clobber` events.
fn offending_instructions(
    sym: &SymbolReport,
    findings: &[Finding],
) -> BTreeMap<usize, Vec<(&'static str, String)>> {
    let mut map: BTreeMap<usize, Vec<(&'static str, String)>> = BTreeMap::new();
    for f in findings {
        if f.symbol != sym.shown || f.instruction.starts_with('(') {
            continue;
        }
        let exact = sym
            .body
            .insns
            .iter()
            .enumerate()
            .find(|(_, insn)| insn.at == f.at && insn.text() == f.instruction)
            .map(|(i, _)| i);
        let fallback = sym
            .body
            .insns
            .iter()
            .enumerate()
            .find(|(_, insn)| insn.at == f.at)
            .map(|(i, _)| i);
        if let Some(idx) = exact.or(fallback) {
            map.entry(idx).or_default().push((f.rule, f.detail.clone()));
        }
    }
    for check in &sym.checks {
        if check.passed {
            continue;
        }
        if let Some(cov) = &check.wipe_coverage
            && let Some(clobber) = &cov.last_clobber
        {
            for (idx, insn) in sym.body.insns.iter().enumerate() {
                if let Some(rest) = clobber
                    .strip_prefix(&insn.at)
                    .and_then(|s| s.strip_prefix(": "))
                {
                    let entry = map.entry(idx).or_default();
                    let note = format!("clobber: {rest}");
                    if !entry.iter().any(|(r, d)| *r == check.rule && d == &note) {
                        entry.push((check.rule, note));
                    }
                    break;
                }
            }
        }
    }
    map
}

impl Report {
    /// Renders a standalone, deterministic Vein-styled HTML inspection report
    /// with embedded offline fonts, local links, and zero external requests.
    #[must_use]
    #[allow(
        clippy::too_many_lines,
        reason = "document skeleton, top bar, verdict, symbol jump bar, and cards read cleanly top to bottom"
    )]
    pub fn render_html(&self) -> String {
        let mut out = String::from(
            r#"<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="dark">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; font-src data:; img-src data:; base-uri 'none'; form-action 'none'">
<title>toolmark · Thulite</title>
<link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Ccircle cx='16' cy='16' r='10' fill='%23ff2e88'/%3E%3C/svg%3E">
<style>"#,
        );
        out.push_str(include_str!("html/fonts.css"));
        out.push_str(include_str!("html/report.css"));
        out.push_str("</style></head><body id=\"top\">");
        out.push_str(SKY_SVG);

        let verdict = self.verdict();
        let (verdict_label, verdict_state) = match verdict {
            Verdict::Pass => ("PASS", "pass"),
            Verdict::RuleFailure => ("RULE FAILURE", "fail"),
            Verdict::InspectionError => ("INSPECTION ERROR", "error"),
        };

        // Order failing symbols first, preserving relative order inside each group.
        let mut ordered: Vec<(usize, &SymbolReport, bool)> = self
            .symbols
            .iter()
            .enumerate()
            .map(|(id, sym)| (id, sym, symbol_failed(sym, &self.failures)))
            .collect();
        ordered.sort_by_key(|(id, _, failed)| (!*failed, *id));

        let failing_sym_count = ordered.iter().filter(|(_, _, failed)| *failed).count();
        let any_artifact_fail = self.artifact_checks.iter().any(|c| !c.passed);

        let _ = write!(
            out,
            r#"<nav class="bar" aria-label="Thulite"><div class="bar-inner"><div class="brand">{WORDMARK_SVG}<span class="sep" aria-hidden="true"></span><span class="product">TOOLMARK</span></div><div class="bar-meta">{} · {} · v{}</div></div></nav>
<header class="top"><p class="eyebrow">{} · {} · offline report</p><h1>toolmark<span class="period">.</span></h1><p class="lead">{}</p></header>
<main>
<section class="result" data-state="{verdict_state}" aria-label="Verdict"><div class="verdict"><p class="status" role="status">{verdict_label}</p><p class="counts">exit {} · {failing_sym_count} of {} failing · {} · {}</p></div></section>"#,
            escape(&self.target),
            self.mode,
            env!("CARGO_PKG_VERSION"),
            self.mode,
            self.input_kind,
            escape(self.claim()),
            verdict.exit_code(),
            count(self.symbols.len(), "symbol"),
            count(self.failures.len(), "finding"),
            count(self.errors.len(), "error")
        );

        // Single quiet monochrome jump bar matching scopedrift presets (no duplicate chip rows).
        if !ordered.is_empty() || !self.artifact_checks.is_empty() {
            out.push_str(r#"<nav class="presets" aria-label="Symbols">"#);
            if !self.artifact_checks.is_empty() {
                let dot = if any_artifact_fail { "bad" } else { "good" };
                let _ = write!(
                    out,
                    r##"<a class="preset-link" href="#artifact-closure"><span class="dot-status {dot}" aria-hidden="true"></span>artifact closure</a>"##
                );
            }
            for &(id, sym, failed) in &ordered {
                let dot = if failed { "bad" } else { "good" };
                let _ = write!(
                    out,
                    r##"<a class="preset-link" href="#s{id}"><span class="dot-status {dot}" aria-hidden="true"></span>{}</a>"##,
                    escape(&sym.shown)
                );
            }
            out.push_str("</nav>");
        }

        for warning in &self.warnings {
            let _ = write!(
                out,
                r#"<div class="callout warn-box">warning: {}</div>"#,
                escape(warning)
            );
        }
        for error in &self.errors {
            let _ = write!(
                out,
                r#"<div class="callout err-box">INSPECTION ERROR: {}</div>"#,
                escape(error)
            );
        }

        if !self.artifact_checks.is_empty() {
            render_artifact_closure(&mut out, self);
        }

        let collapse_passing = failing_sym_count > 0;
        for &(id, sym, failed) in &ordered {
            let offenders = offending_instructions(sym, &self.failures);
            symbol(
                &mut out,
                id,
                sym,
                self.arch,
                failed,
                collapse_passing,
                &offenders,
            );
        }

        out.push_str(
            r#"</main><footer><details class="scope-box"><summary>Scope and limitations</summary>"#,
        );
        for text in self
            .non_claims()
            .iter()
            .chain(&self.not_checked)
            .chain(&self.out_of_scope)
        {
            let _ = write!(out, "<p>{}</p>", escape(text));
        }
        out.push_str("</details></footer><script>");
        out.push_str(include_str!("html/report.js"));
        out.push_str("</script></body></html>\n");
        out
    }
}

fn render_artifact_closure(out: &mut String, report: &Report) {
    let any_fail = report.artifact_checks.iter().any(|c| !c.passed);
    let (state_cls, state_txt) = if any_fail {
        ("bad", "FAIL")
    } else {
        ("good", "PASS")
    };
    let _ = write!(
        out,
        r##"<section id="artifact-closure" class="panel"><div class="sym-head"><div class="sym-title"><h2>Artifact symbol closure</h2><span class="sym-state {state_cls}">{state_txt}</span></div><a class="top-link" href="#top">↑ Index</a></div>"##
    );
    for check in &report.artifact_checks {
        let (class, label) = if check.passed {
            ("good", "PASS")
        } else {
            ("bad", "FAIL")
        };
        let _ = write!(
            out,
            r#"<p class="check-line"><b class="{class}">{label} · {}</b> {}</p>"#,
            escape(check.rule),
            escape(&check.summary)
        );
        if !check.observed.is_empty() {
            out.push_str(r#"<ul class="obs-list">"#);
            for line in &check.observed {
                let _ = write!(out, "<li><code>{}</code></li>", escape(line));
            }
            out.push_str("</ul>");
        }
    }
    out.push_str("</section>");
}

#[allow(
    clippy::too_many_lines,
    reason = "rendering a single symbol card with checks, CFG, opcode table, and instruction listing stays cohesive in one function"
)]
fn symbol(
    out: &mut String,
    id: usize,
    sym: &SymbolReport,
    arch: Arch,
    failed: bool,
    collapse_passing: bool,
    offenders: &BTreeMap<usize, Vec<(&'static str, String)>>,
) {
    let transitive = sym.entry.starts_with("transitive callee of ");
    let trans_note = if transitive {
        r#"<span class="sym-tag-muted">· transitive callee</span>"#
    } else {
        ""
    };
    if failed {
        let _ = write!(
            out,
            r##"<section id="s{id}" class="sym-card sym-fail"><div class="sym-head"><div class="sym-title"><h2>{}</h2><span class="sym-state bad">FAIL</span>{trans_note}</div><a class="top-link" href="#top">↑ Index</a></div><p class="place">{}</p>"##,
            escape(&sym.shown),
            escape(&sym.place)
        );
    } else {
        let open_attr = if collapse_passing { "" } else { " open" };
        let _ = write!(
            out,
            r#"<details id="s{id}" class="sym-card sym-pass"{open_attr}><summary><div class="sym-title"><h2>{}</h2><span class="sym-state good">PASS</span>{trans_note}</div><span class="place">{}</span></summary><p class="place">{}</p>"#,
            escape(&sym.shown),
            escape(&sym.entry),
            escape(&sym.place)
        );
    }

    for check in &sym.checks {
        let (class, label) = if check.passed {
            ("good", "PASS")
        } else {
            ("bad", "FAIL")
        };
        let _ = write!(
            out,
            r#"<p class="check-line"><b class="{class}">{label} · {}</b> {}</p>"#,
            escape(check.rule),
            escape(&check.summary)
        );
        if matches!(check.rule, "follow_calls" | "split_code") && !check.observed.is_empty() {
            out.push_str(r#"<ul class="obs-list">"#);
            for line in &check.observed {
                let _ = write!(out, "<li><code>{}</code></li>", escape(line));
            }
            out.push_str("</ul>");
        }
        if let Some(cov) = &check.wipe_coverage {
            let index = writes::index(sym, arch, &check.observed, &cov.target);
            heatmap(out, cov, &index);
        }
    }

    let has_source = sym
        .body
        .insns
        .iter()
        .any(|i| i.source_file.is_some() && i.source_line.is_some());
    let has_profile = sym.timing_profile.is_some();

    out.push_str(r#"<div class="section-sep columns"><div><h3>Control flow</h3><p class="sub-note">Amber: conditional branch · coral: finding · select a block to jump.</p><div class="graph">"#);
    graph::render(out, id, arch, &sym.body, offenders);
    out.push_str("</div></div><div><h3>Opcode breakdown</h3>");
    if let Some(profile) = sym.timing_profile {
        let _ = write!(
            out,
            r#"<p class="sub-note">{} · select an opcode to jump.</p>"#,
            escape(timing::version(profile))
        );
    } else {
        out.push_str(
            r#"<p class="sub-note">Select an opcode to jump to its first occurrence.</p>"#,
        );
    }
    let mut counts = BTreeMap::new();
    let mut listing = String::new();
    for (i, insn) in sym.body.insns.iter().enumerate() {
        let class = sym
            .timing_profile
            .map_or("unchecked", |p| timing::category(p, &sym.body, i));
        let (count, _) = counts.entry((&insn.mnemonic, class)).or_insert((0usize, i));
        *count = count.saturating_add(1);

        if sym.body.parts.contains(&i) {
            let columns = 2_usize
                .saturating_add(usize::from(has_source))
                .saturating_add(usize::from(has_profile));
            let _ = write!(
                listing,
                r#"<tr class="part"><td colspan="{columns}">Placed elsewhere by the compiler</td></tr>"#
            );
        }
        let row_findings = offenders.get(&i);
        if let Some(list) = row_findings {
            let tooltip = list
                .iter()
                .map(|(r, d)| format!("{r}: {d}"))
                .collect::<Vec<_>>()
                .join(" | ");
            let _ = write!(
                listing,
                r#"<tr id="s{id}i{i}" class="fail-row" title="{}"><td>{}</td><td><code>{}</code>"#,
                escape(&tooltip),
                escape(&insn.at),
                escape(&insn.text())
            );
            for (rule, detail) in list {
                let _ = write!(
                    listing,
                    r#"<span class="rule-badge" title="{}">{}</span>"#,
                    escape(detail),
                    escape(rule)
                );
            }
            listing.push_str("</td>");
        } else {
            let _ = write!(
                listing,
                r#"<tr id="s{id}i{i}"><td>{}</td><td><code>{}</code></td>"#,
                escape(&insn.at),
                escape(&insn.text())
            );
        }
        if has_source {
            listing.push_str("<td>");
            if let (Some(file), Some(line)) = (&insn.source_file, insn.source_line) {
                let _ = write!(
                    listing,
                    r##"<a class="source" href="#s{id}i{i}">{}:{line}</a>"##,
                    escape(file)
                );
            }
            listing.push_str("</td>");
        }
        if has_profile {
            let style = if class == "rejected" {
                r#" class="bad""#
            } else {
                ""
            };
            let _ = write!(listing, "<td{style}>{class}</td>");
        }
        listing.push_str("</tr>");
    }

    if has_profile {
        out.push_str(
            r#"<div class="scroll"><table><thead><tr><th>Opcode</th><th>Count</th><th>Profile</th></tr></thead><tbody>"#,
        );
        for ((opcode, class), (count, first)) in counts {
            let style = if class == "rejected" { "bad" } else { "" };
            let _ = write!(
                out,
                r##"<tr><td><a href="#s{id}i{first}">{}</a></td><td>{count}</td><td class="{style}">{class}</td></tr>"##,
                escape(opcode)
            );
        }
    } else {
        out.push_str(
            r#"<div class="scroll"><table><thead><tr><th>Opcode</th><th>Count</th></tr></thead><tbody>"#,
        );
        for ((opcode, _), (count, first)) in counts {
            let _ = write!(
                out,
                r##"<tr><td><a href="#s{id}i{first}">{}</a></td><td>{count}</td></tr>"##,
                escape(opcode)
            );
        }
    }
    out.push_str(r#"</tbody></table></div></div></div><div class="section-sep"><h3>Instructions</h3><div class="scroll"><table><thead><tr><th>Location</th><th>Instruction</th>"#);
    if has_source {
        out.push_str("<th>Source</th>");
    }
    if has_profile {
        out.push_str("<th>Profile</th>");
    }
    out.push_str("</tr></thead><tbody>");
    out.push_str(&listing);
    out.push_str("</tbody></table></div></div>");
    if failed {
        out.push_str("</section>");
    } else {
        out.push_str("</details>");
    }
}

// Each view renders only 64 bytes. Even very large sparse ranges keep
// exact signed offsets and do not expand into an unbounded document.
fn heatmap(out: &mut String, cov: &WipeCoverage, index: &str) {
    let _ = write!(
        out,
        r#"<div class="heatmap"><h3>Wipe coverage · {}</h3><p class="heatmap-meta"><span class="good">■ Proven zero</span> · <span class="bad">■ Unproven</span> · {} bytes proven</p>"#,
        escape(&cov.target),
        cov.proven_bytes
    );
    let mut ranges = cov.required_intervals.clone();
    if let Some(n) = cov.floor_bytes {
        let n = i64::from(n);
        let (mut start, mut end) = if cov.target == "stack" {
            (-n, 0)
        } else {
            (0, n)
        };
        for &(lo, hi) in &cov.zero_intervals {
            start = start.min(lo);
            end = end.max(hi);
        }
        ranges.push((start, end));
    }
    let spans = cov
        .zero_intervals
        .iter()
        .map(|(a, b)| format!("{a}:{b}"))
        .collect::<Vec<_>>()
        .join(",");
    let _ = write!(out, r#"<div class="ranges" data-zero="{spans}" {index}>"#);
    for (lo, hi) in ranges {
        let _ = write!(
            out,
            r#"<div class="range" data-start="{lo}" data-end="{hi}"><p>[{lo}, {hi})</p>"#
        );
        if lo.abs_diff(hi) > 64 {
            let _ = write!(
                out,
                r#"<button type="button" class="prev">← 64</button> <label>Start offset <input value="{lo}" inputmode="numeric"></label> <button type="button" class="next">64 →</button>"#
            );
        }
        out.push_str("<div class=\"bytes\">");
        for i in (lo..hi).take(64) {
            let k = cov.zero_intervals.partition_point(|&(_, b)| b <= i);
            let (class, status) = if cov.zero_intervals.get(k).is_some_and(|&(a, _)| a <= i) {
                ("zero", "proven zero")
            } else {
                ("miss", "unproven")
            };
            let _ = write!(
                out,
                r#"<button type="button" class="{class}" data-offset="{i}" title="Offset {i} · {status}">{i}</button>"#
            );
        }
        out.push_str(
            "</div><output aria-live=\"polite\">Select a byte to see its status and recorded stores.</output></div>",
        );
    }
    out.push_str("</div>");
    for line in cov.weakest_exit.iter().chain(&cov.last_clobber) {
        let _ = write!(
            out,
            r#"<p class="wipe-note"><code>{}</code></p>"#,
            escape(line)
        );
    }
    out.push_str("</div>");
}
