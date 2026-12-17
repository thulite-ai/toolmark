//! Offline report. Untrusted strings only enter escaped text nodes. IDs,
//! fragment links, graph coordinates and heatmap attributes are numeric.
mod graph;

use std::collections::BTreeMap;
use std::fmt::Write as _;

use crate::model::Arch;
use crate::report::{Report, SymbolReport, Verdict, one_line};
use crate::rules::{WipeCoverage, timing};

fn escape(s: &str) -> String {
    one_line(s)
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

impl Report {
    /// Renders a standalone, deterministic HTML inspection with local links.
    #[must_use]
    pub fn render_html(&self) -> String {
        let mut out = String::from(
            r#"<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>Toolmark · Inspection</title><style>"#,
        );
        out.push_str(include_str!("html/report.css"));
        let (status, class) = match self.verdict() {
            Verdict::Pass => ("Pass", "good"),
            Verdict::RuleFailure => ("Rule failure", "bad"),
            Verdict::InspectionError => ("Inspection error", "bad"),
        };
        let _ = write!(
            out,
            r#"</style></head><body><main id="top">
<header><strong>TOOLMARK</strong> / {} · {} <span class="{class}">{status}</span></header>
<h1>Symbol inspection</h1><p>{} · {} symbols · {} findings · {} inspection errors</p>"#,
            self.mode,
            self.input_kind,
            escape(&self.target),
            self.symbols.len(),
            self.failures.len(),
            self.errors.len()
        );
        for error in &self.errors {
            let _ = write!(out, "<p class=\"bad\">{}</p>", escape(error));
        }
        out.push_str("<nav aria-label=\"Symbols\">");
        for (id, sym) in self.symbols.iter().enumerate() {
            let _ = write!(out, r##"<a href="#s{id}">{}</a>"##, escape(&sym.shown));
        }
        out.push_str("</nav>");
        for (id, sym) in self.symbols.iter().enumerate() {
            symbol(&mut out, id, sym, self.arch);
        }
        out.push_str("<details><summary>Scope and limitations</summary>");
        for text in self
            .non_claims()
            .iter()
            .chain(&self.not_checked)
            .chain(&self.out_of_scope)
        {
            let _ = write!(out, "<p>{}</p>", escape(text));
        }
        out.push_str("</details></main><script>");
        out.push_str(include_str!("html/report.js"));
        out.push_str("</script></body></html>\n");
        out
    }
}

fn symbol(out: &mut String, id: usize, sym: &SymbolReport, arch: Arch) {
    let _ = write!(
        out,
        r##"<section id="s{id}"><a class="top" href="#top">↑ Index</a>
<h2>{}</h2><p>{}</p>"##,
        escape(&sym.shown),
        escape(&sym.place)
    );
    for check in &sym.checks {
        let (class, label) = if check.passed {
            ("good", "Pass")
        } else {
            ("bad", "Fail")
        };
        let _ = write!(
            out,
            "<p><b class=\"{class}\">{label} · {}</b> {}</p>",
            escape(check.rule),
            escape(&check.summary)
        );
        if let Some(cov) = &check.wipe_coverage {
            heatmap(out, cov);
        }
    }
    out.push_str("<div class=\"columns\"><div><h3>Control flow</h3><p>Gold indicates a taken branch. Select a block to see its instructions.</p><div class=\"graph\">");
    graph::render(out, id, arch, &sym.body);
    out.push_str("</div></div><div><h3>Opcode breakdown</h3>");
    let label = sym
        .timing_profile
        .map_or("No timing profile requested", timing::version);
    let _ = write!(out, "<p>{label}</p>");
    let mut counts = BTreeMap::new();
    let mut listing = String::new();
    for (i, insn) in sym.body.insns.iter().enumerate() {
        let class = sym
            .timing_profile
            .map_or("unchecked", |p| timing::category(p, &sym.body, i));
        let (count, _) = counts.entry((&insn.mnemonic, class)).or_insert((0usize, i));
        *count += 1;
        let _ = write!(
            listing,
            r#"<tr id="s{id}i{i}"><td>{}</td><td><code>{}</code></td><td>"#,
            escape(&insn.at),
            escape(&insn.text())
        );
        if let (Some(file), Some(line)) = (&insn.source_file, insn.source_line) {
            let _ = write!(
                listing,
                r##"<a class="source" href="#s{id}i{i}">{}:{line}</a>"##,
                escape(file)
            );
        }
        let _ = write!(listing, "</td><td>{class}</td></tr>");
    }
    out.push_str("<div class=\"scroll\"><table><thead><tr><th>Opcode</th><th>Count</th><th>Profile</th></tr></thead><tbody>");
    for ((opcode, class), (count, first)) in counts {
        let style = if class == "rejected" { "bad" } else { "" };
        let _ = write!(
            out,
            r##"<tr><td><a href="#s{id}i{first}">{}</a></td><td>{count}</td><td class="{style}">{class}</td></tr>"##,
            escape(opcode)
        );
    }
    out.push_str("</tbody></table></div></div></div><h3>Instructions</h3><div class=\"scroll\"><table><thead><tr><th>Location</th><th>Instruction</th><th>Source</th><th>Profile</th></tr></thead><tbody>");
    out.push_str(&listing);
    out.push_str("</tbody></table></div></section>");
}

// Each view renders only 64 bytes. Even very large sparse ranges keep
// exact signed offsets and do not expand into an unbounded document.
fn heatmap(out: &mut String, cov: &WipeCoverage) {
    let _ = write!(
        out,
        r#"<div class="heatmap"><h3>Wipe coverage · {}</h3><p><span class="good">■ Proven zero</span> · <span class="bad">■ Unproven</span> · {} bytes proven</p>"#,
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
    let _ = write!(out, r#"<div class="ranges" data-zero="{spans}">"#);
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
            "</div><output aria-live=\"polite\">Select a byte for its status.</output></div>",
        );
    }
    out.push_str("</div>");
    for line in cov.weakest_exit.iter().chain(&cov.last_clobber) {
        let _ = write!(out, "<p><code>{}</code></p>", escape(line));
    }
    out.push_str("</div>");
}
