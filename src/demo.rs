//! Embedded zero-LLVM demonstration (`toolmark demo`).
//!
//! Runs the real assembly inspection engine on five embedded x86-64 functions:
//! the four canonical byte-floor wipe outcomes (correct 32/32, stack-copy 0/32,
//! overlap 16/32, overwrite 24/32) plus a secret-indexed S-box table lookup
//! caught by `fixed_addresses = true`.

use std::fmt::Write as _;

use crate::inspect::inspect_asm;
use crate::policy::Policy;
use crate::report::Report;

const DEMO_POLICY: &str = r#"version = 1

[[symbol]]
name = "demo_arg_wipe"
require_wipe = true
min_wipe_ops = 4
min_wipe_bytes = 32
wipe_target = "arg0"

[[symbol]]
name = "demo_stack_copy_wipe"
require_wipe = true
min_wipe_ops = 4
min_wipe_bytes = 32
wipe_target = "arg0"

[[symbol]]
name = "demo_overlap_wipe"
require_wipe = true
min_wipe_ops = 4
min_wipe_bytes = 32
wipe_target = "arg0"

[[symbol]]
name = "demo_overwrite_wipe"
require_wipe = true
min_wipe_ops = 4
min_wipe_bytes = 32
wipe_target = "arg0"

[[symbol]]
name = "demo_sbox_lookup"
forbid_division = true
no_branches = true
fixed_addresses = true
"#;

const DEMO_ASM: &str = "\t.file\t1 \"demo.rs\"\n\
\t.text\n\
\n\
\t.type\tdemo_arg_wipe,@function\n\
demo_arg_wipe:\n\
\t.loc\t1 12 5\n\
\tmovq\t$0, (%rdi)\n\
\tmovq\t$0, 8(%rdi)\n\
\tmovq\t$0, 16(%rdi)\n\
\tmovq\t$0, 24(%rdi)\n\
\tretq\n\
\t.size\tdemo_arg_wipe, .-demo_arg_wipe\n\
\n\
\t.type\tdemo_stack_copy_wipe,@function\n\
demo_stack_copy_wipe:\n\
\t.loc\t1 24 5\n\
\tmovq\t$0, -8(%rsp)\n\
\tmovq\t$0, -16(%rsp)\n\
\tmovq\t$0, -24(%rsp)\n\
\tmovq\t$0, -32(%rsp)\n\
\tretq\n\
\t.size\tdemo_stack_copy_wipe, .-demo_stack_copy_wipe\n\
\n\
\t.type\tdemo_overlap_wipe,@function\n\
demo_overlap_wipe:\n\
\t.loc\t1 36 5\n\
\tmovq\t$0, (%rdi)\n\
\tmovq\t$0, 8(%rdi)\n\
\tmovq\t$0, (%rdi)\n\
\tmovq\t$0, 8(%rdi)\n\
\tretq\n\
\t.size\tdemo_overlap_wipe, .-demo_overlap_wipe\n\
\n\
\t.type\tdemo_overwrite_wipe,@function\n\
demo_overwrite_wipe:\n\
\t.loc\t1 48 5\n\
\tmovq\t$0, (%rdi)\n\
\tmovq\t$0, 8(%rdi)\n\
\tmovq\t$0, 16(%rdi)\n\
\tmovq\t$0, 24(%rdi)\n\
\t.loc\t1 52 5\n\
\tmovabsq\t$0x5a5a5a5a5a5a5a5a, %rax\n\
\tmovq\t%rax, (%rdi)\n\
\tretq\n\
\t.size\tdemo_overwrite_wipe, .-demo_overwrite_wipe\n\
\n\
\t.type\tdemo_sbox_lookup,@function\n\
demo_sbox_lookup:\n\
\t.loc\t1 64 5\n\
\tmovzbl\t%dil, %eax\n\
\t.loc\t1 65 5\n\
\tmovzbl\t(%rsi,%rax,1), %eax\n\
\tretq\n\
\t.size\tdemo_sbox_lookup, .-demo_sbox_lookup\n";

/// Runs the embedded zero-LLVM demonstration through [`inspect_asm`] and
/// returns the real [`Report`].
///
/// # Errors
/// Returns an error only if the embedded demo assets fail internal parsing.
pub fn run_report() -> Result<Report, String> {
    let policy = Policy::parse(DEMO_POLICY.as_bytes())
        .map_err(|err| format!("embedded demo policy error: {err}"))?;
    inspect_asm(
        &policy,
        "<embedded:demo.toml>",
        "x86_64-unknown-linux-gnu",
        &[("<embedded:demo.s>".to_owned(), DEMO_ASM.as_bytes().to_vec())],
    )
}

/// Renders the compact 5-case human-readable demo summary table.
#[must_use]
pub fn render_text(report: &Report) -> String {
    render_text_with_explain(report, false)
}

/// Renders the human-readable demo summary table, and when `explain_wipe` is
/// `true` appends the full `--explain-wipe` byte-coverage report.
#[must_use]
pub fn render_text_with_explain(report: &Report, explain_wipe: bool) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "toolmark {} demo (zero-LLVM embedded x86-64 verification)\n",
        env!("CARGO_PKG_VERSION")
    );
    let _ = writeln!(
        out,
        "  Case                    Observed                            Outcome"
    );
    let _ = writeln!(
        out,
        "  ----------------------  ----------------------------------  -------"
    );
    let mut held = 0_usize;
    let mut caught = 0_usize;
    for sym in &report.symbols {
        let passed = sym.checks.iter().all(|c| c.passed);
        let status = if passed {
            held = held.saturating_add(1);
            "held"
        } else {
            caught = caught.saturating_add(1);
            "caught"
        };
        let detail = if let Some(cov) = sym.checks.iter().find_map(|c| c.wipe_coverage.as_ref()) {
            let floor = cov.floor_bytes.unwrap_or(0);
            format!(
                "{}/{floor} B of {} proven zero",
                cov.proven_bytes, cov.target
            )
        } else if let Some(check) = sym.checks.iter().find(|c| c.rule == "fixed_addresses") {
            if check.passed {
                "all memory addresses fixed".to_owned()
            } else {
                "secret-indexed S-box load caught".to_owned()
            }
        } else {
            String::new()
        };
        let _ = writeln!(
            out,
            "  {:<22}  {:<34}  {status}",
            crate::report::one_line(&sym.shown),
            crate::report::one_line(&detail)
        );
    }
    let _ = writeln!(
        out,
        "\n{held} held, {caught} caught across {} embedded x86-64 cases (demo exit 0).",
        report.symbols.len()
    );
    if explain_wipe {
        let _ = writeln!(out, "\n--- full --explain-wipe report ---\n");
        out.push_str(&report.render_with_explain(true));
    } else {
        let _ = writeln!(
            out,
            "Run `toolmark demo --explain-wipe` for byte-coverage maps and full findings,\n\
             or `toolmark demo --html demo.html` for an interactive offline report."
        );
    }
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "demo fixtures are compiled in")]
mod tests {
    use super::{render_text, render_text_with_explain, run_report};
    use crate::report::Verdict;

    #[test]
    fn embedded_demo_exercises_all_five_outcomes() {
        let report = run_report().unwrap();
        assert_eq!(report.verdict(), Verdict::RuleFailure);
        assert_eq!(report.errors, [] as [String; 0]);
        assert_eq!(report.symbols.len(), 5);
        assert!(report.symbols[0].checks.iter().all(|c| c.passed));

        // Default demo output is the crisp 5-row summary table using held/caught.
        let summary = render_text(&report);
        assert!(summary.contains("demo_arg_wipe"));
        assert!(summary.contains("held"));
        assert!(summary.contains("caught"));
        assert!(summary.contains("1 held, 4 caught"));
        assert!(!summary.contains("RULE FAILURE (exit 1)"));
        assert!(!summary.contains("--- full --explain-wipe report ---"));

        // --explain-wipe appends the full byte maps and detailed findings.
        let text = render_text_with_explain(&report, true);
        assert!(text.contains("████████████████████████████████"));
        assert!(text.contains("????????????????????????????????"));
        assert!(text.contains("████████████████????????????????"));
        assert!(text.contains("????????████████████████████████"));
        assert!(text.contains("missing: [0, 8)"));
        assert!(text.contains("last clobber:"));
        assert!(text.contains("RULE FAILURE: demo_sbox_lookup: fixed_addresses"));
        assert!(text.contains("demo.rs:65"));
    }
}
