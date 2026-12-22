//! Receipt, output encoding and offline report contracts.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "known fixture shapes"
)]

mod support;

use std::fs;
use std::path::Path;
use support::{gate, scratch, write};
use toolmark::json::{self, Value};
use toolmark::sha256;

const TARGET: &str = "x86_64-unknown-linux-gnu";
const POLICY: &str = "version = 1\n[[symbol]]\nname = 'f'\nforbid_division = true\n";

fn receipt(path: &Path, command: &str, outcome: &str, code: u64, complete: bool) -> Value {
    let doc = json::parse(&fs::read_to_string(path).unwrap()).unwrap();
    let Value::Obj(fields) = &doc else {
        panic!("receipt is not an object")
    };
    assert_eq!(
        fields.iter().map(|(k, _)| k.as_str()).collect::<Vec<_>>(),
        [
            "schema",
            "tool",
            "tool_version",
            "command",
            "outcome",
            "complete",
            "exit_code",
            "subjects",
            "claims",
            "non_claims",
            "details"
        ]
    );
    for (key, value) in [
        ("schema", "thulite-evidence-v1"),
        ("tool", "toolmark"),
        ("tool_version", env!("CARGO_PKG_VERSION")),
        ("command", command),
        ("outcome", outcome),
    ] {
        assert_eq!(doc.get(key).and_then(Value::as_str), Some(value));
    }
    assert_eq!(doc.get("complete").and_then(Value::as_bool), Some(complete));
    assert_eq!(doc.get("exit_code").and_then(Value::as_u64), Some(code));
    assert!(matches!(doc.get("details"), Some(Value::Obj(_))));
    assert!(matches!(doc.get("claims"), Some(Value::Arr(_))));
    assert!(
        doc.get("non_claims")
            .unwrap()
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s.as_str().unwrap().contains("unsigned"))
    );
    let subjects = doc.get("subjects").unwrap().as_array().unwrap();
    let mut last = ("", "");
    for subject in subjects {
        let role = subject.get("role").unwrap().as_str().unwrap();
        let name = subject.get("name").unwrap().as_str().unwrap();
        assert!((role, name) > last);
        last = (role, name);
        assert_eq!(
            subject.get("sha256").unwrap().as_str().unwrap(),
            sha256::hex_digest(&fs::read(name).unwrap())
        );
    }
    doc
}

#[test]
fn receipts_bind_check_and_compare_inputs_and_outputs() {
    let dir = scratch("receipts");
    let policy = write(&dir, "policy.toml", POLICY);
    let clean = write(&dir, "clean.s", "f:\nretq\n");
    let bad = write(&dir, "bad.s", "f:\ncs divq %rax\nretq\n");
    let base = dir.join("old.json");
    let new = dir.join("new.json");
    let ev = dir.join("receipt.json");
    let evidence = ev.to_str().unwrap();
    for (asm, json, code, outcome) in [(&clean, &base, 0, "pass"), (&bad, &new, 1, "fail")] {
        let args = [
            "check",
            "--policy",
            &policy,
            "--target",
            TARGET,
            "--json",
            "--report",
            json.to_str().unwrap(),
            "--evidence",
            evidence,
            asm,
        ];
        gate(&args).expect_exit(code);
        let doc = receipt(&ev, "check", outcome, code.cast_unsigned().into(), true);
        assert_eq!(doc.get("subjects").unwrap().as_array().unwrap().len(), 3);
        let bytes = fs::read(&ev).unwrap();
        gate(&args).expect_exit(code);
        assert_eq!(bytes, fs::read(&ev).unwrap());
    }
    for (other, code, outcome) in [(&new, 1, "fail"), (&base, 0, "pass")] {
        let args = [
            "compare",
            "--evidence",
            evidence,
            base.to_str().unwrap(),
            other.to_str().unwrap(),
        ];
        gate(&args).expect_exit(code);
        let doc = receipt(&ev, "compare", outcome, code.cast_unsigned().into(), true);
        let subjects = doc.get("subjects").unwrap().as_array().unwrap();
        assert_eq!(subjects.len(), 2);
        assert_eq!(
            subjects[0].get("role").unwrap().as_str(),
            Some("baseline_report")
        );
        assert_eq!(
            subjects[1].get("role").unwrap().as_str(),
            Some("candidate_report")
        );
        let bytes = fs::read(&ev).unwrap();
        gate(&args).expect_exit(code);
        assert_eq!(bytes, fs::read(&ev).unwrap());
    }
    gate(&[
        "compare",
        "--evidence",
        evidence,
        base.to_str().unwrap(),
        &bad,
    ])
    .expect_exit(2);
    let err = receipt(&ev, "compare", "unknown", 2, false);
    assert_eq!(err.get("subjects").unwrap().as_array().unwrap().len(), 2);
    gate(&[
        "asm",
        "--policy",
        &bad,
        "--target",
        TARGET,
        "--evidence",
        evidence,
        &clean,
    ])
    .expect_exit(2);
    let err = receipt(&ev, "check", "unknown", 2, false);
    assert_eq!(err.get("subjects").unwrap().as_array().unwrap().len(), 1);
}

#[test]
fn human_and_sarif_paths_do_not_inject_lines_or_commands() {
    let dir = scratch("output-encoding");
    let policy = write(&dir, "p.toml", POLICY);
    let source = write(
        &dir,
        "input.s",
        r#".file 1 "/tmp/x" "sample\n::error file=a,line=1::msg.rs"
.file 2 "q ?#%&é\r\t\x1b\177.rs"
f:
.loc 1 7
divq %rsi
.loc 2 8
divq %rcx
retq
"#,
    );
    let text = gate(&["asm", "--policy", &policy, "--target", TARGET, &source]);
    text.expect_exit(1)
        .expect_text(r"sample\n::error file=")
        .expect_text(r"\r\t\u001b\u007f.rs:8");
    assert!(!text.stdout.chars().any(|c| c.is_control() && c != '\n'));
    assert!(
        !text
            .stdout
            .lines()
            .any(|line| line.trim().starts_with("::"))
    );
    let sarif = gate(&[
        "asm", "--format", "sarif", "--target", TARGET, "--policy", &policy, &source,
    ]);
    sarif
        .expect_exit(1)
        .expect_no_text("\n::error")
        .expect_no_text("::error file=")
        .expect_text("/tmp/x/sample%0A%3A%3Aerror%20file%3Da%2Cline%3D1%3A%3Amsg.rs")
        .expect_text("q%20%3F%23%25%26%C3%A9%0D%09%1B%7F.rs");
    json::parse(&sarif.stdout).unwrap();
}

#[test]
fn all_controls_are_escaped_even_in_errors_and_metadata() {
    let dir = scratch("controls");
    let policy = write(&dir, "p.toml", POLICY);
    let source = write(&dir, "f.s", "f:\nretq\n");
    let ev = dir.join("e.json");
    let meta = "a\n::warning::xyz\r\t\u{1b}\u{7f}\u{85}\u{9f}\u{61c}\u{200e}\u{2028}\u{2029}\u{202e}\u{2067}\u{ad}\u{180e}\u{200b}\u{2060}\u{feff}\u{fff9}\u{e0041}";
    let text = gate(&[
        "asm",
        "--policy",
        &policy,
        "--target",
        TARGET,
        "--compiler-provenance",
        meta,
        "--evidence",
        ev.to_str().unwrap(),
        &source,
    ]);
    text.expect_exit(0).expect_no_text("\n::warning");
    let encoded = fs::read_to_string(&ev).unwrap();
    for c in meta
        .chars()
        .filter(|c| c.is_control() && *c != '\n' || *c > '\u{9f}')
    {
        assert!(!encoded.contains(c) && !text.stdout.contains(c));
    }
    let doc = receipt(&ev, "check", "pass", 0, true);
    assert_eq!(
        doc.get("details")
            .unwrap()
            .get("caller_supplied_provenance")
            .unwrap()
            .as_str(),
        Some(meta)
    );
    let bad = gate(&["compare", meta, &source]);
    bad.expect_exit(2)
        .expect_no_text("\n::warning")
        .expect_text(r"\u202e")
        .expect_text(r"\u00ad\u180e\u200b\u2060\ufeff\ufff9\udb40\udc41");
}

#[test]
fn html_is_standalone_deterministic_and_links_graph_source_and_exact_bytes() {
    let dir = scratch("html-graph");
    let policy = write(
        &dir,
        "p.toml",
        "version = 1\n[[symbol]]\nname = 'mix<&>'\nrequire_wipe = true\nrequired_zero_ranges = ['0..16']\ntiming_profile = 'intel-doit'\n",
    );
    let source = write(
        &dir,
        "f.s",
        r#".file 1 "src/<script>&\"'.rs"
mix<&>:
.loc 1 42
test %rax,%rax
je .Lskip
movq $0, 8(%rdi)
jmp .Lexit
.Lskip: nop
.Lexit: movq $0,(%rdi)
retq
"#,
    );
    let html = dir.join("graph.html");
    let ev = dir.join("e.json");
    let args = [
        "asm",
        "--policy",
        &policy,
        "--target",
        TARGET,
        "--html",
        html.to_str().unwrap(),
        "--evidence",
        ev.to_str().unwrap(),
        &source,
    ];
    gate(&args).expect_exit(1);
    let text = fs::read_to_string(&html).unwrap();
    gate(&args).expect_exit(1);
    assert_eq!(text, fs::read_to_string(&html).unwrap());
    receipt(&ev, "check", "fail", 1, true);
    for needle in [
        "mix&lt;&amp;&gt;",
        "src/&lt;script&gt;&amp;&quot;&#39;.rs:42",
        "<svg class=\"cfg\"",
        "class=\"edge conditional\"",
        "class=\"edge jump\"",
        "class=\"edge fallthrough\"",
        "class=\"exit\"",
        "class=\"heatmap\"",
        "class=\"zero\" data-offset=\"7\"",
        "class=\"miss\" data-offset=\"8\"",
        "class=\"source\" href=\"#s0i0\"",
        "id=\"s0i0\"",
        "intel-doit",
        "Opcode breakdown",
    ] {
        assert!(text.contains(needle), "{needle}");
    }
    assert_eq!(text.matches("<script>").count(), 1);
    assert_eq!(text.matches("class=\"block\"").count(), 4);
    assert!(
        !text.contains("mix<&>") && !text.contains("<script src=") && !text.contains("innerHTML")
    );
}

#[test]
fn html_uses_bounded_pages_and_signed_stack_offsets() {
    let dir = scratch("html-stack");
    let policy = write(
        &dir,
        "p.toml",
        "version = 1\n[[symbol]]\nname = 'f'\nrequire_wipe = true\nwipe_target = 'stack'\nrequired_zero_ranges = ['-8..0','-1000000..-512']\n",
    );
    let source = write(&dir, "f.s", "f:\nmovq $0,-8(%rsp)\nretq\n");
    let html = dir.join("stack.html");
    gate(&[
        "asm",
        "--policy",
        &policy,
        "--target",
        TARGET,
        "--html",
        html.to_str().unwrap(),
        &source,
    ])
    .expect_exit(1);
    let text = fs::read_to_string(&html).unwrap();
    assert!(text.contains("class=\"zero\" data-offset=\"-8\""));
    assert!(text.contains("class=\"miss\" data-offset=\"-1000000\""));
    assert!(text.contains("class=\"next\""));
    assert_eq!(text.matches("data-offset=").count(), 72);
}
