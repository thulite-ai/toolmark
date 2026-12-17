//! Schema 1 JSON: mode and claim, digests, coverage, findings, exit codes,
//! string escaping, and caller-supplied provenance beside observed facts.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "a test helper fails its test by panicking"
)]

mod support;

use support::{gate, scratch, write};
use toolmark::model::{Arch, InputKind, Mode};
use toolmark::report::{CALLER_SUPPLIED_PROVENANCE_NOTE, Disassembler, Input, Report};
use toolmark::rules::{Check, Finding};
use toolmark::sha256;

const X86: &str = "x86_64-unknown-linux-gnu";

const CLEAN: &str = "\t.text\n\t.type\tselect,@function\nselect:\n\tmovq\t%rdi, %rax\n\tretq\n\t.size\tselect, .-select\n";

const DIVIDES: &str = "\t.text\n\t.type\tselect,@function\nselect:\n\tmovq\t%rdi, %rax\n\txorl\t%edx, %edx\n\tdivq\t%rsi\n\tretq\n\t.size\tselect, .-select\n";

const ASM_CLAIM: &str = "pre-LTO: this run read compiler-emitted assembly of single crates. It says nothing about what link-time optimization and inlining into callers do afterwards.";

const LINKED_CLAIM: &str = "linked: this run read the disassembly of the final linked artifact, after link-time optimization. It covers only the symbols that still exist there.";

fn policy_pass() -> &'static str {
    "version = 1\n\
     [[symbol]]\n\
     name = \"select\"\n\
     forbid_division = true\n\
     no_branches = true\n\
     [[symbol]]\n\
     name = \"gone\"\n\
     no_branches = true\n\
     allow_inlined = true\n\
     [[symbol]]\n\
     name = \"later\"\n\
     no_branches = true\n\
     mode = \"linked\"\n\
     [[symbol]]\n\
     name = \"otherarch\"\n\
     forbid_division = true\n\
     arch = \"aarch64\"\n"
}

fn policy_fail() -> &'static str {
    "version = 1\n\
     [[symbol]]\n\
     name = \"select\"\n\
     forbid_division = true\n\
     no_branches = true\n\
     [[symbol]]\n\
     name = \"needed\"\n\
     no_branches = true\n"
}

fn policy_gap() -> &'static str {
    "version = 1\n[[symbol]]\nname = \"select\"\nno_branches = true\n"
}

#[derive(Clone, Debug, PartialEq)]
enum Json {
    Null,
    Bool(bool),
    Number(i64),
    String(String),
    Array(Vec<Json>),
    Object(Vec<(String, Json)>),
}

impl Json {
    fn get(&self, key: &str) -> &Json {
        let Json::Object(fields) = self else {
            panic!("expected an object, got {self:?}");
        };
        fields.iter().find(|(name, _)| name == key).map_or_else(
            || panic!("missing key {key} in {self:?}"),
            |(_, value)| value,
        )
    }

    fn string(&self) -> &str {
        match self {
            Self::String(text) => text,
            other => panic!("expected a string, got {other:?}"),
        }
    }

    fn number(&self) -> i64 {
        match self {
            Self::Number(number) => *number,
            other => panic!("expected a number, got {other:?}"),
        }
    }

    fn array(&self) -> &[Json] {
        match self {
            Self::Array(items) => items,
            other => panic!("expected an array, got {other:?}"),
        }
    }
}

struct Parser<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Parser<'a> {
    fn new(text: &'a str) -> Self {
        Self {
            bytes: text.as_bytes(),
            at: 0,
        }
    }

    fn parse(mut self) -> Json {
        let value = self.value();
        self.skip();
        assert_eq!(
            self.at,
            self.bytes.len(),
            "trailing bytes after the JSON value"
        );
        value
    }

    fn value(&mut self) -> Json {
        self.skip();
        match self.peek() {
            b'n' => self.atom(b"null", Json::Null),
            b't' => self.atom(b"true", Json::Bool(true)),
            b'f' => self.atom(b"false", Json::Bool(false)),
            b'"' => Json::String(self.string()),
            b'[' => self.array(),
            b'{' => self.object(),
            b'-' | b'0'..=b'9' => self.number(),
            other => panic!("unexpected byte {other} at {}", self.at),
        }
    }

    fn atom(&mut self, literal: &[u8], value: Json) -> Json {
        assert!(
            self.bytes[self.at..].starts_with(literal),
            "expected {} at {}",
            String::from_utf8_lossy(literal),
            self.at
        );
        self.at += literal.len();
        value
    }

    fn number(&mut self) -> Json {
        let start = self.at;
        if self.peek() == b'-' {
            self.at += 1;
        }
        while matches!(self.peek_opt(), Some(b'0'..=b'9')) {
            self.at += 1;
        }
        let text = std::str::from_utf8(&self.bytes[start..self.at]).unwrap();
        Json::Number(text.parse().unwrap())
    }

    fn array(&mut self) -> Json {
        self.eat(b'[');
        let mut items = Vec::new();
        self.skip();
        if self.peek_opt() != Some(b']') {
            loop {
                items.push(self.value());
                self.skip();
                if self.peek() == b']' {
                    break;
                }
                self.eat(b',');
            }
        }
        self.eat(b']');
        Json::Array(items)
    }

    fn object(&mut self) -> Json {
        self.eat(b'{');
        let mut fields = Vec::new();
        self.skip();
        if self.peek_opt() != Some(b'}') {
            loop {
                self.skip();
                let key = self.string();
                self.skip();
                self.eat(b':');
                fields.push((key, self.value()));
                self.skip();
                if self.peek() == b'}' {
                    break;
                }
                self.eat(b',');
            }
        }
        self.eat(b'}');
        Json::Object(fields)
    }

    fn string(&mut self) -> String {
        self.eat(b'"');
        let mut out = String::new();
        loop {
            let byte = self.bump();
            match byte {
                b'"' => return out,
                b'\\' => {
                    let escaped = self.bump();
                    match escaped {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let mut hex = [0u8; 4];
                            for slot in &mut hex {
                                *slot = self.bump();
                            }
                            let digits = std::str::from_utf8(&hex).unwrap();
                            let code = u32::from_str_radix(digits, 16).unwrap();
                            out.push(char::from_u32(code).unwrap());
                        }
                        other => panic!("unknown escape {other}"),
                    }
                }
                other => out.push(char::from(other)),
            }
        }
    }

    fn skip(&mut self) {
        while matches!(self.peek_opt(), Some(b' ' | b'\n' | b'\r' | b'\t')) {
            self.at += 1;
        }
    }

    fn eat(&mut self, want: u8) {
        let got = self.bump();
        assert_eq!(got, want, "at {}", self.at);
    }

    fn bump(&mut self) -> u8 {
        let byte = self.peek();
        self.at += 1;
        byte
    }

    fn peek(&mut self) -> u8 {
        self.peek_opt()
            .unwrap_or_else(|| panic!("truncated JSON at {}", self.at))
    }

    fn peek_opt(&self) -> Option<u8> {
        self.bytes.get(self.at).copied()
    }
}

fn parse_stdout(text: &str) -> Json {
    Parser::new(text.trim_end_matches('\n')).parse()
}

fn assert_provenance_sits_beside_observed(root: &Json, provenance: Option<&str>) {
    match provenance {
        Some(text) => assert_eq!(root.get("caller_supplied_provenance").string(), text),
        None => assert_eq!(root.get("caller_supplied_provenance"), &Json::Null),
    }
    assert_eq!(
        root.get("caller_supplied_provenance_note").string(),
        CALLER_SUPPLIED_PROVENANCE_NOTE
    );
    let observed = root.get("observed");
    assert!(
        !matches!(observed, Json::Object(fields) if fields.iter().any(|(key, _)| key == "caller_supplied_provenance")),
        "provenance was stored inside observed facts"
    );
}

#[test]
fn json_pass_lists_coverage_and_leaves_provenance_with_the_caller() {
    let dir = scratch("json-pass");
    let policy = write(&dir, "toolmark.toml", policy_pass());
    let clean = write(&dir, "clean.s", CLEAN);
    let provenance = "rustc 1.99.1 -C opt-level=3 -C codegen-units=1";
    let report_path = dir.join("report.json");
    let run = gate(&[
        "--json",
        "--compiler-provenance",
        provenance,
        "asm",
        "--policy",
        &policy,
        "--target",
        X86,
        "--report",
        report_path.to_str().unwrap(),
        &clean,
    ]);
    run.expect_exit(0);
    assert_eq!(std::fs::read_to_string(&report_path).unwrap(), run.stdout);
    assert!(run.stderr.is_empty(), "{}", run.stderr);

    let root = parse_stdout(&run.stdout);
    assert_eq!(root.get("schema_version").number(), 1);
    assert_eq!(root.get("tool").string(), "toolmark");
    assert_eq!(root.get("tool_version").string(), env!("CARGO_PKG_VERSION"));
    assert_eq!(root.get("mode").string(), "asm");
    assert_eq!(root.get("claim").string(), ASM_CLAIM);
    assert_eq!(root.get("target").string(), X86);
    assert_eq!(root.get("arch").string(), "x86_64");
    assert_eq!(root.get("exit_code").number(), 0);
    assert_eq!(root.get("verdict").string(), "pass");
    assert_provenance_sits_beside_observed(&root, Some(provenance));

    let observed = root.get("observed");
    assert_eq!(observed.get("disassembler"), &Json::Null);
    let inputs = observed.get("inputs").array();
    assert_eq!(inputs.len(), 1);
    assert_eq!(inputs[0].get("path").string(), clean);
    assert_eq!(
        inputs[0].get("sha256").string(),
        sha256::hex_digest(&std::fs::read(&clean).unwrap())
    );
    assert_eq!(observed.get("policy_path").string(), policy);
    assert_eq!(
        observed.get("policy_sha256").string(),
        sha256::hex_digest(policy_pass().as_bytes())
    );
    assert_ne!(observed.get("facts").array(), &[] as &[Json]);

    let coverage = root.get("coverage");
    let checked = coverage.get("checked").array();
    assert_eq!(checked.len(), 1);
    assert_eq!(checked[0].get("symbol").string(), "select");
    let rules = checked[0].get("rules").array();
    assert!(rules.len() >= 2);
    assert!(
        rules
            .iter()
            .all(|rule| rule.get("passed") == &Json::Bool(true))
    );
    let omitted = coverage.get("allowed_inlined_omitted").array();
    assert_eq!(omitted.len(), 1);
    assert!(omitted[0].string().contains("gone"));
    assert!(omitted[0].string().contains("allow_inlined = true"));
    let scope = coverage.get("out_of_scope").array();
    assert_eq!(scope.len(), 2);
    let scope_text = scope
        .iter()
        .map(Json::string)
        .collect::<Vec<_>>()
        .join("\n");
    assert!(scope_text.contains("later"));
    assert!(scope_text.contains("otherarch"));
    assert_eq!(coverage.get("incomplete").array(), &[] as &[Json]);
    assert_eq!(root.get("findings").array(), &[] as &[Json]);
    assert_eq!(root.get("inspection_errors").array(), &[] as &[Json]);
}

#[test]
fn json_rule_failure_exits_one_and_keeps_inspection_errors() {
    let dir = scratch("json-fail");
    let policy = write(&dir, "toolmark.toml", policy_fail());
    let divides = write(&dir, "divides.s", DIVIDES);
    let run = gate(&[
        "asm", "--format", "json", "--policy", &policy, "--target", X86, &divides,
    ]);
    run.expect_exit(1);
    let root = parse_stdout(&run.stdout);
    assert_eq!(root.get("exit_code").number(), 1);
    assert_eq!(root.get("verdict").string(), "rule_failure");
    assert_eq!(root.get("mode").string(), "asm");
    assert_eq!(root.get("claim").string(), ASM_CLAIM);
    assert_provenance_sits_beside_observed(&root, None);

    let findings = root.get("findings").array();
    assert_ne!(findings, &[] as &[Json]);
    assert_eq!(findings[0].get("symbol").string(), "select");
    assert_eq!(findings[0].get("rule").string(), "forbid_division");
    assert!(findings[0].get("instruction").string().contains("divq"));
    assert!(findings[0].get("at").string().contains("divides.s"));
    assert_ne!(findings[0].get("detail").string(), "");

    let checked = root.get("coverage").get("checked").array();
    let rules = checked[0].get("rules").array();
    let division = rules
        .iter()
        .find(|rule| rule.get("rule").string() == "forbid_division")
        .unwrap();
    assert_eq!(division.get("passed"), &Json::Bool(false));
    let branches = rules
        .iter()
        .find(|rule| rule.get("rule").string() == "no_branches")
        .unwrap();
    assert_eq!(branches.get("passed"), &Json::Bool(true));

    let errors = root.get("inspection_errors").array();
    assert_ne!(errors, &[] as &[Json]);
    assert!(errors[0].string().contains("needed"));
    assert_eq!(root.get("coverage").get("incomplete").array(), errors);
}

#[test]
fn json_inspection_gap_exits_two() {
    let dir = scratch("json-gap");
    let policy = write(&dir, "toolmark.toml", policy_gap());
    let empty = write(&dir, "empty.s", "\t.text\n");
    let run = gate(&[
        "--format=json",
        "asm",
        "--policy",
        &policy,
        "--target",
        X86,
        &empty,
    ]);
    run.expect_exit(2).expect_no_text("PASS");
    let root = parse_stdout(&run.stdout);
    assert_eq!(root.get("exit_code").number(), 2);
    assert_eq!(root.get("verdict").string(), "inspection_error");
    assert_eq!(root.get("findings").array(), &[] as &[Json]);
    assert_eq!(root.get("coverage").get("checked").array(), &[] as &[Json]);
    let errors = root.get("inspection_errors").array();
    assert!(errors.iter().any(|error| error.string().contains("select")));
    assert_eq!(root.get("coverage").get("incomplete").array(), errors);
}

#[test]
fn json_escapes_provenance_and_paths() {
    let dir = scratch("json-escape");
    let policy = write(&dir, "toolmark.toml", policy_gap());
    let odd = write(&dir, "we\"ird\\name.s", CLEAN);
    let provenance = "say \"hi\"\\\n\t\r\u{1}";
    let run = gate(&[
        "--json",
        "--compiler-provenance",
        provenance,
        "asm",
        "--policy",
        &policy,
        "--target",
        X86,
        &odd,
    ]);
    run.expect_exit(0);
    let root = parse_stdout(&run.stdout);
    assert_eq!(root.get("caller_supplied_provenance").string(), provenance);
    assert_eq!(
        root.get("observed").get("inputs").array()[0]
            .get("path")
            .string(),
        odd
    );
    assert!(run.stdout.contains(r"\u0001"));
    assert!(run.stdout.contains(r"\n"));
    assert!(run.stdout.contains(r#"\""#));
}

#[test]
fn linked_json_names_the_disassembler_under_observed() {
    let report = Report {
        mode: Mode::Linked,
        input_kind: InputKind::Executable,
        target: "aarch64-unknown-linux-gnu".to_owned(),
        arch: Arch::Aarch64,
        inputs: vec![Input {
            path: "target/release/app".to_owned(),
            sha256: "ab".repeat(32),
        }],
        facts: vec!["file format: elf64-littleaarch64 (1 file or archive member(s))".to_owned()],
        disassembler: Some(Disassembler {
            tool: "/opt/llvm/bin/llvm-objdump".to_owned(),
            version: "LLVM version 23.1.5".to_owned(),
            invocations: vec![
                "--version".to_owned(),
                "--syms".to_owned(),
                "--dynamic-reloc".to_owned(),
                "-d -r -z".to_owned(),
            ],
        }),
        caller_supplied_provenance: None,
        policy_path: "toolmark.toml".to_owned(),
        policy_sha256: "cd".repeat(32),
        symbols: vec![toolmark::report::SymbolReport {
            entry: "`select` (policy line 2)".to_owned(),
            shown: "select".to_owned(),
            raw: vec!["select".to_owned()],
            place: "0x1000..0x1004".to_owned(),
            instruction_count: 1,
            body: toolmark::model::Body::default(),
            timing_profile: None,
            checks: vec![Check {
                rule: "no_branches",
                passed: true,
                summary: "0 conditional branches".to_owned(),
                observed: vec!["ret".to_owned()],
                wipe_coverage: None,
            }],
        }],
        artifact_checks: Vec::new(),
        warnings: Vec::new(),
        not_checked: vec!["gone: not present in linked artifact, not checked (inlined or removed; allow_inlined = true, policy line 6)".to_owned()],
        out_of_scope: vec!["`later` (policy line 9, mode = \"asm\")".to_owned()],
        failures: vec![Finding {
            symbol: "select".to_owned(),
            rule: "forbid_division",
            at: "0x1000".to_owned(),
            instruction: "udiv x0, x1, x2".to_owned(),
            detail: "integer division instruction".to_owned(),
            source_file: None,
            source_line: None,
        }],
        errors: vec!["gap: incomplete decode".to_owned()],
    };
    let root = parse_stdout(&report.render_json());
    assert_eq!(root.get("schema_version").number(), 1);
    assert_eq!(root.get("mode").string(), "linked");
    assert_eq!(root.get("claim").string(), LINKED_CLAIM);
    assert_eq!(root.get("exit_code").number(), 1);
    assert_eq!(root.get("verdict").string(), "rule_failure");
    let disassembler = root.get("observed").get("disassembler");
    assert_eq!(
        disassembler.get("tool").string(),
        "/opt/llvm/bin/llvm-objdump"
    );
    assert_eq!(disassembler.get("version").string(), "LLVM version 23.1.5");
    let invocations = disassembler.get("invocations").array();
    assert_eq!(
        invocations.iter().map(Json::string).collect::<Vec<_>>(),
        vec!["--version", "--syms", "--dynamic-reloc", "-d -r -z"]
    );
    assert_eq!(root.get("coverage").get("checked").array().len(), 1);
    assert_eq!(
        root.get("coverage")
            .get("allowed_inlined_omitted")
            .array()
            .len(),
        1
    );
    assert_eq!(root.get("coverage").get("out_of_scope").array().len(), 1);
    assert_eq!(
        root.get("coverage").get("incomplete").array()[0].string(),
        "gap: incomplete decode"
    );
    assert_eq!(
        root.get("findings").array()[0].get("instruction").string(),
        "udiv x0, x1, x2"
    );
    assert_provenance_sits_beside_observed(&root, None);
}

#[test]
fn help_mentions_the_json_report() {
    gate(&["--help"])
        .expect_exit(0)
        .expect_text("--json")
        .expect_text("--format")
        .expect_text("caller_supplied_provenance")
        .expect_text("schema 1");
}
