//! Functions that a compiler splits. The files in `tests/captures/split` hold
//! what GCC 16.2.1 (`-O2 -fPIC`) made of `switch.c` and `cold.c`, and what LLVM
//! (`-basic-block-sections=all`) made of `blocks.ll`.
#![allow(clippy::unwrap_used, reason = "invalid test input fails the test")]

use toolmark::{
    inspect::inspect_asm,
    policy::Policy,
    report::{Report, Verdict},
};

mod support;

const X86: &str = "x86_64-unknown-linux-gnu";
const ARM: &str = "aarch64-unknown-linux-gnu";
const NO_DIVISION: &str = "name='f'\nforbid_division=true";

fn inspect(target: &str, entry: &str, asm: &str) -> Report {
    inspect_files(target, entry, &[("probe.s", asm)])
}

fn inspect_files(target: &str, entry: &str, files: &[(&str, &str)]) -> Report {
    let policy = Policy::parse(format!("version=1\n[[symbol]]\n{entry}\n").as_bytes()).unwrap();
    let files: Vec<(String, Vec<u8>)> = files
        .iter()
        .map(|(name, asm)| ((*name).to_owned(), asm.as_bytes().to_vec()))
        .collect();
    inspect_asm(&policy, "policy", target, &files).unwrap()
}

fn capture(name: &str) -> String {
    let path = support::repo().join("tests/captures/split").join(name);
    std::fs::read_to_string(path).unwrap()
}

#[test]
fn a_part_in_another_section_belongs_to_the_function() {
    for (target, name, instructions) in [
        (X86, "switch.s", 42),
        (X86, "cold.s", 27),
        (X86, "blocks-x86_64.s", 20),
        (ARM, "blocks-aarch64.s", 16),
    ] {
        let asm = capture(name);
        let report = inspect(target, NO_DIVISION, &asm);
        assert_eq!(report.verdict(), Verdict::RuleFailure, "{name}\n{report:?}");
        assert!(report.errors.is_empty(), "{name}\n{report:?}");
        assert_eq!(report.failures.len(), 1, "{name}");
        assert_eq!(report.symbols[0].instruction_count, instructions, "{name}");
        let clean = asm
            .replace("\tdivl\t", "\tmull\t")
            .replace("\tudiv\t", "\tmul\t");
        let report = inspect(target, NO_DIVISION, &clean);
        assert_eq!(report.verdict(), Verdict::Pass, "{name}\n{report:?}");
        // Following calls takes no jump between two parts for a call. Only the
        // jump table stays unresolved.
        if name == "switch.s" {
            continue;
        }
        let follow = "follow_calls=true\nallow_callees=['g','note']";
        let report = inspect(target, &format!("{NO_DIVISION}\n{follow}"), &clean);
        assert_eq!(report.verdict(), Verdict::Pass, "{name}\n{report:?}");
    }
}

#[test]
fn the_report_says_where_each_part_is() {
    let report = inspect(X86, NO_DIVISION, &capture("cold.s"));
    assert_eq!(
        report.symbols[0].place,
        "probe.s:9..35 and f.cold at probe.s:39..64 (27 instructions)"
    );
    let html = report.render_html();
    assert_eq!(html.matches("Placed elsewhere by the compiler").count(), 1);
}

#[test]
fn a_part_does_not_count_beside_its_function() {
    // The pattern matches `f` and `f.cold`, which is checked with `f`.
    let asm = capture("cold.s").replace("divl", "mull");
    let report = inspect(X86, "prefix='f'\nforbid_division=true", &asm);
    assert_eq!(report.symbols.len(), 1);
    // The same holds for a Rust name, which is the same with and without `.cold`.
    let name = "_ZN1m2ct6select17h2016de0bd6bcea59E";
    let rust = asm.replace("f.cold", &format!("{name}.cold"));
    let rust = rust
        .replace("f\n", &format!("{name}\n"))
        .replace("f,", &format!("{name},"));
    let rust = rust.replace("\nf:", &format!("\n{name}:"));
    let report = inspect(X86, "name='m::ct::select'\nforbid_division=true", &rust);
    assert_eq!(report.verdict(), Verdict::Pass, "{report:?}");
    // It can still be named itself.
    let report = inspect(X86, "name='f.cold'\nforbid_division=true", &asm);
    assert_eq!(report.symbols.len(), 1);
}

#[test]
fn control_does_not_run_from_one_part_into_the_next() {
    let asm = capture("cold.s")
        .replace("divl", "mull")
        .replace("\tjmp\t.L2\n", "\tnop\n");
    let report = inspect(X86, NO_DIVISION, &asm);
    assert_eq!(report.verdict(), Verdict::InspectionError);
    assert!(report.errors[0].contains("can run past the end of the body"));
}

#[test]
fn code_that_a_function_calls_is_followed_when_it_was_split_off() {
    let asm = |name: &str, how: &str| {
        format!(
            ".type f,@function\nf:\ncall {name}\nret\n.size f, .-f\n\
             .type {name},@function\n{name}:\n{how}\nret\n.size {name}, .-{name}\n"
        )
    };
    for name in ["f.part.0", "f.cold.1", "OUTLINED_FUNCTION_0"] {
        let report = inspect(X86, NO_DIVISION, &asm(name, "divl %ecx"));
        assert_eq!(report.verdict(), Verdict::RuleFailure, "{name}\n{report:?}");
        let report = inspect(X86, NO_DIVISION, &asm(name, "nop"));
        assert_eq!(report.verdict(), Verdict::Pass, "{name}\n{report:?}");
        assert_eq!(report.symbols.len(), 2, "{name}\n{report:?}");
        assert!(
            report.symbols[0]
                .checks
                .iter()
                .any(|c| c.rule == "split_code")
        );
    }
    // Any other call is followed only when the policy says so.
    let report = inspect(X86, NO_DIVISION, &asm("g", "divl %ecx"));
    assert_eq!(report.verdict(), Verdict::Pass);
    assert_eq!(report.symbols[0].checks.len(), 1);
    // An entry that has no rule for such code does not read it.
    let report = inspect(X86, "name='f'\nrequire_wipe=true", &asm("f.part.0", "nop"));
    assert_eq!(report.symbols.len(), 1);
}

#[test]
fn each_file_can_have_a_function_of_the_same_name() {
    // `f` calls the function in its own file, unless other files can use it.
    let file = |caller: &str, helper: &str, scope: &str, how: &str| {
        format!(
            ".globl {caller}\n.type {caller},@function\n{caller}:\nxorl %eax, %eax\n\
             call {helper}\nret\n.size {caller}, .-{caller}\n\
             {scope}\n.type {helper},@function\n{helper}:\n{how}\nret\n.size {helper}, .-{helper}\n"
        )
    };
    for helper in ["OUTLINED_FUNCTION_0", "g"] {
        let entry = if helper == "g" {
            "follow_calls=true"
        } else {
            ""
        };
        let judge = |scope: &str, (own, other): (&str, &str)| {
            let own = file("f", helper, scope, own);
            let other = file("other", helper, scope, other);
            inspect_files(
                X86,
                &format!("{NO_DIVISION}\n{entry}"),
                &[("other.s", &other), ("own.s", &own)],
            )
        };
        let report = judge("", ("divl %ecx", "nop"));
        assert_eq!(report.failures.len(), 1, "{helper}\n{report:?}");
        assert!(report.failures[0].at.starts_with("own.s:"), "{report:?}");
        let report = judge("", ("nop", "divl %ecx"));
        assert_eq!(report.verdict(), Verdict::Pass, "{helper}\n{report:?}");
        for scope in [".globl", ".weak"] {
            let scope = format!("{scope} {helper}");
            let report = judge(&scope, ("nop", "nop"));
            assert_eq!(
                report.verdict(),
                Verdict::RuleFailure,
                "{scope}\n{report:?}"
            );
            assert!(report.failures[0].detail.contains("ambiguous helper"));
        }
    }
}

#[test]
fn a_register_is_not_known_where_a_part_starts() {
    // `%rax` is zero at the end of `f`, but not where `f` jumps to `f.cold`.
    let asm = ".type f,@function\nf:\ntestl %esi, %esi\njne f.cold\nxorl %eax, %eax\nret\n\
               .size f, .-f\n.type f.cold,@function\nf.cold:\nmovq %rax, (%rdi)\nret\n\
               .size f.cold, .-f.cold\n";
    let report = inspect(X86, "name='f'\nrequire_wipe=true", asm);
    assert_eq!(report.verdict(), Verdict::RuleFailure, "{report:?}");
}

#[test]
fn a_changed_copy_that_no_entry_checks_is_named() {
    let asm = ".type f,@function\nf:\nret\n.size f, .-f\n\
               .type f.constprop.0,@function\nf.constprop.0:\ndivl %ecx\nret\n\
               .size f.constprop.0, .-f.constprop.0\n";
    let report = inspect(X86, NO_DIVISION, asm);
    assert_eq!(report.verdict(), Verdict::Pass);
    assert!(report.warnings[0].contains("`f.constprop.0` is a changed copy of `f`"));
    let report = inspect(X86, "prefix='f'\nforbid_division=true", asm);
    assert_eq!(report.verdict(), Verdict::RuleFailure);
    assert_eq!(report.warnings, Vec::<String>::new());
}
