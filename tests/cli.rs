//! The command line and its exit codes, without building anything: every
//! way a run can fail to inspect its input must end in exit 2, never 0.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test helper fails its test by panicking"
)]

mod support;

use std::process::Command;

use support::{gate, gate_with, scratch, write};

const POLICY: &str =
    "version = 1\n[[symbol]]\nname = \"select\"\nforbid_division = true\nno_branches = true\n";

const CLEAN: &str = "\t.text\n\t.type\tselect,@function\nselect:\n\tmovq\t%rdi, %rax\n\tretq\n\t.size\tselect, .-select\n";

const DIVIDES: &str = "\t.text\n\t.type\tselect,@function\nselect:\n\tmovq\t%rdi, %rax\n\txorl\t%edx, %edx\n\tdivq\t%rsi\n\tretq\n\t.size\tselect, .-select\n";

const X86: &str = "x86_64-unknown-linux-gnu";

#[test]
fn help_and_version_exit_zero() {
    let help = gate(&["--help"]);
    help.expect_exit(0)
        .expect_text("EXIT CODES")
        .expect_text("INSPECTION ERROR");
    gate(&["--version"])
        .expect_exit(0)
        .expect_text(concat!("toolmark ", env!("CARGO_PKG_VERSION")));
}

#[test]
fn cargo_subcommand_is_the_same_program() {
    let output = Command::new(env!("CARGO_BIN_EXE_cargo-toolmark"))
        .args(["toolmark", "--help"])
        .output()
        .expect("run cargo-toolmark");
    assert_eq!(output.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&output.stdout).contains("cargo toolmark asm"));
    let output = Command::new(env!("CARGO_BIN_EXE_cargo-toolmark"))
        .args(["toolmark", "linked"])
        .output()
        .expect("run cargo-toolmark");
    assert_eq!(output.status.code(), Some(2));
}

/// A receipt from an earlier run must not stand in for a run that inspected nothing.
#[test]
fn a_refused_command_line_retires_an_older_receipt() {
    let dir = scratch("cli-retire");
    let policy = write(&dir, "toolmark.toml", POLICY);
    let clean = write(&dir, "clean.s", CLEAN);
    let evidence = dir.join("evidence.json");
    let path = evidence.to_str().unwrap();
    let inline = format!("--evidence={path}");
    let stored = |outcome: &str| {
        let text = std::fs::read_to_string(&evidence).unwrap();
        assert!(
            text.contains(&format!("\"outcome\": \"{outcome}\"")),
            "{text}"
        );
    };
    for refused in [
        &["asm", "--no-such-flag", "--evidence", path][..],
        &["lnked", &inline],
        &["linked", "--evidence", path],
    ] {
        let good = ["asm", "--policy", &policy, "--target", X86, &inline, &clean];
        gate(&good).expect_exit(0);
        stored("pass");
        gate(refused).expect_exit(2);
        stored("unknown");
    }
    // The refused words can name a file that this tool never wrote.
    let theirs = "{\n  \"schema\": \"thulite-evidence-v1\",\n  \"tool\": \"subreap\",\n";
    let other = write(&dir, "theirs.json", theirs);
    for (path, text) in [(&clean, CLEAN), (&other, theirs)] {
        gate(&["asm", "--no-such-flag", "--evidence", path]).expect_exit(2);
        assert_eq!(std::fs::read_to_string(path).unwrap(), text);
    }
    // They can name one file twice, also as an input.
    let good = ["asm", "--policy", &policy, "--target", X86, &inline, &clean];
    gate(&good).expect_exit(0);
    for refused in [
        &["compare", path, "--evidence", path][..],
        &["compare", "--typo", "--", "--evidence", path],
        &["asm", "--typo", "--policy", path, "--evidence", path],
    ] {
        gate(refused).expect_exit(2);
        stored("pass");
    }
    // This header is not at the start, so the file is no receipt.
    let header = "  \"schema\": \"thulite-evidence-v1\",\n  \"tool\": \"toolmark\"\n";
    let text = format!("/*\n{{\n{header}*/\n{CLEAN}");
    let source = write(&dir, "header.s", &text);
    gate(&["asm", "--no-such-flag", "--evidence", &source]).expect_exit(2);
    assert_eq!(std::fs::read_to_string(&source).unwrap(), text);
}

#[test]
fn a_switch_with_a_value_is_refused() {
    let dir = scratch("cli-switch");
    let policy = write(&dir, "toolmark.toml", POLICY);
    let clean = write(&dir, "clean.s", CLEAN);
    for switch in [
        "--explain-wipe",
        "--json",
        "--allow-stripped",
        "--all",
        "--help",
        "--",
    ] {
        let set = format!("{switch}=false");
        gate(&["asm", "--policy", &policy, "--target", X86, &set, &clean])
            .expect_exit(2)
            .expect_text(&format!("`{switch}` takes no value"));
    }
}

/// Writing an output must not cost the user the file that was inspected, or another output.
#[test]
fn an_output_never_replaces_an_input_or_another_output() {
    let dir = scratch("cli-overwrite");
    write(&dir, "toolmark.toml", POLICY);
    write(&dir, "a.s", CLEAN);
    std::fs::create_dir(dir.join("sub")).unwrap();
    // A second name of the same file.
    std::fs::hard_link(dir.join("a.s"), dir.join("b.s")).unwrap();
    let gate = |line: &str| {
        let output = Command::new(env!("CARGO_BIN_EXE_toolmark"))
            .args(line.split(' '))
            .current_dir(&dir)
            .output()
            .unwrap();
        let err = String::from_utf8(output.stderr).unwrap();
        (output.status.code(), output.stdout.len(), err)
    };
    let asm = format!("asm --target {X86} a.s");
    let (code, _, err) = gate(&format!("{asm} --json --report old.json"));
    assert_eq!(code, Some(0), "{err}");
    let files = || {
        let mut all: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| path.is_file())
            .map(|path| (std::fs::read_to_string(&path).unwrap(), path))
            .collect();
        all.sort();
        all
    };
    let before = files();
    for line in [
        "--report a.s",
        "--html b.s",
        "--evidence sub/../a.s",
        "--html toolmark.toml",
        "--html new --report new",
        "--evidence new --html ./sub/../new",
        // The path was left out.
        "--html",
        "--html --evidence new",
        "--html=",
        "--report -",
        "--evidence --",
    ] {
        let (code, printed, err) = gate(&format!("{asm} {line}"));
        assert_eq!((code, printed), (Some(2), 0), "{line}: {err}");
        assert!(err.contains("Nothing was inspected"), "{line}: {err}");
        assert_eq!(files(), before, "{line}");
    }
    for line in [
        "compare old.json old.json --report old.json",
        "linked --objdump b.s toolmark.toml --report a.s",
    ] {
        let (code, _, err) = gate(line);
        assert_eq!(code, Some(2), "{line}: {err}");
        assert!(err.contains("is an input file"), "{line}: {err}");
        assert_eq!(files(), before, "{line}");
    }
    // A device is no file that could be lost.
    #[cfg(unix)]
    {
        let (code, _, err) = gate(&format!("{asm} --html /dev/null --report /dev/null"));
        assert_eq!(code, Some(0), "{err}");
    }
}

/// A folder can hold a file whose name is not UTF-8, and `*.s` passes it on.
#[cfg(unix)]
#[test]
fn an_argument_that_is_not_utf8_is_an_inspection_error() {
    use std::os::unix::ffi::OsStrExt as _;
    let dir = scratch("cli-not-utf8");
    let evidence = dir.join("evidence.json");
    let policy = write(&dir, "toolmark.toml", POLICY);
    let clean = write(&dir, "clean.s", CLEAN);
    let inline = format!("--evidence={}", evidence.display());
    gate(&["asm", "--policy", &policy, "--target", X86, &inline, &clean]).expect_exit(0);
    for bin in [
        env!("CARGO_BIN_EXE_toolmark"),
        env!("CARGO_BIN_EXE_cargo-toolmark"),
    ] {
        let out = Command::new(bin)
            .args(["asm", "--evidence", evidence.to_str().unwrap()])
            .arg(std::ffi::OsStr::from_bytes(b"caf\xe9.s"))
            .output()
            .unwrap();
        let err = String::from_utf8(out.stderr).unwrap();
        assert_eq!(out.status.code(), Some(2), "{err}");
        assert!(
            err.contains("argument `caf\u{fffd}.s` is not valid UTF-8"),
            "{err}"
        );
        let text = std::fs::read_to_string(&evidence).unwrap();
        assert!(text.contains("\"outcome\": \"unknown\""), "{text}");
    }
}

/// An answer that cannot be stored must not pass, and `| head` must not change the verdict.
#[cfg(target_os = "linux")]
#[test]
fn a_failed_write_is_an_error_and_an_early_reader_is_not() {
    let dir = scratch("cli-writes");
    let policy = write(&dir, "toolmark.toml", POLICY);
    let clean = write(&dir, "clean.s", CLEAN);
    let divides = write(&dir, "divides.s", DIVIDES);
    let evidence = dir.join("evidence.json");
    let asm = |input: &str| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_toolmark"));
        command
            .args(["asm", "--policy", &policy, "--target", X86, "--evidence"])
            .arg(&evidence)
            .arg(input);
        command
    };
    let plain = |arg: &str| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_toolmark"));
        command.arg(arg);
        command
    };
    let full = || {
        std::fs::File::options()
            .write(true)
            .open("/dev/full")
            .unwrap()
    };
    for (mut command, verdict) in [
        (plain("--help"), 0),
        (plain("--version"), 0),
        (plain("demo"), 0),
        (asm(&clean), 0),
        (asm(&divides), 1),
    ] {
        let out = command.stdout(full()).output().unwrap();
        let err = String::from_utf8(out.stderr).unwrap();
        assert_eq!(out.status.code(), Some(2), "{command:?}: {err}");
        assert!(
            err.contains("INSPECTION ERROR: cannot write to stdout: "),
            "{command:?}: {err}"
        );
        if let Ok(stored) = std::fs::read_to_string(&evidence) {
            assert!(stored.contains(r#""outcome": "unknown""#), "{stored}");
        }
        let status = command.stderr(full()).status().unwrap();
        assert_eq!(status.code(), Some(2), "{command:?}");

        let (reader, writer) = std::io::pipe().unwrap();
        drop(reader);
        let out = command
            .stdout(writer)
            .stderr(std::process::Stdio::piped())
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(verdict), "{command:?}");
        let err = String::from_utf8(out.stderr).unwrap();
        assert!(!err.contains("INSPECTION ERROR"), "{command:?}: {err}");
    }
    assert!(evidence.exists());
}

#[test]
fn asm_mode_three_exits() {
    let dir = scratch("cli-asm");
    let policy = write(&dir, "toolmark.toml", POLICY);
    let clean = write(&dir, "clean.s", CLEAN);
    let divides = write(&dir, "divides.s", DIVIDES);
    let empty = write(&dir, "empty.s", "\t.text\n");

    let pass = gate(&["asm", "--policy", &policy, "--target", X86, &clean]);
    pass.expect_exit(0)
        .expect_text("mode: asm")
        .expect_text("claim: pre-LTO")
        .expect_text("input sha256: ")
        .expect_text("policy sha256: ")
        .expect_text("PASS: every rule held on 1 symbol of")
        .expect_text("This is a pre-LTO claim only.");

    let fail = gate(&["asm", "--policy", &policy, "--target", X86, &divides]);
    fail.expect_exit(1)
        .expect_text("RULE FAILURE: select: forbid_division: `divq %rsi` at ")
        .expect_text("divides.s:6: integer division instruction");

    // The symbol the policy names is not in the file: not checked, exit 2.
    let missing = gate(&["asm", "--policy", &policy, "--target", X86, &empty]);
    missing
        .expect_exit(2)
        .expect_text("select: not present in assembly, not checked")
        .expect_no_text("PASS");

    // The same name in two files is ambiguous: exit 2.
    let twice = gate(&[
        "asm", "--policy", &policy, "--target", X86, &clean, &divides,
    ]);
    twice.expect_exit(2).expect_text("select: ambiguous");
}

#[test]
fn a_report_file_is_written() {
    let dir = scratch("cli-report");
    let policy = write(&dir, "toolmark.toml", POLICY);
    let clean = write(&dir, "clean.s", CLEAN);
    let report = dir.join("report.txt");
    let run = gate(&[
        "asm",
        "--policy",
        &policy,
        "--target",
        X86,
        "--report",
        report.to_str().unwrap(),
        &clean,
    ]);
    run.expect_exit(0);
    assert_eq!(std::fs::read_to_string(&report).unwrap(), run.stdout);
}

#[test]
fn the_digests_are_the_files_sha256() {
    let dir = scratch("cli-digest");
    let policy = write(
        &dir,
        "toolmark.toml",
        "version = 1\n[[symbol]]\nname = 'abc'\nno_branches = true\n",
    );
    // The whole file is the three bytes "abc", whose digest is a published test vector.
    let input = write(&dir, "abc.s", "abc");
    let run = gate(&["asm", "--policy", &policy, "--target", X86, &input]);
    run.expect_exit(2).expect_text(
        "input sha256: ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
    );
}

#[test]
fn usage_errors_exit_two() {
    for args in [
        &[][..],
        &["frobnicate"],
        &["asm"],
        &["asm", "x.s"],
        &["linked"],
        &["linked", "a", "b"],
        &["linked", "--no-such-flag", "a"],
    ] {
        gate(args)
            .expect_exit(2)
            .expect_text("INSPECTION ERROR")
            .expect_no_text("PASS");
    }
}

#[test]
fn unreadable_and_malformed_inputs_exit_two() {
    let dir = scratch("cli-malformed");
    let good = write(&dir, "toolmark.toml", POLICY);
    let clean = write(&dir, "clean.s", CLEAN);
    let nowhere = dir.join("nowhere").to_str().unwrap().to_owned();

    gate(&["asm", "--policy", &nowhere, "--target", X86, &clean])
        .expect_exit(2)
        .expect_text("cannot read the policy");
    gate(&["asm", "--policy", &good, "--target", X86, &nowhere])
        .expect_exit(2)
        .expect_text("cannot read the assembly file");
    gate(&[
        "asm",
        "--policy",
        &good,
        "--target",
        "riscv32gc-unknown-linux-gnu",
        &clean,
    ])
    .expect_exit(2)
    .expect_text("unsupported target");
    gate(&["linked", "--policy", &good, &nowhere])
        .expect_exit(2)
        .expect_text("cannot read the artifact");

    for (name, text, needle) in [
        ("empty.toml", "", "missing `version"),
        (
            "syntax.toml",
            "version = 1\n[[symbol]\nname = 'a'\n",
            "malformed table header",
        ),
        (
            "unknown.toml",
            "version = 1\n[[symbol]]\nname = 'select'\nno_branchs = true\n",
            "unknown key `no_branchs`",
        ),
        (
            "norule.toml",
            "version = 1\n[[symbol]]\nname = 'select'\n",
            "turns no rule on",
        ),
        ("nothing.toml", "version = 1\n", "would check nothing"),
        (
            "future.toml",
            "version = 9\n[[symbol]]\nname = 'select'\nno_branches = true\n",
            "unsupported policy version",
        ),
    ] {
        let policy = write(&dir, name, text);
        gate(&["asm", "--policy", &policy, "--target", X86, &clean])
            .expect_exit(2)
            .expect_text("malformed policy")
            .expect_text(needle)
            .expect_no_text("PASS");
    }
}

#[test]
fn scoped_entries_and_empty_runs() {
    let dir = scratch("cli-scope");
    let clean = write(&dir, "clean.s", CLEAN);
    let scoped = write(
        &dir,
        "scoped.toml",
        "version = 1\n[[symbol]]\nname = 'select'\nmode = 'asm'\nno_branches = true\n\
         [[symbol]]\nname = 'select'\nmode = 'linked'\nforbid_division = true\n\
         [[symbol]]\nname = 'other'\narch = 'aarch64'\nno_branches = true\n",
    );
    gate(&["asm", "--policy", &scoped, "--target", X86, &clean])
        .expect_exit(0)
        .expect_text("policy entries outside this run (2):")
        .expect_text("`select` (policy line 6, mode = \"linked\")")
        .expect_text("`other` (policy line 10, arch = \"aarch64\")");

    // Every entry belongs to the other mode: nothing to check is not a pass.
    let linked_only = write(
        &dir,
        "linked-only.toml",
        "version = 1\n[[symbol]]\nname = 'select'\nmode = 'linked'\nno_branches = true\n",
    );
    gate(&["asm", "--policy", &linked_only, "--target", X86, &clean])
        .expect_exit(2)
        .expect_text("no policy entry applies to this run");

    // Every symbol was allowed to be absent, and every one is: still not a pass.
    let all_absent = write(
        &dir,
        "absent.toml",
        "version = 1\n[[symbol]]\nname = 'gone'\nno_branches = true\nallow_inlined = true\n",
    );
    gate(&["asm", "--policy", &all_absent, "--target", X86, &clean])
        .expect_exit(2)
        .expect_text(
            "gone: not present in assembly, not checked (inlined or removed; allow_inlined = true",
        )
        .expect_text("no symbol was checked");
}

#[test]
fn data_inside_a_function_is_an_inspection_error() {
    let dir = scratch("cli-data");
    let policy = write(&dir, "toolmark.toml", POLICY);
    let text = "\t.text\n\t.type\tselect,@function\nselect:\n\tmovq\t%rdi, %rax\n\t.byte\t0x48, 0xf7, 0xf6\n\tretq\n\t.size\tselect, .-select\n";
    let hidden = write(&dir, "hidden.s", text);
    gate(&["asm", "--policy", &policy, "--target", X86, &hidden])
        .expect_exit(2)
        .expect_text("`.byte` puts bytes in the function that are not decoded as instructions");
}

#[test]
fn intel_syntax_assembly_is_refused() {
    let dir = scratch("cli-intel");
    let policy = write(&dir, "toolmark.toml", POLICY);
    let text = "\t.intel_syntax noprefix\n\t.text\nselect:\n\tmov\trax, rdi\n\tret\n";
    let intel = write(&dir, "intel.s", text);
    gate(&["asm", "--policy", &policy, "--target", X86, &intel])
        .expect_exit(2)
        .expect_text("x86-64 assembly is read in AT&T syntax only")
        .expect_no_text("PASS");
}

#[cfg(unix)]
#[test]
fn a_missing_or_failing_disassembler_exits_two() {
    use support::script;
    let dir = scratch("cli-objdump");
    let policy = write(&dir, "toolmark.toml", POLICY);
    let artifact = write(&dir, "artifact.bin", "not really an object file");
    let nowhere = dir.join("no-objdump").to_str().unwrap().to_owned();

    gate(&[
        "linked",
        "--policy",
        &policy,
        "--target",
        X86,
        "--objdump",
        &nowhere,
        &artifact,
    ])
    .expect_exit(2)
    .expect_text("does not exist");
    gate_with(
        &["linked", "--policy", &policy, "--target", X86, &artifact],
        &[("TOOLMARK_OBJDUMP", &nowhere)],
    )
    .expect_exit(2)
    .expect_text("TOOLMARK_OBJDUMP does not exist");

    let failing = script(&dir, "failing.sh", "echo 'boom: cannot open' >&2\nexit 3");
    gate(&[
        "linked",
        "--policy",
        &policy,
        "--target",
        X86,
        "--objdump",
        &failing,
        &artifact,
    ])
    .expect_exit(2)
    .expect_text("the disassembler failed")
    .expect_text("boom");

    // It exits 0 but warns: the listing may be incomplete, so no pass.
    let warning = script(
        &dir,
        "warning.sh",
        "case \"$1\" in --version) echo 'fake version 1';; *) echo 'warning: section truncated' >&2;; esac",
    );
    gate(&[
        "linked",
        "--policy",
        &policy,
        "--target",
        X86,
        "--objdump",
        &warning,
        &artifact,
    ])
    .expect_exit(2)
    .expect_text("the disassembler reported a problem")
    .expect_text("section truncated");

    // It prints nothing at all.
    let silent = script(
        &dir,
        "silent.sh",
        "case \"$1\" in --version) echo 'fake version 1';; esac",
    );
    gate(&[
        "linked",
        "--policy",
        &policy,
        "--target",
        X86,
        "--objdump",
        &silent,
        &artifact,
    ])
    .expect_exit(2)
    .expect_text("no `file format` line");

    // A real file that is not an object file, given to the real disassembler.
    let real = gate(&["linked", "--policy", &policy, "--target", X86, &artifact]);
    real.expect_exit(2).expect_no_text("PASS");
}
