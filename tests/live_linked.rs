//! Live runs: build the consumer fixtures with fat LTO, disassemble the
//! linked executables with the toolchain's own `llvm-objdump`, and check the
//! three exits.
//!
//! These tests need `llvm-objdump` (`rustup component add llvm-tools`) and
//! build `fixtures/` offline. They run on x86-64 Linux, the one host this
//! release was verified on. AArch64 and Mach-O are covered from captured
//! tool output in `aarch64_captures.rs`.
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test helper fails its test by panicking"
)]

mod support;

use std::path::PathBuf;
use std::sync::OnceLock;

use support::{Run, cargo, gate, must_succeed, scratch, write};

const HINT: &str =
    "The live tests build fixtures/ with `cargo build --release --offline --locked`.";

/// Builds every consumer once and returns the directory of the executables.
fn fixtures() -> &'static PathBuf {
    static BUILT: OnceLock<PathBuf> = OnceLock::new();
    BUILT.get_or_init(|| {
        let target_dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("fixtures");
        must_succeed(
            cargo(&target_dir).args([
                "build",
                "--release",
                "--manifest-path",
                "fixtures/Cargo.toml",
            ]),
            "building the fixtures",
            HINT,
        );
        target_dir.join("release")
    })
}

fn linked(consumer: &str, policy: &str) -> Run {
    let artifact = fixtures().join(format!("consumer-{consumer}"));
    gate(&["linked", "--policy", policy, artifact.to_str().unwrap()])
}

#[test]
fn the_fixtures_are_built_with_fat_lto() {
    let manifest = std::fs::read_to_string(support::repo().join("fixtures/Cargo.toml")).unwrap();
    assert!(manifest.contains("lto = \"fat\""));
    assert!(manifest.contains("opt-level = 3"));
    // The executables run, so the boundary symbols were really linked in.
    for consumer in [
        "clean",
        "leaky-div",
        "secret-branch",
        "elided-wipe",
        "inlined",
    ] {
        let output = std::process::Command::new(fixtures().join(format!("consumer-{consumer}")))
            .output()
            .unwrap();
        assert!(output.status.success(), "consumer-{consumer} did not run");
    }
}

#[test]
fn clean_consumer_passes() {
    let run = linked("clean", "fixtures/toolmark.toml");
    run.expect_exit(0)
        .expect_text("mode: linked")
        .expect_text("claim: linked: this run read the disassembly of the final linked artifact")
        .expect_text("target: x86_64-unknown-linux-gnu (x86_64)")
        .expect_text("target source: the host of rustc")
        .expect_text("file format: elf64-x86-64")
        .expect_text("disassembler: ")
        .expect_text("input sha256: ")
        .expect_text("policy sha256: ")
        .expect_text("checked (linked claims, 7 symbols):")
        .expect_text("size from the symbol table) in .text")
        // The volatile wipe survives as four immediate stores, each listed.
        .expect_text("require_wipe: ok: 4 zeroing stores and 0 wipe calls observed; the floor is 4")
        .expect_text(": movq $0x0, ")
        // The page wipe is a call to memset through a table slot, named
        // whichever linker laid the table out.
        .expect_text("-> memset (memset with a zero fill value)")
        // The helper keeps a mangled symbol and is checked under its Rust path.
        .expect_text("symbol ct_prims::wipe_limbs")
        .expect_text("-> ct_prims::wipe_limbs (listed in wipe_calls)")
        .expect_text("PASS: every rule held on 7 symbols of the linked input. This is a linked-artifact claim only.")
        .expect_text("(exit 0)");

    // The digest in the report is the digest of the file that was inspected.
    let artifact = fixtures().join("consumer-clean");
    let digest = toolmark::sha256::hex_digest(&std::fs::read(artifact).unwrap());
    run.expect_text(&format!("input sha256: {digest}"));
}

#[test]
fn stating_the_target_gives_the_same_result() {
    let artifact = fixtures().join("consumer-clean");
    gate(&[
        "linked",
        "--policy",
        "fixtures/toolmark.toml",
        "--target",
        "x86_64-unknown-linux-gnu",
        artifact.to_str().unwrap(),
    ])
    .expect_exit(0)
    .expect_text("target source: given with --target");
    // A target that does not match the file is refused.
    gate(&[
        "linked",
        "--policy",
        "fixtures/toolmark.toml",
        "--target",
        "aarch64-unknown-linux-gnu",
        artifact.to_str().unwrap(),
    ])
    .expect_exit(2)
    .expect_text("the artifact is elf64-x86-64 but the target");
}

#[test]
fn leaky_division_is_a_rule_failure() {
    let run = linked("leaky-div", "fixtures/toolmark.toml");
    run.expect_exit(1)
        .expect_text("RULE FAILURE: fixture_reduce: forbid_division: `div")
        .expect_text(": integer division instruction")
        .expect_text("forbid_division: FAILED")
        .expect_text("(exit 1)")
        .expect_no_text("PASS");
    // Each failure names the instruction and its address.
    let failure = run
        .stdout
        .lines()
        .find(|line| line.contains("RULE FAILURE: fixture_reduce: forbid_division"))
        .unwrap();
    assert!(failure.contains("` at 0x"), "{failure}");
    // Nothing else regressed in this consumer.
    assert!(
        run.stdout
            .lines()
            .filter(|line| line.trim_start().starts_with("RULE FAILURE:"))
            .all(|line| line.contains("fixture_reduce")),
        "{}",
        run.stdout
    );
}

#[test]
fn secret_dependent_branch_is_a_rule_failure() {
    let run = linked("secret-branch", "fixtures/toolmark.toml");
    run.expect_exit(1)
        .expect_text("RULE FAILURE: fixture_ct_select: no_branches: `j")
        .expect_text(": conditional branch")
        .expect_text("rule failures (1):");
    let failure = run
        .stdout
        .lines()
        .find(|line| line.contains("RULE FAILURE: fixture_ct_select"))
        .unwrap();
    assert!(failure.contains("` at 0x"), "{failure}");
}

#[test]
fn elided_wipe_is_a_rule_failure() {
    linked("elided-wipe", "fixtures/toolmark.toml")
        .expect_exit(1)
        .expect_text("RULE FAILURE: fixture_mix_and_wipe: require_wipe:")
        .expect_text(" at 0x")
        .expect_text("0 zeroing stores and 0 wipe calls observed, below the floor of 4")
        .expect_text("rule failures (1):");
}

#[test]
fn inlined_symbol_is_an_inspection_error_unless_allowed() {
    linked("inlined", "fixtures/toolmark.toml")
        .expect_exit(2)
        .expect_text(
            "INSPECTION ERROR: fixture_ct_select: not present in linked artifact, not checked",
        )
        .expect_text("(exit 2)")
        .expect_no_text("PASS");
    linked("inlined", "fixtures/toolmark.allow-inlined.toml")
        .expect_exit(0)
        .expect_text("not checked (1):")
        .expect_text("fixture_ct_select: not present in linked artifact, not checked (inlined or removed; allow_inlined = true")
        .expect_text("PASS: every rule held on 6 symbols");
}

#[test]
fn prefix_entries_cover_every_boundary_symbol() {
    let dir = scratch("live-prefix");
    let policy = write(
        &dir,
        "toolmark.toml",
        "version = 1\n[[symbol]]\nprefix = 'fixture_'\nforbid_division = true\n",
    );
    linked("clean", &policy)
        .expect_exit(0)
        .expect_text("checked (linked claims, 6 symbols):");
    linked("leaky-div", &policy)
        .expect_exit(1)
        .expect_text("RULE FAILURE: fixture_reduce: forbid_division");
}

#[test]
fn a_stripped_executable_is_never_a_pass() {
    let sysroot =
        std::process::Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
            .args(["--print", "sysroot"])
            .output()
            .unwrap();
    let sysroot = PathBuf::from(String::from_utf8_lossy(&sysroot.stdout).trim());
    let strip = std::fs::read_dir(sysroot.join("lib/rustlib"))
        .unwrap()
        .filter_map(Result::ok)
        .map(|entry| entry.path().join("bin/llvm-strip"))
        .find(|path| path.is_file())
        .expect("llvm-strip comes with llvm-tools");
    let dir = scratch("live-stripped");
    let stripped = dir.join("consumer-clean-stripped");
    let status = std::process::Command::new(strip)
        .arg("--strip-all")
        .arg("-o")
        .arg(&stripped)
        .arg(fixtures().join("consumer-clean"))
        .status()
        .unwrap();
    assert!(status.success());
    for policy in [
        "fixtures/toolmark.toml",
        "fixtures/toolmark.allow-inlined.toml",
    ] {
        gate(&["linked", "--policy", policy, stripped.to_str().unwrap()])
            .expect_exit(2)
            .expect_no_text("PASS");
    }
    let ban = [
        "linked",
        "--forbid-symbol",
        "no_such_symbol",
        stripped.to_str().unwrap(),
    ];
    gate(&ban)
        .expect_exit(2)
        .expect_text("ELF .symtab is absent (stripped)")
        .expect_no_text("PASS");
    gate(&[&ban[..], &["--allow-stripped"]].concat()).expect_exit(0);
}

/// Emits the pre-LTO assembly of one fixture crate and returns the file.
fn emit_asm(package: &str, dir: &std::path::Path) -> String {
    let file = dir.join(format!("{package}.s"));
    // A build directory of its own, made new with `dir`: Cargo runs the
    // compiler (and so writes the file) only for a crate it has to rebuild.
    let target_dir = dir.join("target");
    must_succeed(
        cargo(&target_dir)
            .args([
                "rustc",
                "--release",
                "--manifest-path",
                "fixtures/Cargo.toml",
                "-p",
                package,
                "--lib",
                "--",
            ])
            .arg("-C")
            .arg("codegen-units=1")
            .arg(format!("--emit=asm={}", file.display())),
        "emitting assembly for a fixture",
        HINT,
    );
    file.to_str().unwrap().to_owned()
}

#[test]
fn emitted_assembly_is_checked_before_lto() {
    let dir = scratch("live-asm");
    let prims = emit_asm("ct-prims", &dir);
    let clean = emit_asm("consumer-clean", &dir);
    let leaky = emit_asm("consumer-leaky-div", &dir);
    let asm = |files: &[&str]| {
        let mut args = vec![
            "asm",
            "--policy",
            "fixtures/toolmark.toml",
            "--target",
            "x86_64-unknown-linux-gnu",
        ];
        args.extend_from_slice(files);
        gate(&args)
    };
    asm(&[&clean, &prims])
        .expect_exit(0)
        .expect_text("mode: asm")
        .expect_text("claim: pre-LTO")
        .expect_text("checked (asm claims, 7 symbols):")
        .expect_text(
            "PASS: every rule held on 7 symbols of the asm input. This is a pre-LTO claim only.",
        );
    asm(&[&leaky, &prims])
        .expect_exit(1)
        .expect_text("RULE FAILURE: fixture_reduce: forbid_division: `div")
        .expect_text("consumer-leaky-div.s:");
    // Without the library crate's file its symbol is not there to check.
    asm(&[&clean])
        .expect_exit(1)
        .expect_text("RULE FAILURE: fixture_wipe_via_helper: require_wipe")
        .expect_text("not counted: unverified wipe helper")
        .expect_text(
            "INSPECTION ERROR: ct_prims::wipe_limbs: not present in assembly, not checked",
        );
}
