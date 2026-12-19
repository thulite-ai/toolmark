//! Byte floors on captured compiler output, x86-64 and AArch64, both modes.
//!
//! `tests/captures/floors/` holds what `rustc --emit=asm` and `llvm-objdump`
//! printed for the probes in `fixtures/pq/src/floors.rs`, built alone with
//! Rust 1.100.1 (`scripts/regen-floor-captures.sh` makes them again). The
//! linked-mode runs use the stand-in for `llvm-objdump` that prints the
//! captured listings, so everything after the disassembler is the code a
//! real run uses.
#![cfg(unix)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test helper fails its test by panicking"
)]

mod support;

use support::{Run, gate, gate_with, scratch, write};

const TARGETS: [&str; 2] = ["x86_64-unknown-linux-gnu", "aarch64-unknown-none-softfloat"];

fn capture(target: &str, suffix: &str) -> String {
    format!("tests/captures/floors/{target}.{suffix}")
}

fn linked(target: &str, policy: &str) -> Run {
    gate_with(
        &[
            "linked",
            "--policy",
            policy,
            "--target",
            target,
            "--objdump",
            "tests/support/replay-objdump.sh",
            &capture(target, "syms.txt"),
        ],
        &[(
            "TOOLMARK_REPLAY",
            &format!("tests/captures/floors/{target}"),
        )],
    )
}

fn asm(target: &str, policy: &str) -> Run {
    gate(&[
        "asm",
        "--policy",
        policy,
        "--target",
        target,
        &capture(target, "s"),
    ])
}

fn both(target: &str, policy: &str) -> [Run; 2] {
    [asm(target, policy), linked(target, policy)]
}

#[test]
fn floors_that_hold() {
    for target in TARGETS {
        for run in both(target, "tests/policies/floors.toml") {
            run.expect_exit(0)
                .expect_text("checked (")
                .expect_text(", 4 symbols)")
                .expect_text(
                    "min_wipe_bytes: ok: 32 bytes of arg0 proven zero on every path that returns",
                )
                .expect_text(
                    "min_wipe_bytes: ok: 32 bytes of arg1 proven zero on every path that returns",
                )
                .expect_text(
                    "min_wipe_bytes: ok: 32 bytes of stack proven zero on every path that returns",
                )
                .expect_text(
                    "min_wipe_bytes: ok: 4096 bytes of arg0 proven zero on every path that returns",
                );
        }
    }
}

#[test]
fn floors_that_fail() {
    for target in TARGETS {
        for run in both(target, "tests/policies/floor-regressions.toml") {
            run.expect_exit(1)
                .expect_text("RULE FAILURE: floor_stack_wipe: min_wipe_bytes")
                .expect_text("RULE FAILURE: floor_second_arg_wipe: min_wipe_bytes")
                .expect_text(
                    "0 bytes of arg0 proven zero on every path that returns, below the floor of 32",
                )
                .expect_text("RULE FAILURE: floor_overlap_wipe: min_wipe_bytes")
                .expect_text(
                    "16 bytes of arg0 proven zero on every path that returns, below the floor of 32",
                )
                .expect_text("RULE FAILURE: floor_overwrite_wipe: min_wipe_bytes")
                .expect_text(
                    "24 bytes of arg0 proven zero on every path that returns, below the floor of 32",
                )
                .expect_text("RULE FAILURE: floor_repointed_stack: min_wipe_bytes")
                .expect_text(
                    "0 bytes of any proven zero on every path that returns, below the floor of 32",
                )
                .expect_text(
                    "stack pointer repointed: stack positions and counted stack bytes are no longer tracked",
                )
                .expect_text("RULE FAILURE: floor_page_short: min_wipe_bytes")
                .expect_text(
                    "2048 bytes of arg0 proven zero on every path that returns, below the floor of 4096",
                )
                // The stack copy holds four zero stores, so the operation
                // count alone passes.
                .expect_no_text("RULE FAILURE: floor_stack_wipe: require_wipe")
                .expect_no_text("RULE FAILURE: floor_overlap_wipe: require_wipe");
        }
    }
}

/// The 0.1.0 fixture wipes a stack copy; its operation floor of 4 passes on
/// the AArch64 captures, and a byte floor tells the copy from the caller's
/// buffer.
#[test]
fn the_released_stack_wipe_fixture() {
    let dir = scratch("floor-captures-mix");
    let policy = |target: &str| {
        write(
            &dir,
            &format!("{target}.toml"),
            &format!(
                "version = 1\n[[symbol]]\nname = 'fixture_mix_and_wipe'\nrequire_wipe = true\nmin_wipe_ops = 4\nmin_wipe_bytes = 32\nwipe_target = '{target}'\n"
            ),
        )
    };
    let stack = policy("stack");
    let arg0 = policy("arg0");
    for (dir, target) in [
        ("aarch64-elf", "aarch64-unknown-none-softfloat"),
        ("aarch64-macho", "aarch64-apple-darwin"),
    ] {
        let run = |policy: &str| {
            gate_with(
                &[
                    "linked",
                    "--policy",
                    policy,
                    "--target",
                    target,
                    "--objdump",
                    "tests/support/replay-objdump.sh",
                    &format!("tests/captures/{dir}/clean.syms.txt"),
                ],
                &[("TOOLMARK_REPLAY", &format!("tests/captures/{dir}/clean"))],
            )
        };
        run(&stack)
            .expect_exit(0)
            .expect_text("min_wipe_bytes: ok: 32 bytes of stack");
        run(&arg0)
            .expect_exit(1)
            .expect_text("require_wipe: ok: 4 zeroing stores")
            .expect_text("RULE FAILURE: fixture_mix_and_wipe: min_wipe_bytes");
    }
}
