//! Real post-LTO probes on the Linux x86-64 toolchains in CI.
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
#![allow(clippy::unwrap_used, reason = "a failed fixture build fails the test")]

mod support;

use std::path::PathBuf;
use std::sync::OnceLock;
use support::{Run, cargo, gate, must_succeed};

fn probe(profile: &str, policy: &str) -> Run {
    static PROBE: OnceLock<PathBuf> = OnceLock::new();
    static SMALL: OnceLock<PathBuf> = OnceLock::new();
    let binary = if profile == "small" { &SMALL } else { &PROBE }.get_or_init(|| {
        let target = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("pq");
        must_succeed(
            cargo(&target).args([
                "build",
                "--profile",
                profile,
                "--manifest-path",
                "fixtures/pq/Cargo.toml",
            ]),
            "building the PQ probes",
            "The probes use only the standard library.",
        );
        let path = target.join(profile).join("pq-probes");
        assert!(
            std::process::Command::new(&path)
                .status()
                .unwrap()
                .success()
        );
        path
    });
    gate(&["linked", "--policy", policy, binary.to_str().unwrap()])
}

#[test]
fn clean_probes() {
    probe("release", "fixtures/pq/clean.toml")
        .expect_exit(0)
        .expect_text("checked (linked claims, 7 symbols)")
        .expect_text("slice_ct_eq: ok")
        .expect_text("largest proven zero fill is 200 bytes")
        .expect_text("largest proven zero fill is 224 bytes");
}

#[test]
fn regressions() {
    probe("release", "fixtures/pq/regressions.toml")
        .expect_exit(1)
        .expect_text("RULE FAILURE: pq_mlkem_div: forbid_division")
        .expect_text("RULE FAILURE: pq_mldsa_branch: no_branches")
        .expect_text("RULE FAILURE: pq_keccak_short: min_memset_bytes")
        .expect_text("largest proven zero fill is 100 bytes")
        .expect_text("RULE FAILURE: ct_eq_early_exit: slice_ct_eq")
        .expect_text("RULE FAILURE: hmac_partial_wipe: min_memset_bytes")
        .expect_text("RULE FAILURE: hmac_partial: require_wipe")
        .expect_text("largest proven zero fill is 112 bytes")
        .expect_text("RULE FAILURE: float_div: no_float_div");
}

#[test]
fn array_equality_lowers_to_a_compare_helper() {
    let run = probe("small", "fixtures/pq/array.toml");
    run.expect_exit(1)
        .expect_text("RULE FAILURE: array_equal: forbid_vt_compare");
    assert!(
        run.stdout.contains("bcmp") || run.stdout.contains("memcmp"),
        "{}",
        run.stdout
    );
}

#[test]
fn byte_floors_hold() {
    probe("release", "fixtures/pq/floors.toml")
        .expect_exit(0)
        .expect_text("checked (linked claims, 4 symbols)")
        .expect_text("min_wipe_bytes: ok: 32 bytes of arg0 proven zero on every path that returns")
        .expect_text("min_wipe_bytes: ok: 32 bytes of arg1 proven zero on every path that returns")
        .expect_text("min_wipe_bytes: ok: 32 bytes of stack proven zero on every path that returns")
        .expect_text(
            "min_wipe_bytes: ok: 4096 bytes of arg0 proven zero on every path that returns",
        );
}

#[test]
fn byte_floor_regressions() {
    let run = probe("release", "fixtures/pq/floor-regressions.toml");
    run.expect_exit(1)
        // Six byte floors, and the operation count of the repointed probe,
        // whose pushes the operation count never counted.
        .expect_text("rule failures (7):")
        .expect_text("RULE FAILURE: floor_repointed_stack: require_wipe")
        // The stack copy is wiped: the operation count passes, the byte floor does not.
        .expect_text("require_wipe: ok: 4 zeroing stores and 0 wipe calls observed; the floor is 4")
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
        .expect_text("0 bytes of any proven zero on every path that returns, below the floor of 32")
        .expect_text("stack pointer repointed: stack positions and counted stack bytes are no longer tracked")
        .expect_text("RULE FAILURE: floor_page_short: min_wipe_bytes")
        .expect_text(
            "2048 bytes of arg0 proven zero on every path that returns, below the floor of 4096",
        );
}

#[test]
fn sbox_and_required_zero_ranges_live() {
    probe("release", "fixtures/pq/sbox.toml")
        .expect_exit(0)
        .expect_text("input kind: executable")
        .expect_text("checked (linked claims, 3 symbols)")
        .expect_text("fixed_addresses: ok:")
        .expect_text("required_zero_ranges: ok: all required zero ranges of arg0 proven zero");

    probe("release", "fixtures/pq/sbox-regressions.toml")
        .expect_exit(1)
        .expect_text("RULE FAILURE: sbox_table_lookup: fixed_addresses:")
        .expect_text("RULE FAILURE: sbox_static_lookup: fixed_addresses:")
        .expect_text("RULE FAILURE: range_split_short: required_zero_ranges:")
        .expect_text("missing required zero intervals of arg0: [88, 96)");
}
