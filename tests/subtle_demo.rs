//! The external-crate demo: a fat-LTO consumer of `subtle` 2.6.1, checked in
//! linked mode.
//!
//! `subtle` is a dependency of `examples/subtle-demo` only, pinned by that
//! directory's own lock file, and it is built offline. If it has never been
//! downloaded on this machine, run
//! `cargo fetch --manifest-path examples/subtle-demo/Cargo.toml` once.
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test helper fails its test by panicking"
)]

mod support;

use std::path::PathBuf;

use support::{cargo, gate, must_succeed, repo};

#[test]
fn subtle_consumer_passes_in_linked_mode() {
    let manifest = std::fs::read_to_string(repo().join("examples/subtle-demo/Cargo.toml")).unwrap();
    assert!(manifest.contains("subtle = { version = \"=2.6.1\""));
    assert!(manifest.contains("lto = \"fat\""));

    let target_dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("subtle-demo");
    must_succeed(
        cargo(&target_dir).args([
            "build",
            "--release",
            "--manifest-path",
            "examples/subtle-demo/Cargo.toml",
        ]),
        "building examples/subtle-demo",
        "The demo needs the `subtle` 2.6.1 crate in Cargo's local cache: run `cargo fetch --manifest-path examples/subtle-demo/Cargo.toml` once with network access.",
    );
    let artifact = target_dir.join("release/subtle-demo");
    let run = gate(&[
        "linked",
        "--policy",
        "examples/subtle-demo/toolmark.toml",
        artifact.to_str().unwrap(),
    ]);
    run.expect_exit(0)
        .expect_text("checked (linked claims, 4 symbols):")
        .expect_text("symbol demo_tags_equal")
        .expect_text("symbol demo_select")
        .expect_text("symbol demo_conditional_swap")
        // `subtle`'s own never-inlined barrier, found by its Rust path under
        // whichever mangling scheme the compiler used.
        .expect_text("symbol subtle::black_box")
        .expect_text("PASS: every rule held on 4 symbol(s) of the linked input.");
    assert_eq!(
        run.stdout.matches("no_branches: ok").count(),
        4,
        "{}",
        run.stdout
    );
    assert_eq!(
        run.stdout.matches("forbid_division: ok").count(),
        4,
        "{}",
        run.stdout
    );
}
