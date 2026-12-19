//! AArch64, ELF and Mach-O, from captured tool output.
//!
//! `tests/captures/` holds what `llvm-objdump` and `rustc --emit=asm` really
//! printed for fat-LTO builds of the consumer fixtures for
//! `aarch64-unknown-none-softfloat` (ELF) and `aarch64-apple-darwin`
//! (Mach-O); `scripts/regen-aarch64-captures.sh` makes them again. The
//! linked-mode tests run the real command line, with a stand-in for
//! `llvm-objdump` that prints the captured listings, so everything after the
//! disassembler is the code a real run uses.
#![cfg(unix)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test helper fails its test by panicking"
)]

mod support;

use support::{Run, gate, gate_with, repo, scratch, write};

/// (capture directory, target triple, file format the report must state)
const TARGETS: [(&str, &str, &str); 2] = [
    (
        "aarch64-elf",
        "aarch64-unknown-none-softfloat",
        "elf64-littleaarch64",
    ),
    ("aarch64-macho", "aarch64-apple-darwin", "mach-o arm64"),
];

fn capture(dir: &str, name: &str, suffix: &str) -> String {
    format!("tests/captures/{dir}/{name}.{suffix}")
}

fn linked_with(replay: &str, artifact: &str, target: &str, policy: &str) -> Run {
    gate_with(
        &[
            "linked",
            "--policy",
            policy,
            "--target",
            target,
            "--objdump",
            "tests/support/replay-objdump.sh",
            artifact,
        ],
        &[("TOOLMARK_REPLAY", replay)],
    )
}

fn linked(dir: &str, name: &str, target: &str, policy: &str) -> Run {
    linked_with(
        &format!("tests/captures/{dir}/{name}"),
        &capture(dir, name, "syms.txt"),
        target,
        policy,
    )
}

#[test]
fn clean_consumer_passes() {
    for (dir, target, format) in TARGETS {
        let run = linked(dir, "clean", target, "tests/policies/toolmark.toml");
        run.expect_exit(0)
            .expect_text("mode: linked")
            .expect_text("input kind: replayed_listing")
            .expect_text("claim: replayed-listing: this run read captured disassembler text")
            .expect_text(&format!("target: {target} (aarch64)"))
            .expect_text(&format!("file format: {format}"))
            .expect_text("checked (linked claims, 7 symbols):")
            .expect_text("PASS: every rule held on 7 symbol(s) of the linked input. This is a replayed-listing claim only.")
            // The volatile wipe: four stores of the zero register, each listed.
            .expect_text("require_wipe: ok: 4 zeroing stores and 0 wipe calls observed; the floor is 4")
            .expect_text(": str xzr, [sp, #0x18]")
            // The mangled Rust helper, resolved by its path and reached by a named call.
            .expect_text("symbol ct_prims::wipe_limbs")
            .expect_text("-> ct_prims::wipe_limbs (listed in wipe_calls)");
        assert_eq!(
            run.stdout.matches("zeroing store at ").count(),
            8,
            "{}",
            run.stdout
        );
    }
    // The page wipe is a call: memset with a zero fill on ELF, bzero on Apple targets.
    linked(
        "aarch64-elf",
        "clean",
        TARGETS[0].1,
        "tests/policies/toolmark.toml",
    )
    .expect_text("-> memset (memset with a zero fill value)");
    linked(
        "aarch64-macho",
        "clean",
        TARGETS[1].1,
        "tests/policies/toolmark.toml",
    )
    .expect_text("-> bzero (bzero writes zeros)")
    // A Mach-O symbol runs to the next symbol; ELF states a size.
    .expect_text("up to the next symbol) in __TEXT,__text");
}

#[test]
fn division_fails_with_symbol_instruction_and_address() {
    for (dir, target, _) in TARGETS {
        let run = linked(dir, "leaky-div", target, "tests/policies/toolmark.toml");
        run.expect_exit(1)
            .expect_text("RULE FAILURE: fixture_reduce: forbid_division: `udiv x8, x0, x1` at 0x")
            .expect_text("RULE FAILURE: fixture_reduce: no_branches: `cbz x1, 0x")
            .expect_text("forbid_division: FAILED")
            .expect_no_text("PASS");
    }
    linked(
        "aarch64-elf",
        "leaky-div",
        TARGETS[0].1,
        "tests/policies/toolmark.toml",
    )
    .expect_text("`udiv x8, x0, x1` at 0x4: integer division instruction");
    linked(
        "aarch64-macho",
        "leaky-div",
        TARGETS[1].1,
        "tests/policies/toolmark.toml",
    )
    .expect_text("`udiv x8, x0, x1` at 0xe0: integer division instruction");
}

#[test]
fn secret_branch_fails() {
    for (dir, target, _) in TARGETS {
        linked(dir, "secret-branch", target, "tests/policies/toolmark.toml")
            .expect_exit(1)
            .expect_text("RULE FAILURE: fixture_ct_select: no_branches: `tbz w3, #0x0, 0x")
            .expect_text(": conditional branch")
            .expect_text("rule failures (1):");
    }
}

#[test]
fn elided_wipe_fails_its_floor() {
    for (dir, target, _) in TARGETS {
        linked(dir, "elided-wipe", target, "tests/policies/toolmark.toml")
            .expect_exit(1)
            .expect_text("RULE FAILURE: fixture_mix_and_wipe: require_wipe:")
            .expect_text("0 zeroing stores and 0 wipe calls observed, below the floor of 4")
            .expect_text("rule failures (1):");
    }
}

#[test]
fn inlined_symbol_is_an_inspection_error_unless_allowed() {
    for (dir, target, _) in TARGETS {
        linked(dir, "inlined", target, "tests/policies/toolmark.toml")
            .expect_exit(2)
            .expect_text(
                "INSPECTION ERROR: fixture_ct_select: not present in linked artifact, not checked",
            )
            .expect_no_text("PASS");
        linked(dir, "inlined", target, "tests/policies/toolmark.allow-inlined.toml")
            .expect_exit(0)
            .expect_text("not checked (1):")
            .expect_text("fixture_ct_select: not present in linked artifact, not checked (inlined or removed; allow_inlined = true")
            .expect_text("PASS: every rule held on 6 symbol(s)");
    }
}

#[test]
fn a_symbol_defined_twice_is_ambiguous() {
    for (dir, target, _) in TARGETS {
        let run = linked(dir, "twice", target, "tests/policies/toolmark.toml");
        run.expect_exit(2)
            .expect_text("fixture_reduce: ambiguous, the name matches 2 different functions in the linked artifact")
            .expect_text("of clean.o")
            .expect_text("of leaky-div.o")
            .expect_no_text("PASS")
            .expect_no_text("RULE FAILURE");
    }
}

#[test]
fn all_matches_checks_each_definition() {
    let dir = scratch("captures-all-matches");
    let policy = write(
        &dir,
        "toolmark.toml",
        "version = 1\n[[symbol]]\nname = 'fixture_reduce'\nforbid_division = true\nall_matches = true\n",
    );
    for (capture_dir, target, _) in TARGETS {
        let run = linked(capture_dir, "twice", target, &policy);
        // One of the two definitions divides.
        run.expect_exit(1)
            .expect_text("checked (linked claims, 2 symbols):")
            .expect_text("rule failures (1):")
            .expect_text("`udiv x8, x0, x1`");
    }
}

#[test]
fn prefix_entries_check_every_match() {
    let dir = scratch("captures-prefix");
    let policy = write(
        &dir,
        "toolmark.toml",
        "version = 1\n[[symbol]]\nprefix = 'fixture_'\nforbid_division = true\n",
    );
    for (capture_dir, target, _) in TARGETS {
        linked(capture_dir, "clean", target, &policy)
            .expect_exit(0)
            .expect_text("checked (linked claims, 6 symbols):");
        linked(capture_dir, "leaky-div", target, &policy)
            .expect_exit(1)
            .expect_text("RULE FAILURE: fixture_reduce: forbid_division");
    }
}

/// Copies a capture into `dir`, with its disassembly changed by `edit`.
fn edited(
    dir: &std::path::Path,
    from: &str,
    edit: impl FnOnce(&str) -> String,
) -> (String, String) {
    let base = repo().join(format!("tests/captures/{from}"));
    let syms = std::fs::read_to_string(base.with_extension("syms.txt")).unwrap();
    let disasm = std::fs::read_to_string(base.with_extension("disasm.txt")).unwrap();
    let artifact = write(dir, "edited.syms.txt", &syms);
    write(dir, "edited.disasm.txt", &edit(&disasm));
    (dir.join("edited").to_str().unwrap().to_owned(), artifact)
}

#[test]
fn a_gap_in_the_listing_is_an_incomplete_decode() {
    for (capture_dir, target, _) in TARGETS {
        let dir = scratch(&format!("captures-gap-{capture_dir}"));
        // Drop the division itself from the regressed listing. A gate that
        // read only what it was shown would now pass.
        let (replay, artifact) = edited(&dir, &format!("{capture_dir}/leaky-div"), |text| {
            let kept: Vec<&str> = text
                .lines()
                .filter(|line| !line.contains("\tudiv\t"))
                .collect();
            assert_eq!(
                kept.len() + 1,
                text.lines().count(),
                "exactly one udiv line"
            );
            kept.join("\n")
        });
        linked_with(&replay, &artifact, target, "tests/policies/toolmark.toml")
            .expect_exit(2)
            .expect_text("fixture_reduce: incomplete decode: nothing was disassembled between")
            .expect_no_text("PASS");
    }
}

#[test]
fn a_listing_that_stops_short_of_the_symbol_size_is_an_incomplete_decode() {
    // ELF states each symbol's size. Drop the last instruction of the
    // regressed function: what is left is contiguous but too short.
    let dir = scratch("captures-short");
    let (replay, artifact) = edited(&dir, "aarch64-elf/leaky-div", |text| {
        let (before, section) = text
            .split_once("Disassembly of section .text.fixture_reduce:")
            .expect("the capture has the section");
        let (body, after) = section
            .split_once("\n\nDisassembly")
            .unwrap_or((section, ""));
        let mut lines: Vec<&str> = body.lines().collect();
        // The last two lines are the final call and its relocation.
        assert!(lines.pop().is_some_and(|line| line.contains("R_AARCH64_")));
        assert!(lines.pop().is_some_and(|line| line.contains("\tbl\t")));
        format!(
            "{before}Disassembly of section .text.fixture_reduce:{}\n\nDisassembly{after}",
            lines.join("\n")
        )
    });
    linked_with(
        &replay,
        &artifact,
        TARGETS[0].1,
        "tests/policies/toolmark.toml",
    )
    .expect_exit(2)
    .expect_text("fixture_reduce: incomplete decode: the instructions end at 0x")
    .expect_text("(size from the symbol table)")
    .expect_no_text("PASS");
}

#[test]
fn a_section_listed_twice_makes_the_range_ambiguous() {
    // Two sections of one object can share a name. Then an address in
    // "that section" names two pieces of code.
    let dir = scratch("captures-twice-listed");
    let (replay, artifact) = edited(&dir, "aarch64-elf/clean", |text| {
        let (_, section) = text
            .split_once("Disassembly of section .text.fixture_reduce:")
            .expect("the capture has the section");
        let body = section
            .split_once("\n\nDisassembly")
            .map_or(section, |(body, _)| body);
        format!("{text}\nDisassembly of section .text.fixture_reduce:{body}\n")
    });
    linked_with(
        &replay,
        &artifact,
        TARGETS[0].1,
        "tests/policies/toolmark.toml",
    )
    .expect_exit(2)
    .expect_text(
        "fixture_reduce: ambiguous symbol range: section .text.fixture_reduce is listed 2 times",
    )
    .expect_no_text("PASS");
}

#[test]
fn undecoded_bytes_are_an_incomplete_decode() {
    for (capture_dir, target, _) in TARGETS {
        let dir = scratch(&format!("captures-unknown-{capture_dir}"));
        let (replay, artifact) = edited(&dir, &format!("{capture_dir}/leaky-div"), |text| {
            text.replace("\tudiv\tx8, x0, x1", "\t<unknown>")
        });
        linked_with(&replay, &artifact, target, "tests/policies/toolmark.toml")
            .expect_exit(2)
            .expect_text("fixture_reduce: 4 byte(s) at 0x")
            .expect_text("are not decoded as an instruction")
            .expect_no_text("PASS");
    }
}

#[test]
fn a_truncated_listing_is_an_unmapped_or_incomplete_range() {
    for (capture_dir, target, _) in TARGETS {
        let dir = scratch(&format!("captures-cut-{capture_dir}"));
        // The listing stops in the middle of the file: later symbols have
        // no instructions at all, the one cut in two ends early.
        let (replay, artifact) = edited(&dir, &format!("{capture_dir}/clean"), |text| {
            let lines: Vec<&str> = text.lines().collect();
            lines[..lines.len() / 2].join("\n")
        });
        linked_with(&replay, &artifact, target, "tests/policies/toolmark.toml")
            .expect_exit(2)
            .expect_text("unmapped symbol range: the disassembly has no instructions at")
            .expect_no_text("PASS");
    }
}

#[test]
fn an_artifact_without_function_symbols_is_never_a_pass() {
    for (capture_dir, target, format) in TARGETS {
        let dir = scratch(&format!("captures-stripped-{capture_dir}"));
        let stripped = format!("\nstripped.o:\tfile format {format}\n\nSYMBOL TABLE:\n");
        let artifact = write(&dir, "stripped.syms.txt", &stripped);
        write(&dir, "stripped.disasm.txt", "");
        let replay = dir.join("stripped").to_str().unwrap().to_owned();
        // Even a policy that allows every symbol to be absent does not pass.
        for policy in [
            "tests/policies/toolmark.toml",
            "tests/policies/toolmark.allow-inlined.toml",
        ] {
            linked_with(&replay, &artifact, target, policy)
                .expect_exit(2)
                .expect_text("the artifact's symbol table names no function (is it stripped?)")
                .expect_no_text("PASS");
        }
    }
}

#[test]
fn the_target_must_match_the_artifact() {
    linked("aarch64-elf", "clean", "x86_64-unknown-linux-gnu", "tests/policies/toolmark.toml")
        .expect_exit(2)
        .expect_text("the artifact is elf64-littleaarch64 but the target `x86_64-unknown-linux-gnu` names ELF x86_64");
    linked(
        "aarch64-elf",
        "clean",
        "aarch64-apple-darwin",
        "tests/policies/toolmark.toml",
    )
    .expect_exit(2)
    .expect_text("names Mach-O aarch64");
    linked(
        "aarch64-macho",
        "clean",
        "aarch64-unknown-linux-gnu",
        "tests/policies/toolmark.toml",
    )
    .expect_exit(2)
    .expect_text("the artifact is mach-o arm64");
}

#[test]
fn barrier_floors_cannot_be_checked_after_linking() {
    let dir = scratch("captures-barriers");
    let policy = write(
        &dir,
        "toolmark.toml",
        "version = 1\n[[symbol]]\nname = 'fixture_mix_and_wipe'\nrequire_wipe = true\nmin_barriers = 1\n",
    );
    linked("aarch64-elf", "clean", TARGETS[0].1, &policy)
        .expect_exit(2)
        .expect_text(
            "`min_barriers` counts inline-assembly markers, which a linked artifact does not keep",
        );
}

/// The assembly the compiler emitted for the same fixtures, before LTO.
fn asm(dir: &str, names: &[&str], target: &str, policy: &str) -> Run {
    let files: Vec<String> = names.iter().map(|name| capture(dir, name, "s")).collect();
    let mut args = vec!["asm", "--policy", policy, "--target", target];
    args.extend(files.iter().map(String::as_str));
    gate(&args)
}

#[test]
fn emitted_assembly_three_exits() {
    for (dir, target, _) in TARGETS {
        asm(
            dir,
            &["clean", "ct-prims"],
            target,
            "tests/policies/toolmark.toml",
        )
        .expect_exit(0)
        .expect_text("mode: asm")
        .expect_text("claim: pre-LTO")
        .expect_text("checked (asm claims, 7 symbols):")
        .expect_text("symbol ct_prims::wipe_limbs")
        .expect_text(
            "PASS: every rule held on 7 symbol(s) of the asm input. This is a pre-LTO claim only.",
        );
        asm(
            dir,
            &["leaky-div", "ct-prims"],
            target,
            "tests/policies/toolmark.toml",
        )
        .expect_exit(1)
        .expect_text(
            "RULE FAILURE: fixture_reduce: forbid_division: `udiv x8, x0, x1` at tests/captures/",
        )
        .expect_text("leaky-div.s:");
        asm(
            dir,
            &["secret-branch", "ct-prims"],
            target,
            "tests/policies/toolmark.toml",
        )
        .expect_exit(1)
        .expect_text("RULE FAILURE: fixture_ct_select: no_branches: `tbz w3, #0, ");
        asm(
            dir,
            &["elided-wipe", "ct-prims"],
            target,
            "tests/policies/toolmark.toml",
        )
        .expect_exit(1)
        .expect_text("fixture_mix_and_wipe: require_wipe:");
        // The library crate's assembly was left out: its symbol is not there.
        asm(dir, &["clean"], target, "tests/policies/toolmark.toml")
            .expect_exit(1)
            .expect_text("RULE FAILURE: fixture_wipe_via_helper: require_wipe")
            .expect_text("not counted: unverified wipe helper")
            .expect_text(
                "INSPECTION ERROR: ct_prims::wipe_limbs: not present in assembly, not checked",
            );
        asm(
            dir,
            &["inlined", "ct-prims"],
            target,
            "tests/policies/toolmark.toml",
        )
        .expect_exit(2)
        .expect_text("fixture_ct_select: not present in assembly, not checked");
        asm(
            dir,
            &["inlined", "ct-prims"],
            target,
            "tests/policies/toolmark.allow-inlined.toml",
        )
        .expect_exit(0)
        .expect_text("not checked (1):");
    }
}

#[test]
fn the_library_reads_the_same_captures() {
    use toolmark::inspect::inspect_linked_text;
    use toolmark::objdump::parse_disassembly;
    use toolmark::policy::Policy;
    use toolmark::report::{Input, Verdict};

    let policy =
        Policy::parse(&std::fs::read(repo().join("tests/policies/toolmark.toml")).unwrap())
            .unwrap();
    for (dir, target, _) in TARGETS {
        for (name, verdict) in [
            ("clean", Verdict::Pass),
            ("leaky-div", Verdict::RuleFailure),
            ("inlined", Verdict::InspectionError),
        ] {
            let read = |suffix: &str| {
                std::fs::read_to_string(repo().join(capture(dir, name, suffix))).unwrap()
            };
            let disasm = read("disasm.txt");
            let report = inspect_linked_text(
                &policy,
                "tests/policies/toolmark.toml",
                target,
                Input {
                    path: format!("{name}.o"),
                    sha256: String::new(),
                },
                Vec::new(),
                &read("syms.txt"),
                "",
                |ranges| parse_disassembly(disasm.as_bytes(), ranges),
            )
            .unwrap();
            assert_eq!(
                report.verdict(),
                verdict,
                "{dir}/{name}\n{}",
                report.render()
            );
        }
    }
}
