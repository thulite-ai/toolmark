//! Comprehensive tests for:
//! 1. `fixed_addresses = true` (x86-64 & AArch64 unit, captured, and live ELF)
//! 2. `--explain-wipe` ASCII byte maps, JSON `wipe_coverage`, `required_zero_ranges`
//! 3. Source `file:line` correlation (`.file`/`.loc` in asm, `--source-lines` in linked)
//! 4. Versioned hardware timing profiles (`arm-dit`, `intel-doit`, `riscv-zkt`) & `toolmark compare`
//! 5. Precise `input_kind` claims, `toolmark demo`, SARIF 2.1.0, and `thulite-evidence-v1`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    reason = "integration tests assert directly on expected outcomes"
)]

mod support;

use support::{gate, gate_with, scratch, write};
use toolmark::inspect::inspect_asm;
use toolmark::json::{self, Value as Json};
use toolmark::policy::{Policy, TimingProfile};
use toolmark::rules::timing;

const X86: &str = "x86_64-unknown-linux-gnu";
const ARM: &str = "aarch64-unknown-none-softfloat";

fn inspect(target: &str, rule_body: &str, asm_body: &str) -> toolmark::report::Report {
    let policy =
        Policy::parse(format!("version = 1\n[[symbol]]\nname = 'f'\n{rule_body}\n").as_bytes())
            .unwrap();
    let asm = format!(".text\n.type f,@function\nf:\n{asm_body}\n.size f, .-f\n");
    inspect_asm(
        &policy,
        "policy.toml",
        target,
        &[("probe.s".to_owned(), asm.into_bytes())],
    )
    .unwrap()
}

#[test]
fn fixed_addresses_x86_and_aarch64_positive_and_negative() {
    // Clean x86-64: arg0/arg1 + const, stack + const, RIP-relative static,
    // %fs stack canary, multi-byte nop, GOT call, lea static + const offset.
    for clean in [
        "movq (%rdi), %rax\nmovq 8(%rdi), %rcx\nmovq %rax, 16(%rsi)\nretq",
        "pushq %rbx\nsubq $32, %rsp\nmovq %rax, 8(%rsp)\nmovq (%rsp), %rbx\naddq $32, %rsp\npopq %rbx\nretq",
        "movq 0x100(%rip), %rax\nmovaps .LCPI0_0(%rip), %xmm0\nleaq TABLE(%rip), %rcx\nmovzbl 4(%rcx), %eax\nretq",
        "movq %fs:0x28, %rax\nnopl 0x0(%rax,%rax)\nnopw %cs:(%rax,%rax)\nretq",
        "xorl %eax, %eax\nmovl $4, %ecx\nrep stosq\nretq",
    ] {
        let r = inspect(X86, "fixed_addresses = true", clean);
        assert!(r.errors.is_empty(), "{clean}: {:?}", r.errors);
        assert!(r.failures.is_empty(), "{clean}: {:?}", r.failures);
    }

    // Leaky/unknown x86-64: secret-indexed S-box, static+index, loaded ptr,
    // loop-stepped ptr, xlat, gather, variable rep stos, repointed rsp.
    for leaky in [
        "movzbl (%rsi,%rax,1), %eax\nretq",
        "leaq SBOX(%rip), %rcx\nmovzbl (%rcx,%rdi,1), %eax\nretq",
        "movzbl SBOX(,%rax,1), %eax\nretq",
        "movq (%rdi), %rax\nmovq (%rax), %rcx\nretq",
        "movl $8, %ecx\n.Lloop:\nmovb (%rdi), %al\nincq %rdi\ndecq %rcx\njne .Lloop\nretq",
        "xlatb\nretq",
        "vpgatherdd %ymm0, (%rdi,%ymm1,4), %ymm2\nretq",
        "xorl %eax, %eax\nrep stosq\nretq",
        "movq %rdi, %rsp\npushq $0\nretq",
        "jmpq *%rax",
    ] {
        let r = inspect(X86, "fixed_addresses = true", leaky);
        assert!(
            r.failures.iter().any(|f| f.rule == "fixed_addresses"),
            "expected fixed_addresses failure for:\n{leaky}\ngot: {:?}",
            r.failures
        );
    }

    // Clean AArch64: arg + imm, stack pre/post index, adrp+lo12, literal load.
    for clean in [
        "ldr x8, [x0]\nldr x9, [x0, #8]\nstr x8, [x1, #16]\nret",
        "stp x29, x30, [sp, #-32]!\nmov x29, sp\nstr x0, [sp, #16]\nldp x29, x30, [sp], #32\nret",
        "adrp x8, CONST_TBL\nadd x8, x8, :lo12:CONST_TBL\nldrb w0, [x8, #4]\nret",
        "adrp x8, .LCPI0_0\nldr q0, [x8, :lo12:.LCPI0_0]\nret",
        "ldr x8, .LCPI0_0\nret",
    ] {
        let r = inspect(ARM, "fixed_addresses = true", clean);
        assert!(r.errors.is_empty(), "{clean}: {:?}", r.errors);
        assert!(r.failures.is_empty(), "{clean}: {:?}", r.failures);
    }

    // Leaky/unknown AArch64: register-indexed S-box, adrp+index, uxtw index,
    // loaded pointer, loop-stepped post-index, indirect branch.
    for leaky in [
        "ldrb w8, [x1, x0]\nret",
        "adrp x8, SBOX\nadd x8, x8, :lo12:SBOX\nldrb w0, [x8, w0, uxtw]\nret",
        "add x8, x1, x0\nldrb w0, [x8]\nret",
        "ldr x8, [x0]\nldr x0, [x8]\nret",
        ".Lloop:\nldrb w8, [x0], #1\nsubs x1, x1, #1\nb.ne .Lloop\nret",
        "br x16",
    ] {
        let r = inspect(ARM, "fixed_addresses = true", leaky);
        assert!(
            r.failures.iter().any(|f| f.rule == "fixed_addresses"),
            "expected fixed_addresses failure for:\n{leaky}\ngot: {:?}",
            r.failures
        );
    }
}

#[cfg(unix)]
#[test]
fn sbox_and_range_captures_both_arches_and_modes() {
    for target in [X86, ARM] {
        let asm_file = format!("tests/captures/sbox/{target}.s");
        let syms_file = format!("tests/captures/sbox/{target}.syms.txt");
        let replay = format!("tests/captures/sbox/{target}");

        // Clean policy passes in both asm and replayed linked modes.
        gate(&[
            "asm",
            "--policy",
            "tests/policies/sbox.toml",
            "--target",
            target,
            "--explain-wipe",
            &asm_file,
        ])
        .expect_exit(0)
        .expect_text("fixed_addresses: ok:")
        .expect_text("required_zero_ranges: ok:")
        .expect_text("[0..32)  ████████████████████████████████")
        .expect_text("[64..96)  ████████████████████████████████");

        gate_with(
            &[
                "linked",
                "--policy",
                "tests/policies/sbox.toml",
                "--target",
                target,
                "--objdump",
                "tests/support/replay-objdump.sh",
                &syms_file,
            ],
            &[("TOOLMARK_REPLAY", &replay)],
        )
        .expect_exit(0)
        .expect_text("input kind: replayed_listing")
        .expect_text("fixed_addresses: ok:")
        .expect_text("required_zero_ranges: ok:");

        // Regressions fail in both asm and replayed linked modes.
        gate(&[
            "asm",
            "--policy",
            "tests/policies/sbox-regressions.toml",
            "--target",
            target,
            "--explain-wipe",
            &asm_file,
        ])
        .expect_exit(1)
        .expect_text("RULE FAILURE: sbox_table_lookup: fixed_addresses:")
        .expect_text("RULE FAILURE: sbox_static_lookup: fixed_addresses:")
        .expect_text("RULE FAILURE: range_split_short: required_zero_ranges:")
        .expect_text("[64..96)  ████████████████████████????????")
        .expect_text("missing: [88, 96)");

        gate_with(
            &[
                "linked",
                "--policy",
                "tests/policies/sbox-regressions.toml",
                "--target",
                target,
                "--objdump",
                "tests/support/replay-objdump.sh",
                &syms_file,
            ],
            &[("TOOLMARK_REPLAY", &replay)],
        )
        .expect_exit(1)
        .expect_text("RULE FAILURE: sbox_table_lookup: fixed_addresses:")
        .expect_text("RULE FAILURE: sbox_static_lookup: fixed_addresses:")
        .expect_text("RULE FAILURE: range_split_short: required_zero_ranges:");
    }
}

#[test]
fn explain_wipe_ascii_map_json_intervals_and_required_ranges() {
    let dir = scratch("explain-wipe");
    let policy = write(
        &dir,
        "policy.toml",
        "version = 1\n\
         [[symbol]]\nname = 'overwrite'\nrequire_wipe = true\nmin_wipe_bytes = 32\nwipe_target = 'arg0'\n\
         [[symbol]]\nname = 'branch_range'\nrequire_wipe = true\nrequired_zero_ranges = ['0..16', '32..48']\nwipe_target = 'arg0'\n",
    );
    let asm = write(
        &dir,
        "wipe.s",
        ".text\n\
         .type overwrite,@function\n\
         overwrite:\n\
         movq $0, (%rdi)\nmovq $0, 8(%rdi)\nmovq $0, 16(%rdi)\nmovq $0, 24(%rdi)\n\
         movq $1, (%rdi)\nretq\n\
         .size overwrite, .-overwrite\n\
         .type branch_range,@function\n\
         branch_range:\n\
         movq $0, (%rdi)\nmovq $0, 8(%rdi)\n\
         testq %rsi, %rsi\nje .Lskip\n\
         movq $0, 32(%rdi)\nmovq $0, 40(%rdi)\n\
         .Lskip:\nretq\n\
         .size branch_range, .-branch_range\n",
    );

    let text_run = gate(&[
        "asm",
        "--policy",
        &policy,
        "--target",
        X86,
        "--explain-wipe",
        &asm,
    ]);
    text_run
        .expect_exit(1)
        .expect_text("[0..32)  ????????████████████████████████")
        .expect_text("proven zero: [8, 32)")
        .expect_text("missing: [0, 8)")
        .expect_text("last clobber:")
        .expect_text("missing required zero intervals of arg0: [32, 48)")
        .expect_text("[0..16)  ████████████████  (16/16 B zero)")
        .expect_text("[32..48)  ????????????????  (0/16 B zero)");

    let json_run = gate(&[
        "asm", "--format", "json", "--policy", &policy, "--target", X86, &asm,
    ]);
    json_run.expect_exit(1);
    let root = json::parse(&json_run.stdout).unwrap();
    let checked = root
        .get("coverage")
        .unwrap()
        .get("checked")
        .unwrap()
        .as_array()
        .unwrap();
    let ov_cov = checked[0]
        .get("rules")
        .unwrap()
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r.get("rule").and_then(Json::as_str) == Some("min_wipe_bytes"))
        .unwrap()
        .get("wipe_coverage")
        .unwrap();
    assert_eq!(ov_cov.get("proven_bytes").and_then(Json::as_u64), Some(24));
    assert_eq!(ov_cov.get("floor_bytes").and_then(Json::as_u64), Some(32));
    assert_eq!(
        ov_cov.get("zero_intervals").unwrap().as_array().unwrap(),
        &[Json::Arr(vec![Json::Uint(8), Json::Uint(32)])]
    );
    assert_eq!(
        ov_cov.get("missing_intervals").unwrap().as_array().unwrap(),
        &[Json::Arr(vec![Json::Uint(0), Json::Uint(8)])]
    );
    assert!(
        ov_cov
            .get("weakest_exit")
            .and_then(Json::as_str)
            .unwrap()
            .contains("retq")
    );
    assert!(
        ov_cov
            .get("last_clobber")
            .and_then(Json::as_str)
            .unwrap()
            .contains("movq $1, (%rdi)")
    );
}

#[test]
fn source_file_line_correlation_asm_human_json_and_sarif() {
    let dir = scratch("source-lines-asm");
    let policy = write(
        &dir,
        "policy.toml",
        "version = 1\n[[symbol]]\nname = 'lookup'\nfixed_addresses = true\n",
    );
    let asm = write(
        &dir,
        "lookup.s",
        "\t.file\t1 \"src/crypto\" \"aes.rs\"\n\
         \t.text\n\
         \t.type\tlookup,@function\n\
         lookup:\n\
         \t.loc\t1 42 9\n\
         \tmovzbl\t(%rsi,%rax,1), %eax\n\
         \tretq\n\
         \t.size\tlookup, .-lookup\n",
    );

    gate(&["asm", "--policy", &policy, "--target", X86, &asm])
        .expect_exit(1)
        .expect_text("(src/crypto/aes.rs:42):");

    let json_out = gate(&["asm", "--json", "--policy", &policy, "--target", X86, &asm]);
    json_out.expect_exit(1);
    let root = json::parse(&json_out.stdout).unwrap();
    let f0 = &root.get("findings").unwrap().as_array().unwrap()[0];
    assert_eq!(
        f0.get("source_file").and_then(Json::as_str),
        Some("src/crypto/aes.rs")
    );
    assert_eq!(f0.get("source_line").and_then(Json::as_u64), Some(42));

    let sarif_out = gate(&[
        "asm", "--format", "sarif", "--policy", &policy, "--target", X86, &asm,
    ]);
    sarif_out.expect_exit(1);
    let sarif = json::parse(&sarif_out.stdout).unwrap();
    assert_eq!(sarif.get("version").and_then(Json::as_str), Some("2.1.0"));
    let run0 = &sarif.get("runs").unwrap().as_array().unwrap()[0];
    assert_eq!(
        run0.get("invocations").unwrap().as_array().unwrap()[0]
            .get("executionSuccessful")
            .and_then(Json::as_bool),
        Some(true)
    );
    let loc = &run0.get("results").unwrap().as_array().unwrap()[0]
        .get("locations")
        .unwrap()
        .as_array()
        .unwrap()[0]
        .get("physicalLocation")
        .unwrap();
    assert_eq!(
        loc.get("artifactLocation")
            .unwrap()
            .get("uri")
            .and_then(Json::as_str),
        Some("src/crypto/aes.rs")
    );
    assert_eq!(
        loc.get("region")
            .unwrap()
            .get("startLine")
            .and_then(Json::as_u64),
        Some(42)
    );
}

#[test]
fn timing_profiles_allowlists_digests_non_claims_and_arch_enforcement() {
    // arm-dit passes on clean AArch64 bitsliced capture and fails on udiv.
    let dir = scratch("timing-profiles");
    let arm_policy = write(
        &dir,
        "arm.toml",
        "version = 1\n[[symbol]]\nname = 'sbox_bitsliced'\ntiming_profile = 'arm-dit'\n",
    );
    let arm_pass = gate(&[
        "asm",
        "--policy",
        &arm_policy,
        "--target",
        ARM,
        "tests/captures/sbox/aarch64-unknown-none-softfloat.s",
    ]);
    arm_pass
        .expect_exit(0)
        .expect_text("timing_profile: ok: 0 non-allowlisted mnemonics")
        .expect_text("arm-dit-v1")
        .expect_text(&timing::digest(TimingProfile::ArmDit))
        .expect_text("PSTATE.DIT");

    let arm_fail_policy = write(
        &dir,
        "arm-fail.toml",
        "version = 1\n[[symbol]]\nname = 'fixture_reduce'\ntiming_profile = 'arm-dit'\n",
    );
    gate(&[
        "asm",
        "--policy",
        &arm_fail_policy,
        "--target",
        ARM,
        "tests/captures/aarch64-elf/leaky-div.s",
    ])
    .expect_exit(1)
    .expect_text("RULE FAILURE: fixture_reduce: timing_profile:")
    .expect_text("udiv");

    // intel-doit passes on clean x86-64 bitsliced capture and fails on divq.
    let x86_policy = write(
        &dir,
        "x86.toml",
        "version = 1\n[[symbol]]\nname = 'sbox_bitsliced'\ntiming_profile = 'intel-doit'\n",
    );
    let x86_pass = gate(&[
        "asm",
        "--policy",
        &x86_policy,
        "--target",
        X86,
        "tests/captures/sbox/x86_64-unknown-linux-gnu.s",
    ]);
    x86_pass
        .expect_exit(0)
        .expect_text("intel-doit-v1")
        .expect_text(&timing::digest(TimingProfile::IntelDoit))
        .expect_text("IA32_UARCH_MISC_CTL.DOITM");

    // Mismatched arch or riscv-zkt on x86-64 must fail closed with exit 2.
    let mismatch = write(
        &dir,
        "mismatch.toml",
        "version = 1\n[[symbol]]\nname = 'sbox_bitsliced'\ntiming_profile = 'riscv-zkt'\n",
    );
    gate(&[
        "asm",
        "--policy",
        &mismatch,
        "--target",
        X86,
        "tests/captures/sbox/x86_64-unknown-linux-gnu.s",
    ])
    .expect_exit(2)
    .expect_text("does not match run architecture `x86_64`")
    .expect_no_text("PASS");
}

#[test]
fn compare_detects_newly_failing_wipe_regressions_insn_deltas_and_omitted_symbols() {
    let dir = scratch("compare");
    let policy = write(
        &dir,
        "policy.toml",
        "version = 1\n\
         [[symbol]]\nname = 'sel'\nforbid_division = true\nno_branches = true\n\
         [[symbol]]\nname = 'wipe'\nrequire_wipe = true\nmin_wipe_bytes = 32\nwipe_target = 'arg0'\n\
         [[symbol]]\nname = 'helper'\nno_branches = true\nallow_inlined = true\n",
    );
    let old_s = write(
        &dir,
        "old.s",
        ".text\n\
         .type sel,@function\nsel:\nmovq %rdi, %rax\nretq\n.size sel, .-sel\n\
         .type wipe,@function\nwipe:\nmovq $0, (%rdi)\nmovq $0, 8(%rdi)\nmovq $0, 16(%rdi)\nmovq $0, 24(%rdi)\nretq\n.size wipe, .-wipe\n\
         .type helper,@function\nhelper:\nmovq %rdi, %rax\nretq\n.size helper, .-helper\n",
    );
    // Regression: sel gains a divq (and +2 insns), wipe loses 8 bytes, helper is inlined away.
    let new_s = write(
        &dir,
        "new.s",
        ".text\n\
         .type sel,@function\nsel:\nmovq %rdi, %rax\nxorl %edx, %edx\ndivq %rsi\nretq\n.size sel, .-sel\n\
         .type wipe,@function\nwipe:\nmovq $0, (%rdi)\nmovq $0, 8(%rdi)\nmovq $0, 16(%rdi)\nmovq $0, 24(%rdi)\nmovq $1, (%rdi)\nretq\n.size wipe, .-wipe\n",
    );
    let old_json = dir.join("old.json");
    let new_json = dir.join("new.json");

    gate(&[
        "asm",
        "--json",
        "--policy",
        &policy,
        "--target",
        X86,
        "--report",
        old_json.to_str().unwrap(),
        &old_s,
    ])
    .expect_exit(0);
    gate(&[
        "asm",
        "--json",
        "--policy",
        &policy,
        "--target",
        X86,
        "--report",
        new_json.to_str().unwrap(),
        &new_s,
    ])
    .expect_exit(1);

    // Self-compare has zero regressions -> exit 0 and suppresses unchanged lines by default.
    gate(&[
        "compare",
        old_json.to_str().unwrap(),
        old_json.to_str().unwrap(),
    ])
    .expect_exit(0)
    .expect_text("NO REGRESSIONS")
    .expect_text("3 unchanged")
    .expect_no_text("sel: 2 -> 2 (0)");

    // With --all, unchanged zero-delta symbols are listed.
    gate(&[
        "compare",
        "--all",
        old_json.to_str().unwrap(),
        old_json.to_str().unwrap(),
    ])
    .expect_exit(0)
    .expect_text("sel: 2 -> 2 (0)");

    // Diff old vs new -> exit 1 with all 4 categories.
    let cmp_text = gate(&[
        "compare",
        old_json.to_str().unwrap(),
        new_json.to_str().unwrap(),
    ]);
    cmp_text
        .expect_exit(1)
        .expect_text("REGRESSION: sel: forbid_division:")
        .expect_text("WIPE REGRESSION: wipe: min_wipe_bytes: 32 -> 24 bytes")
        .expect_text("OMITTED: helper:")
        .expect_text("sel: 2 -> 4 (+2)");

    let cmp_json = gate(&[
        "compare",
        "--json",
        old_json.to_str().unwrap(),
        new_json.to_str().unwrap(),
    ]);
    cmp_json.expect_exit(1);
    let parsed = json::parse(&cmp_json.stdout).unwrap();
    assert_eq!(
        parsed.get("has_regressions").and_then(Json::as_bool),
        Some(true)
    );
    assert_eq!(
        parsed
            .get("newly_failing")
            .unwrap()
            .as_array()
            .unwrap()
            .len(),
        2
    );
    assert_eq!(
        parsed
            .get("wipe_byte_regressions")
            .unwrap()
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        parsed
            .get("newly_omitted")
            .unwrap()
            .as_array()
            .unwrap()
            .len(),
        1
    );

    // Malformed or non-toolmark JSON exits 2.
    let bad = write(
        &dir,
        "other.json",
        "{\"tool\": \"other\", \"schema_version\": 1}\n",
    );
    gate(&["compare", &bad, new_json.to_str().unwrap()])
        .expect_exit(2)
        .expect_text("not a toolmark JSON report");
}

#[test]
fn explain_wipe_downsamples_large_page_buffers_conservatively() {
    let dir = scratch("explain-page");
    let policy = write(
        &dir,
        "page.toml",
        "version = 1\n[[symbol]]\nname = 'floor_page_short'\nrequire_wipe = true\nmin_wipe_bytes = 4096\nwipe_target = 'arg0'\n",
    );
    gate(&[
        "asm",
        "--explain-wipe",
        "--policy",
        &policy,
        "--target",
        X86,
        "tests/captures/floors/x86_64-unknown-linux-gnu.s",
    ])
    .expect_exit(1)
    .expect_text("[0..4096)  ████████████████████████████████????????????????????????????????  (2048/4096 B zero, 1 cell = 64 B)")
    .expect_text("proven zero: [0, 2048)")
    .expect_text("missing: [2048, 4096)");
}

#[test]
fn sarif_sets_execution_successful_false_on_exit_two_and_evidence_envelope_has_required_fields() {
    let dir = scratch("sarif-and-evidence");
    let policy = write(
        &dir,
        "policy.toml",
        "version = 1\n[[symbol]]\nname = 'missing_sym'\nno_branches = true\n",
    );
    let clean = write(
        &dir,
        "clean.s",
        ".text\n.type other,@function\nother:\nretq\n.size other, .-other\n",
    );
    let ev_path = dir.join("evidence.json");

    // Exit 2 (missing symbol): SARIF must report executionSuccessful = false!
    let sarif_run = gate(&[
        "asm",
        "--format",
        "sarif",
        "--evidence",
        ev_path.to_str().unwrap(),
        "--policy",
        &policy,
        "--target",
        X86,
        &clean,
    ]);
    sarif_run.expect_exit(2);
    let sarif = json::parse(&sarif_run.stdout).unwrap();
    let inv = &sarif.get("runs").unwrap().as_array().unwrap()[0]
        .get("invocations")
        .unwrap()
        .as_array()
        .unwrap()[0];
    assert_eq!(
        inv.get("executionSuccessful").and_then(Json::as_bool),
        Some(false)
    );
    assert_eq!(inv.get("exitCode").and_then(Json::as_u64), Some(2));
    assert_ne!(
        inv.get("toolExecutionNotifications")
            .unwrap()
            .as_array()
            .unwrap(),
        &[] as &[Json]
    );

    // thulite-evidence-v1 envelope check (unknown).
    let ev = json::parse(&std::fs::read_to_string(&ev_path).unwrap()).unwrap();
    assert_eq!(
        ev.get("schema").and_then(Json::as_str),
        Some("thulite-evidence-v1")
    );
    assert_eq!(ev.get("tool").and_then(Json::as_str), Some("toolmark"));
    assert_eq!(
        ev.get("tool_version").and_then(Json::as_str),
        Some(env!("CARGO_PKG_VERSION"))
    );
    assert_eq!(ev.get("outcome").and_then(Json::as_str), Some("unknown"));
    assert_eq!(ev.get("complete").and_then(Json::as_bool), Some(false));
    assert_eq!(ev.get("exit_code").and_then(Json::as_u64), Some(2));
    assert!(ev.get("subjects").is_some());
    assert!(
        ev.get("details")
            .unwrap()
            .get("observed")
            .unwrap()
            .get("policy_sha256")
            .is_some()
    );
    assert!(ev.get("details").unwrap().get("findings").is_some());
    assert!(ev.get("claims").is_some());
    assert_ne!(
        ev.get("non_claims").unwrap().as_array().unwrap(),
        &[] as &[Json]
    );

    // Pre-report failure (malformed policy) with --format sarif also emits executionSuccessful = false.
    let bad_policy = write(&dir, "bad.toml", "not valid toml");
    let bad_ev = dir.join("bad-evidence.json");
    let pre_err = gate(&[
        "asm",
        "--format",
        "sarif",
        "--evidence",
        bad_ev.to_str().unwrap(),
        "--policy",
        &bad_policy,
        "--target",
        X86,
        &clean,
    ]);
    pre_err.expect_exit(2);
    let sarif_err = json::parse(&pre_err.stdout).unwrap();
    assert_eq!(
        sarif_err.get("runs").unwrap().as_array().unwrap()[0]
            .get("invocations")
            .unwrap()
            .as_array()
            .unwrap()[0]
            .get("executionSuccessful")
            .and_then(Json::as_bool),
        Some(false)
    );
    let bad_ev_json = json::parse(&std::fs::read_to_string(&bad_ev).unwrap()).unwrap();
    assert_eq!(
        bad_ev_json.get("outcome").and_then(Json::as_str),
        Some("unknown")
    );
    assert_eq!(
        bad_ev_json.get("complete").and_then(Json::as_bool),
        Some(false)
    );
}

#[test]
fn demo_subcommand_runs_without_llvm_in_text_json_and_sarif() {
    let dir = scratch("demo");
    let ev = dir.join("demo-ev.json");
    // Default `toolmark demo` prints ONLY the crisp 5-row summary table (held / caught).
    gate(&["demo", "--evidence", ev.to_str().unwrap()])
        .expect_exit(0)
        .expect_text("demo_arg_wipe")
        .expect_text("demo_stack_copy_wipe")
        .expect_text("demo_overlap_wipe")
        .expect_text("demo_overwrite_wipe")
        .expect_text("demo_sbox_lookup")
        .expect_text("held")
        .expect_text("caught")
        .expect_text("1 held, 4 caught")
        .expect_no_text("RULE FAILURE (exit 1)")
        .expect_no_text("--- full --explain-wipe report ---");

    // `toolmark demo --explain-wipe` prints the full wipe maps and detailed findings.
    gate(&["demo", "--explain-wipe"])
        .expect_exit(0)
        .expect_text("████████████████████████████████")
        .expect_text("????????████████████████████████")
        .expect_text("missing: [0, 8)")
        .expect_text("RULE FAILURE: demo_sbox_lookup: fixed_addresses");

    let ev_json = json::parse(&std::fs::read_to_string(&ev).unwrap()).unwrap();
    assert_eq!(
        ev_json.get("schema").and_then(Json::as_str),
        Some("thulite-evidence-v1")
    );
    assert_eq!(ev_json.get("outcome").and_then(Json::as_str), Some("info"));
    assert_eq!(ev_json.get("complete").and_then(Json::as_bool), Some(true));

    let demo_json = gate(&["demo", "--json"]);
    demo_json.expect_exit(0);
    let parsed = json::parse(&demo_json.stdout).unwrap();
    assert_eq!(
        parsed.get("input_kind").and_then(Json::as_str),
        Some("assembly")
    );

    let demo_sarif = gate(&["demo", "--format", "sarif"]);
    demo_sarif.expect_exit(0);
    let parsed_sarif = json::parse(&demo_sarif.stdout).unwrap();
    assert_eq!(
        parsed_sarif.get("version").and_then(Json::as_str),
        Some("2.1.0")
    );
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[test]
fn live_input_kinds_and_linked_source_lines() {
    let dir = scratch("live-kinds-and-lines");
    let src = write(
        &dir,
        "probe.rs",
        "#[unsafe(no_mangle)]\n\
         #[inline(never)]\n\
         pub extern \"C\" fn sbox_hit(secret: u8, table: &[u8; 256]) -> u8 {\n\
             table[usize::from(secret)]\n\
         }\n\
         #[unsafe(no_mangle)]\n\
         #[inline(never)]\n\
         pub extern \"C\" fn clean_xor(a: u64, b: u64) -> u64 {\n\
             a ^ b\n\
         }\n",
    );
    let clean_policy = write(
        &dir,
        "clean.toml",
        "version = 1\n[[symbol]]\nname = 'clean_xor'\nforbid_division = true\nno_branches = true\nfixed_addresses = true\ntiming_profile = 'intel-doit'\n",
    );
    let fail_policy = write(
        &dir,
        "fail.toml",
        "version = 1\n[[symbol]]\nname = 'sbox_hit'\nfixed_addresses = true\n",
    );

    let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());

    // 1. Relocatable object (.o) with debug line tables -> input_kind = relocatable_object + --source-lines.
    let obj = dir.join("probe.o");
    let status = std::process::Command::new(&rustc)
        .args([
            "--edition=2024",
            "--crate-type=lib",
            "-C",
            "opt-level=3",
            "-C",
            "debuginfo=1",
            "--emit=obj",
            "-o",
        ])
        .arg(&obj)
        .arg(&src)
        .status()
        .unwrap();
    assert!(status.success());

    let obj_clean = gate(&[
        "linked",
        "--policy",
        &clean_policy,
        "--target",
        X86,
        obj.to_str().unwrap(),
    ]);
    obj_clean
        .expect_exit(0)
        .expect_text("input kind: relocatable_object")
        .expect_text("claim: relocatable-object:")
        .expect_text("This is a relocatable-object claim only (not a final linked executable).")
        .expect_no_text("final linked artifact");

    let obj_lines = gate(&[
        "linked",
        "--source-lines",
        "--policy",
        &fail_policy,
        "--target",
        X86,
        obj.to_str().unwrap(),
    ]);
    obj_lines
        .expect_exit(1)
        .expect_text("RULE FAILURE: sbox_hit: fixed_addresses:")
        .expect_text("probe.rs:4");

    // 2. Shared library (.so) -> input_kind = shared_library.
    let so = dir.join("libprobe.so");
    let status = std::process::Command::new(&rustc)
        .args([
            "--edition=2024",
            "--crate-type=cdylib",
            "-C",
            "opt-level=3",
            "-o",
        ])
        .arg(&so)
        .arg(&src)
        .status()
        .unwrap();
    assert!(status.success());
    gate(&[
        "linked",
        "--policy",
        &clean_policy,
        "--target",
        X86,
        so.to_str().unwrap(),
    ])
    .expect_exit(0)
    .expect_text("input kind: shared_library")
    .expect_text("linked shared library");

    // 3. Static archive (.a) -> input_kind = static_archive.
    let ar_lib = dir.join("libprobe.a");
    let status = std::process::Command::new(&rustc)
        .args([
            "--edition=2024",
            "--crate-type=staticlib",
            "-C",
            "opt-level=3",
            "-o",
        ])
        .arg(&ar_lib)
        .arg(&src)
        .status()
        .unwrap();
    assert!(status.success());
    gate(&[
        "linked",
        "--policy",
        &clean_policy,
        "--target",
        X86,
        ar_lib.to_str().unwrap(),
    ])
    .expect_exit(0)
    .expect_text("input kind: static_archive")
    .expect_text("claim: static-archive:")
    .expect_no_text("final linked artifact");
}

/// Checks the files `old`, then the files `new`, with the options in `line`, and
/// compares the two reports.
fn compared(dir: &std::path::Path, line: &[&str], old: &[&str], new: &[&str]) -> support::Run {
    let report = |name: &str, files: &[&str]| {
        let path = dir.join(name).to_str().unwrap().to_owned();
        let shared = ["asm", "--target", X86, "--json", "--report", &path];
        let _ = gate(&[&shared, line, files].concat());
        path
    };
    let (old, new) = (report("old.json", old), report("new.json", new));
    gate(&["compare", &old, &new])
}

/// A file with the function `f`, for x86-64.
fn one_function(dir: &std::path::Path, name: &str, code: &str) -> String {
    let text = format!(".text\n.type f,@function\nf: {code}\nret\n.size f,.-f\n");
    write(dir, name, &text)
}

#[test]
fn compare_covers_the_rules_on_the_whole_artifact() {
    let dir = scratch("compare-artifact");
    let clean = one_function(&dir, "clean.s", "call other");
    let banned = one_function(&dir, "banned.s", "call external");
    // Both reports fail already, because no file has `absent`.
    let rules = ["--require-symbol", "absent", "--forbid-symbol", "external"];
    let run = |old: &str, new: &str| compared(&dir, &rules, &[old], &[new]);
    run(&clean, &banned)
        .expect_exit(1)
        .expect_text("REGRESSION: whole artifact: forbid_symbols: 1 forbidden symbol match");
    run(&banned, &clean).expect_exit(0);
    run(&clean, &clean).expect_exit(0);
}

#[test]
fn compare_covers_each_function_of_one_name() {
    let dir = scratch("compare-instances");
    let policy =
        "version = 1\n[[symbol]]\nname = 'f'\nforbid_division = true\nall_matches = true\n";
    let policy = write(&dir, "toolmark.toml", policy);
    let clean = one_function(&dir, "clean.s", "nop");
    let divides = one_function(&dir, "divides.s", "divl %ecx");
    let also = one_function(&dir, "also.s", "divl %ecx");
    let run = |old: &[&str], new: &[&str]| compared(&dir, &["--policy", &policy], old, new);
    // `also.s` fails in both. The failure in the first file is new.
    run(&[&clean, &clean, &also], &[&divides, &clean, &also])
        .expect_exit(1)
        .expect_text("REGRESSION: f: forbid_division");
    run(&[&clean, &clean], &[&clean, &divides])
        .expect_exit(1)
        .expect_text("REGRESSION: f (2): forbid_division");
    run(&[&clean, &clean], &[&clean])
        .expect_exit(1)
        .expect_text("f (2): was checked in baseline");
}

#[test]
fn compare_knows_a_part_that_now_counts_to_its_function() {
    let dir = scratch("compare-parts");
    let report = |name: &str, symbols: &[&str]| {
        let checked: Vec<String> = symbols
            .iter()
            .map(|symbol| {
                format!(
                    "{{\"symbol\": \"{symbol}\", \"instruction_count\": 1, \"raw\": [\"{symbol}\"], \"rules\": []}}"
                )
            })
            .collect();
        let text = format!(
            "{{\"schema_version\": 1, \"tool\": \"toolmark\", \"mode\": \"asm\", \"target\": \"x86_64\", \
             \"exit_code\": 0, \"verdict\": \"pass\", \"coverage\": {{\"checked\": [{}]}}}}",
            checked.join(", ")
        );
        write(&dir, name, &text)
    };
    let old = report("old.json", &["f", "f.cold", "g.cold"]);
    let both = report("both.json", &["f", "g"]);
    gate(&["compare", &old, &both]).expect_exit(0);
    // Nothing covers `g.cold` here.
    gate(&["compare", &old, &report("one.json", &["f"])])
        .expect_exit(1)
        .expect_text("g.cold: was checked in baseline")
        .expect_no_text("f.cold: was checked");
}
