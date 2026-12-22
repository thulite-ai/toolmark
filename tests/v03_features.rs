//! Integration tests for v0.3.0 features:
//! 1. Artifact-wide `forbid_symbols` & `require_symbols` (policy `[artifact]`, top-level,
//!    CLI `--forbid-symbol` / `--require-symbol` without policy file, ELF/Mach-O/PE/WASM/asm)
//! 2. Transitive `follow_calls = true` & `allow_callees = [...]` (clean chain, leaky callee,
//!    unchecked external fail-closed, allowlisted helper, mutual recursion cycle, indirect call,
//!    depth limit, tail call, and live linked ELF)
//! 3. `--source-lines` diagnostic warning when DWARF line info is absent
//! 4. `--help` UX (`check` under USAGE, `--forbid-symbol`, `--require-symbol`, `--all`),
//!    non-TTY / `NO_COLOR` ANSI safety
//! 5. Thulite "Vein" OLED+starfield HTML redesign, offending instruction row highlighting,
//!    failing CFG block highlighting & meaningful block labels, failing-first sorting,
//!    and hiding empty `Source` / `Profile` columns.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    reason = "integration tests assert directly on expected outcomes"
)]

mod support;

use std::fmt::Write as _;
use std::fs;
use support::{gate, gate_with, scratch, write};

const X86: &str = "x86_64-unknown-linux-gnu";

fn push_uleb(out: &mut Vec<u8>, mut val: u32) {
    loop {
        let mut byte = (val & 0x7f) as u8;
        val >>= 7;
        if val != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if val == 0 {
            break;
        }
    }
}

fn wasm_section(id: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = vec![id];
    push_uleb(&mut out, u32::try_from(payload.len()).unwrap());
    out.extend_from_slice(payload);
    out
}

fn synthetic_wasm() -> Vec<u8> {
    let mut wasm = b"\0asm\x01\0\0\0".to_vec();
    let mut imp = vec![1, 3];
    imp.extend_from_slice(b"env");
    imp.push(6);
    imp.extend_from_slice(b"memcmp");
    imp.extend_from_slice(&[0x00, 0x00]);
    wasm.extend(wasm_section(2, &imp));

    let mut exp = vec![1, 5];
    exp.extend_from_slice(b"entry");
    exp.extend_from_slice(&[0x00, 0x01]);
    wasm.extend(wasm_section(7, &exp));

    let mut sub = vec![1, 1, 11];
    sub.extend_from_slice(b"aes_encrypt");
    let mut custom = vec![4];
    custom.extend_from_slice(b"name");
    custom.push(1);
    push_uleb(&mut custom, u32::try_from(sub.len()).unwrap());
    custom.extend(sub);
    wasm.extend(wasm_section(0, &custom));
    wasm
}

fn synthetic_pe_dll() -> Vec<u8> {
    let mut buf = vec![0u8; 0x400];
    buf[0..2].copy_from_slice(b"MZ");
    buf[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    let pe = 0x80;
    buf[pe..pe + 4].copy_from_slice(b"PE\0\0");
    let coff = pe + 4;
    buf[coff..coff + 2].copy_from_slice(&0x8664u16.to_le_bytes());
    buf[coff + 2..coff + 4].copy_from_slice(&1u16.to_le_bytes());
    let opt_size = 128;
    buf[coff + 16..coff + 18].copy_from_slice(&u16::try_from(opt_size).unwrap().to_le_bytes());
    buf[coff + 18..coff + 20].copy_from_slice(&0x2000u16.to_le_bytes());

    let opt = coff + 20;
    buf[opt..opt + 2].copy_from_slice(&0x20bu16.to_le_bytes());
    buf[opt + 108..opt + 112].copy_from_slice(&2u32.to_le_bytes());
    buf[opt + 112..opt + 116].copy_from_slice(&0x1000u32.to_le_bytes());
    buf[opt + 116..opt + 120].copy_from_slice(&40u32.to_le_bytes());
    buf[opt + 120..opt + 124].copy_from_slice(&0x1080u32.to_le_bytes());
    buf[opt + 124..opt + 128].copy_from_slice(&40u32.to_le_bytes());

    let sec = opt + opt_size;
    buf[sec..sec + 6].copy_from_slice(b".rdata");
    buf[sec + 8..sec + 12].copy_from_slice(&0x200u32.to_le_bytes());
    buf[sec + 12..sec + 16].copy_from_slice(&0x1000u32.to_le_bytes());
    buf[sec + 16..sec + 20].copy_from_slice(&0x200u32.to_le_bytes());
    buf[sec + 20..sec + 24].copy_from_slice(&0x200u32.to_le_bytes());

    buf[0x200 + 24..0x200 + 28].copy_from_slice(&1u32.to_le_bytes());
    buf[0x200 + 32..0x200 + 36].copy_from_slice(&0x1040u32.to_le_bytes());
    buf[0x240..0x244].copy_from_slice(&0x1050u32.to_le_bytes());
    buf[0x250..0x25a].copy_from_slice(b"ct_select\0");

    buf[0x280..0x284].copy_from_slice(&0x10c0u32.to_le_bytes());
    buf[0x280 + 12..0x280 + 16].copy_from_slice(&0x10e0u32.to_le_bytes());
    buf[0x2c0..0x2c8].copy_from_slice(&0x1100u64.to_le_bytes());
    buf[0x2e0..0x2eb].copy_from_slice(b"msvcrt.dll\0");
    buf[0x302..0x309].copy_from_slice(b"memcmp\0");
    buf
}

fn synthetic_macho() -> Vec<u8> {
    let mut buf = vec![0u8; 32 + 24];
    buf[0..4].copy_from_slice(&[0xcf, 0xfa, 0xed, 0xfe]);
    buf[4..8].copy_from_slice(&0x0100_000cu32.to_le_bytes());
    buf[12..16].copy_from_slice(&2u32.to_le_bytes());
    buf[16..20].copy_from_slice(&1u32.to_le_bytes());

    let symoff = buf.len();
    let mut n0 = [0u8; 16];
    n0[0..4].copy_from_slice(&1u32.to_le_bytes());
    n0[4] = 0x0f;
    buf.extend_from_slice(&n0);
    let mut n1 = [0u8; 16];
    n1[0..4].copy_from_slice(&7u32.to_le_bytes());
    n1[4] = 0x01;
    buf.extend_from_slice(&n1);

    let stroff = buf.len();
    buf.extend_from_slice(b"\0_main\0_bcmp\0");
    let strsize = buf.len() - stroff;

    buf[32..36].copy_from_slice(&2u32.to_le_bytes());
    buf[36..40].copy_from_slice(&24u32.to_le_bytes());
    buf[40..44].copy_from_slice(&u32::try_from(symoff).unwrap().to_le_bytes());
    buf[44..48].copy_from_slice(&2u32.to_le_bytes());
    buf[48..52].copy_from_slice(&u32::try_from(stroff).unwrap().to_le_bytes());
    buf[52..56].copy_from_slice(&u32::try_from(strsize).unwrap().to_le_bytes());
    buf
}

#[test]
fn help_lists_check_under_usage_and_symbol_closure_flags() {
    let help = gate(&["--help"]);
    help.expect_exit(0)
        .expect_text("toolmark check")
        .expect_text("--forbid-symbol")
        .expect_text("--require-symbol")
        .expect_text("--all");
    // Ensure `check` appears in the USAGE block before MODES.
    let usage_end = help.stdout.find("MODES / COMMANDS:").unwrap();
    assert!(
        help.stdout[..usage_end].contains("toolmark check"),
        "expected `check` in USAGE:\n{}",
        &help.stdout[..usage_end]
    );
}

#[test]
fn artifact_symbol_closure_audits_wasm_pe_macho_and_asm() {
    let dir = scratch("v03-closure-formats");

    // 1. WebAssembly: catch imported env::memcmp and defined name-section aes_encrypt, pass clean policy.
    let wasm_path = dir.join("mod.wasm");
    fs::write(&wasm_path, synthetic_wasm()).unwrap();
    let wasm_s = wasm_path.to_str().unwrap();

    gate(&[
        "linked",
        "--forbid-symbol",
        "*chacha*",
        "--require-symbol",
        "entry",
        wasm_s,
    ])
    .expect_exit(0)
    .expect_text("input kind: wasm_module")
    .expect_text("forbid_symbols: ok:")
    .expect_text("require_symbols: ok:");

    gate(&[
        "linked",
        "--forbid-symbol",
        "memcmp",
        "--forbid-symbol",
        "*aes*",
        "--require-symbol",
        "missing_*",
        wasm_s,
    ])
    .expect_exit(1)
    .expect_text("RULE FAILURE: env::memcmp: forbid_symbols:")
    .expect_text("RULE FAILURE: aes_encrypt: forbid_symbols:")
    .expect_text("RULE FAILURE: missing_*: require_symbols:");

    // 2. PE32+ DLL: catch imported memcmp and verify exported ct_select.
    let pe_path = dir.join("crypto.dll");
    fs::write(&pe_path, synthetic_pe_dll()).unwrap();
    let pe_s = pe_path.to_str().unwrap();
    let pe_policy = write(
        &dir,
        "pe.toml",
        "version = 1\n[artifact]\nforbid_symbols = ['memcmp', '__udivti3']\nrequire_symbols = ['ct_select']\n",
    );
    gate(&["linked", "--policy", &pe_policy, pe_s])
        .expect_exit(1)
        .expect_text("input kind: shared_library")
        .expect_text("RULE FAILURE: msvcrt.dll::memcmp: forbid_symbols:")
        .expect_text("require_symbols: ok:");

    // The DLL names no internal function, so a ban on one cannot hold.
    let ban = ["linked", "--forbid-symbol", "__udivti3", pe_s];
    gate(&ban)
        .expect_exit(2)
        .expect_text("PE has no COFF symbol table")
        .expect_text("so forbid_symbols cannot be verified")
        .expect_no_text("PASS");
    gate(&[&ban[..], &["--allow-stripped", "--require-symbol", "ct_*"]].concat())
        .expect_exit(0)
        .expect_text("warning: PE has no COFF symbol table")
        .expect_text("forbid_symbols: ok:")
        .expect_text("require_symbols: ok:");
    let allowed = write(
        &dir,
        "allowed.toml",
        "version = 1\n[artifact]\nforbid_symbols = ['__udivti3']\nallow_stripped = true\n",
    );
    gate(&["linked", "--policy", &allowed, pe_s]).expect_exit(0);
    gate(&["linked", "--require-symbol", "ct_*", pe_s]).expect_exit(0);
    gate(&["compare", "--allow-stripped", "a.json", "b.json"]).expect_exit(2);

    // 3. Mach-O 64-bit: strips leading underscore so `bcmp` catches `_bcmp` and `main` finds `_main`.
    let macho_path = dir.join("prog.macho");
    fs::write(&macho_path, synthetic_macho()).unwrap();
    let macho_s = macho_path.to_str().unwrap();
    gate(&[
        "linked",
        "--forbid-symbol",
        "bcmp",
        "--require-symbol",
        "main",
        macho_s,
    ])
    .expect_exit(1)
    .expect_text("RULE FAILURE: bcmp: forbid_symbols:")
    .expect_text("require_symbols: ok:");

    // 4. Stripped ELF with 0 symbols fails closed (exit 2, never a pass).
    let mut empty_elf = vec![0u8; 64];
    empty_elf[0..4].copy_from_slice(b"\x7fELF");
    empty_elf[4] = 2;
    empty_elf[5] = 1;
    empty_elf[16..18].copy_from_slice(&2u16.to_le_bytes());
    empty_elf[18..20].copy_from_slice(&62u16.to_le_bytes());
    let empty_elf_path = dir.join("stripped.elf");
    fs::write(&empty_elf_path, &empty_elf).unwrap();
    gate(&[
        "linked",
        "--forbid-symbol",
        "memcmp",
        empty_elf_path.to_str().unwrap(),
    ])
    .expect_exit(2)
    .expect_text("INSPECTION ERROR")
    .expect_no_text("PASS");

    // 5. Assembly mode catches external call references & defined symbols.
    let asm_path = write(
        &dir,
        "call.s",
        ".text\n.type my_entry,@function\nmy_entry:\ncallq memcmp@PLT\nretq\n.size my_entry, .-my_entry\n",
    );
    gate(&[
        "asm",
        "--target",
        X86,
        "--forbid-symbol",
        "memcmp",
        "--require-symbol",
        "my_*",
        &asm_path,
    ])
    .expect_exit(1)
    .expect_text("RULE FAILURE: memcmp: forbid_symbols:")
    .expect_text("require_symbols: ok:");
}

#[test]
fn follow_calls_transitive_closure_cycles_allowlist_and_fail_closed() {
    let dir = scratch("v03-follow-calls");

    // Clean 2-hop chain + allowlisted external helper + mutual recursion cycle -> PASS.
    let clean_asm = write(
        &dir,
        "clean_chain.s",
        ".text\n\
         .type root_fn,@function\nroot_fn:\ncallq hop1\ncallq safe_ext_helper@PLT\nretq\n.size root_fn, .-root_fn\n\
         .type hop1,@function\nhop1:\ncallq hop2\nretq\n.size hop1, .-hop1\n\
         .type hop2,@function\nhop2:\nxorq %rsi, %rdi\nmovq %rdi, %rax\nretq\n.size hop2, .-hop2\n\
         .type cyc_a,@function\ncyc_a:\ncallq cyc_b\nretq\n.size cyc_a, .-cyc_a\n\
         .type cyc_b,@function\ncyc_b:\ncallq cyc_a\nretq\n.size cyc_b, .-cyc_b\n",
    );
    let clean_policy = write(
        &dir,
        "clean.toml",
        "version = 1\n\
         [[symbol]]\nname = 'root_fn'\nforbid_division = true\nno_branches = true\nfollow_calls = true\nallow_callees = ['safe_ext_*']\n\
         [[symbol]]\nname = 'cyc_a'\nforbid_division = true\nno_branches = true\nfollow_calls = true\n",
    );
    let html_clean = dir.join("follow-clean.html");
    gate(&[
        "asm",
        "--policy",
        &clean_policy,
        "--target",
        X86,
        "--html",
        html_clean.to_str().unwrap(),
        &clean_asm,
    ])
    .expect_exit(0)
    .expect_text("follow_calls: ok: 2 transitive callees checked, 1 allowlisted, 0 violations")
    .expect_text("safe_ext_helper: allowlisted")
    .expect_text("cyc_b -> cyc_a: cycle (already visited)");

    let html_text = fs::read_to_string(&html_clean).unwrap();
    assert!(html_text.contains("follow_calls"));
    assert!(html_text.contains("transitive callee"));

    // Depth-2 transitive callee contains a division -> RULE FAILURE on callee + root follow_calls!
    let leaky_asm = write(
        &dir,
        "leaky_chain.s",
        ".text\n\
         .type root_fn,@function\nroot_fn:\ncallq hop1\nretq\n.size root_fn, .-root_fn\n\
         .type hop1,@function\nhop1:\njmp leaky_tail\n.size hop1, .-hop1\n\
         .type leaky_tail,@function\nleaky_tail:\nxorl %edx, %edx\ndivq %rsi\nretq\n.size leaky_tail, .-leaky_tail\n",
    );
    let leaky_policy = write(
        &dir,
        "leaky.toml",
        "version = 1\n[[symbol]]\nname = 'root_fn'\nforbid_division = true\nno_branches = true\nfollow_calls = true\n",
    );
    gate(&[
        "asm",
        "--policy",
        &leaky_policy,
        "--target",
        X86,
        &leaky_asm,
    ])
    .expect_exit(1)
    .expect_text("RULE FAILURE: leaky_tail: forbid_division: `divq %rsi`")
    .expect_text("follow_calls: FAILED:");

    // Unchecked external helper (not in artifact and not allowlisted) -> fails closed!
    let ext_asm = write(
        &dir,
        "ext.s",
        ".text\n.type root_fn,@function\nroot_fn:\ncallq mystery_external@PLT\nretq\n.size root_fn, .-root_fn\n",
    );
    gate(&["asm", "--policy", &leaky_policy, "--target", X86, &ext_asm])
        .expect_exit(1)
        .expect_text("RULE FAILURE: root_fn: follow_calls:")
        .expect_text("unchecked external helper `mystery_external`");

    // Indirect call under follow_calls -> fails closed!
    let ind_asm = write(
        &dir,
        "ind.s",
        ".text\n.type root_fn,@function\nroot_fn:\ncallq *%rax\nretq\n.size root_fn, .-root_fn\n",
    );
    let ind_policy = write(
        &dir,
        "ind.toml",
        "version = 1\n[[symbol]]\nname = 'root_fn'\nforbid_division = true\nfollow_calls = true\n",
    );
    gate(&["asm", "--policy", &ind_policy, "--target", X86, &ind_asm])
        .expect_exit(1)
        .expect_text("RULE FAILURE: root_fn: follow_calls:")
        .expect_text("indirect or unnamed call/jump target");

    // Deep chain exceeding MAX_CALL_DEPTH (16) -> fails closed!
    let mut deep_src = String::from(".text\n");
    for i in 0..=17 {
        let _ = writeln!(deep_src, ".type f{i},@function\nf{i}:");
        if i < 17 {
            let _ = writeln!(deep_src, "callq f{}", i + 1);
        }
        let _ = writeln!(deep_src, "retq\n.size f{i}, .-f{i}");
    }
    let deep_asm = write(&dir, "deep.s", &deep_src);
    let deep_policy = write(
        &dir,
        "deep.toml",
        "version = 1\n[[symbol]]\nname = 'f0'\nforbid_division = true\nfollow_calls = true\n",
    );
    gate(&["asm", "--policy", &deep_policy, "--target", X86, &deep_asm])
        .expect_exit(1)
        .expect_text("exceeded limit of 16");
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[test]
fn live_elf_symbol_closure_follow_calls_and_source_lines_warning() {
    let dir = scratch("v03-live-elf");
    let src = write(
        &dir,
        "prog.rs",
        "#[unsafe(no_mangle)]\n\
         #[inline(never)]\n\
         pub extern \"C\" fn ct_leaf(a: u64, b: u64) -> u64 {\n\
             a ^ b\n\
         }\n\
         #[unsafe(no_mangle)]\n\
         #[inline(never)]\n\
         pub extern \"C\" fn leaky_leaf(a: u64, b: u64) -> u64 {\n\
             a / (b | 1)\n\
         }\n\
         #[unsafe(no_mangle)]\n\
         #[inline(never)]\n\
         pub extern \"C\" fn ct_caller(a: u64, b: u64) -> u64 {\n\
             ct_leaf(a, b)\n\
         }\n\
         #[unsafe(no_mangle)]\n\
         #[inline(never)]\n\
         pub extern \"C\" fn leaky_caller(a: u64, b: u64) -> u64 {\n\
             leaky_leaf(a, b)\n\
         }\n\
         fn main() {\n\
             let x = std::hint::black_box(ct_caller(3, 5) ^ leaky_caller(9, 2));\n\
             std::process::exit(if x == 0xdead_beef { 1 } else { 0 });\n\
         }\n",
    );
    let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
    let bin = dir.join("prog");
    let status = std::process::Command::new(&rustc)
        .args([
            "--edition=2024",
            "-C",
            "opt-level=3",
            "-C",
            "debuginfo=0",
            "-o",
        ])
        .arg(&bin)
        .arg(&src)
        .status()
        .unwrap();
    assert!(status.success());
    let bin_s = bin.to_str().unwrap();

    // 1. Live ELF hello-world crypto-symbol absence proof (`HELLO_WORLD_CRYPTO_SYMS=0`) via CLI flags alone!
    gate(&[
        "linked",
        "--forbid-symbol",
        "*aes*",
        "--forbid-symbol",
        "*chacha*",
        "--forbid-symbol",
        "*sha2*",
        "--require-symbol",
        "ct_caller",
        bin_s,
    ])
    .expect_exit(0)
    .expect_text("forbid_symbols: ok:")
    .expect_text("require_symbols: ok:");

    // 2. Live ELF catches forbidden symbol that IS present!
    gate(&["linked", "--forbid-symbol", "leaky_*", bin_s])
        .expect_exit(1)
        .expect_text("RULE FAILURE: leaky_leaf: forbid_symbols:");

    // 3. Live ELF transitive `follow_calls = true`: clean passes, leaky caught!
    let clean_fc = write(
        &dir,
        "clean-fc.toml",
        "version = 1\n[[symbol]]\nname = 'ct_caller'\nforbid_division = true\nno_branches = true\nfollow_calls = true\n",
    );
    gate(&["linked", "--policy", &clean_fc, "--target", X86, bin_s])
        .expect_exit(0)
        .expect_text("follow_calls: ok:")
        .expect_text("ct_caller -> ct_leaf");

    let leaky_fc = write(
        &dir,
        "leaky-fc.toml",
        "version = 1\n[[symbol]]\nname = 'leaky_caller'\nforbid_division = true\nfollow_calls = true\n",
    );
    gate(&["linked", "--policy", &leaky_fc, "--target", X86, bin_s])
        .expect_exit(1)
        .expect_text("RULE FAILURE: leaky_leaf: forbid_division:")
        .expect_text("follow_calls: FAILED:");

    // 4. `--source-lines` on binary without DWARF emits the exact warning (text, JSON, stderr, HTML).
    let warn_html = dir.join("warn.html");
    let no_dwarf = gate(&[
        "linked",
        "--source-lines",
        "--policy",
        &clean_fc,
        "--target",
        X86,
        "--html",
        warn_html.to_str().unwrap(),
        bin_s,
    ]);
    no_dwarf
        .expect_exit(0)
        .expect_text("--source-lines: no DWARF line info found; set [profile.release] debug = \"line-tables-only\"");

    let no_dwarf_json = gate(&[
        "linked",
        "--source-lines",
        "--json",
        "--policy",
        &clean_fc,
        "--target",
        X86,
        bin_s,
    ]);
    no_dwarf_json.expect_exit(0);
    assert!(
        no_dwarf_json
            .stderr
            .contains("--source-lines: no DWARF line info found")
    );
    let parsed = toolmark::json::parse(&no_dwarf_json.stdout).unwrap();
    assert_eq!(parsed.get("warnings").unwrap().as_array().unwrap().len(), 1);

    // HTML hides empty Source and unchecked Profile columns when neither was present!
    let html = fs::read_to_string(&warn_html).unwrap();
    assert!(html.contains("--source-lines: no DWARF line info found"));
    assert!(!html.contains("<th>Source</th>"));
    assert!(!html.contains("<th>Profile</th>"));
    assert!(!html.contains("unchecked"));
}

#[test]
fn vein_html_highlights_offending_instructions_cfg_blocks_and_sorts_failures_first() {
    let dir = scratch("v03-vein-html");
    let html_path = dir.join("demo.html");
    gate_with(
        &["demo", "--html", html_path.to_str().unwrap()],
        &[("NO_COLOR", "1")],
    )
    .expect_exit(0);

    let html = fs::read_to_string(&html_path).unwrap();

    // Vein OLED black + static sparse starfield + official wordmark + pink i-dot + embedded offline fonts.
    assert!(html.contains("--ink-0: #000000;"));
    assert!(html.contains("data:font/woff2;base64,"));
    assert!(html.contains("font-src data:"));
    assert!(html.contains("<svg class=\"sky\""));
    assert!(html.contains("viewBox=\"0 0 544 142\""));
    assert!(html.contains("cx=\"353.5\" cy=\"15.5\" r=\"15.5\" fill=\"#ff2e88\""));
    assert!(html.contains("TOOLMARK"));
    assert!(html.contains("data-state=\"fail\""));
    assert!(html.contains("class=\"verdict\""));
    assert!(html.contains("RULE FAILURE"));
    // Single symbol-jump bar (no duplicate chip rows).
    assert_eq!(html.matches("class=\"presets\"").count(), 1);
    assert_eq!(html.matches("class=\"preset-link\"").count(), 5);
    assert!(html.contains("Space Grotesk"));
    assert!(html.contains("JetBrains Mono"));
    assert!(!html.contains("https://"));
    assert!(!html.contains("<script src="));

    assert!(html.contains(r#"data-writes="0:0:8:1,1:8:16:1,2:16:24:1,3:24:32:1,"#));
    assert!(html.contains(":0:8:0,"));
    assert!(html.contains("Last recorded store first"));
    assert!(html.contains(r#"data-writes="""#));
    // Offending instruction rows highlighted in red with rule badges!
    assert!(html.contains("class=\"fail-row\""));
    assert!(html.contains("class=\"rule-badge\""));
    // Both S-box load and clobbering overwrite store must be highlighted.
    assert!(
        html.contains("class=\"fail-row\"")
            && html.contains("movzbl (%rsi,%rax,1), %eax</code><span class=\"rule-badge\"")
    );
    assert!(html.contains("movq %rax, (%rdi)</code><span class=\"rule-badge\""));

    // Failing CFG blocks marked with data-fail="1" and labeled with meaningful/offending ops, NOT just retq.
    assert!(html.contains("data-fail=\"1\""));
    assert!(html.contains("movzbl (%rsi,%rax,1), %ea"));
    assert!(html.contains("movq %rax, (%rdi)"));

    // Failing symbols sorted BEFORE passing `demo_arg_wipe`, and passing symbol collapsed into `<details`.
    let pos_fail = html
        .find("<section id=\"s4\" class=\"sym-card sym-fail\"")
        .unwrap();
    let pos_pass = html
        .find("<details id=\"s0\" class=\"sym-card sym-pass\">")
        .unwrap();
    assert!(
        pos_fail < pos_pass,
        "expected failing symbol before collapsed passing symbol"
    );

    // Demo has no timing_profile -> Profile column hidden (zero `unchecked` cells!).
    assert!(!html.contains("<th>Profile</th>"));
    assert!(!html.contains(">unchecked<"));
    // Demo DOES have .file/.loc -> Source column IS shown.
    assert!(html.contains("<th>Source</th>"));

    // Verify multi-block CFG (`fixture_reduce` leaky-div) has unclipped viewBox and highlights `udiv`.
    let div_policy = write(
        &dir,
        "div.toml",
        "version = 1\n[[symbol]]\nname = 'fixture_reduce'\nforbid_division = true\nno_branches = true\n",
    );
    let div_html = dir.join("fixture-reduce.html");
    gate(&[
        "asm",
        "--policy",
        &div_policy,
        "--target",
        "aarch64-unknown-none-softfloat",
        "--html",
        div_html.to_str().unwrap(),
        "tests/captures/aarch64-elf/leaky-div.s",
    ])
    .expect_exit(1);
    let div_text = fs::read_to_string(&div_html).unwrap();
    assert!(div_text.contains("class=\"fail-row\""));
    assert!(div_text.contains("udiv"));
    assert!(div_text.contains("data-fail=\"1\""));
    // The graph's view holds every block and every jump beside them.
    let cfg_start = div_text.find("<svg class=\"cfg\"").unwrap();
    let cfg_end = cfg_start + div_text[cfg_start..].find("</svg>").unwrap();
    let cfg = &div_text[cfg_start..cfg_end];
    let numbers_after = |mark: &str| -> Vec<Vec<usize>> {
        cfg.split(mark)
            .skip(1)
            .map(|rest| {
                rest.split(|c: char| !c.is_ascii_digit())
                    .take(4)
                    .map_while(|n| n.parse().ok())
                    .collect()
            })
            .collect()
    };
    let [view] = numbers_after("viewBox=\"").try_into().unwrap();
    let &[left, 0, width, height] = view.as_slice() else {
        panic!("unexpected view {view:?}");
    };
    let blocks = numbers_after("<rect x=\"96\" y=\"");
    let jumps = numbers_after(" H");
    assert!(blocks.len() > 1 && !jumps.is_empty(), "{cfg}");
    for block in blocks {
        assert!(96 + 232 < left + width && block[0] + 60 + 20 <= height);
    }
    for jump in jumps {
        assert!(left < jump[0], "a jump at x={} leaves {view:?}", jump[0]);
    }
}

#[test]
fn a_damaged_symbol_table_is_not_a_closure_pass() {
    let dir = scratch("damaged_symbol_table");
    // The string table ends inside `_bcmp`, which the reader used to cut to
    // `_bc` and then pass a `bcmp` ban.
    let mut cut = synthetic_macho();
    cut[52..56].copy_from_slice(&10_u32.to_le_bytes());
    // The table claims more entries than the file holds.
    let mut short = synthetic_macho();
    short[44..48].copy_from_slice(&40_u32.to_le_bytes());
    for (name, bytes, banned, problem) in [
        ("cut.macho", cut, "bcmp", "no terminator"),
        ("short.macho", short, "memcmp", "lists 40 entries"),
    ] {
        let path = dir.join(name);
        fs::write(&path, bytes).unwrap();
        gate(&["linked", "--forbid-symbol", banned, path.to_str().unwrap()])
            .expect_exit(2)
            .expect_text(problem)
            .expect_text("artifact symbol-closure rules cannot be verified");
    }
}
