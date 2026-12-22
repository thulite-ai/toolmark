<h1 align="center"><img src="docs/assets/first-run.svg" alt="toolmark · Which bytes stayed zero? Bytes proven zero in the caller buffer across four examples. Direct 32, stack copy 0, overlap 16, overwrite 24." width="900"></h1>

Four stores clear a buffer. A later write puts eight bytes back in doubt. Toolmark checks which bytes are still provably zero when the function returns.

[Download v0.3.2](https://github.com/thulite-ai/toolmark/releases/tag/v0.3.2) · [crates.io](https://crates.io/crates/toolmark) · Linux x86-64 · macOS arm64 and x86-64

**New in 0.3.2** · [Follow a byte to its recorded stores](#follow-a-byte-to-its-recorded-stores)

## First run

Run this in the [v0.3.2 source tree](https://github.com/thulite-ai/toolmark/tree/v0.3.2) with Rust installed.

```sh
cargo run --release --locked --offline -- demo --html demo.html
```

**Expected exit 0.** Open `demo.html` and select `demo_overwrite_wipe`. Only 24 of 32 bytes are proven zero. The demo catches four of its five test cases. It needs no LLVM installation.

For a real check, exit 1 means a rule failed. Exit 2 means inspection could not finish. The results apply to the selected rules and symbols.

![toolmark demo showing byte-counted wipe verification and secret-indexed S-box detection](docs/assets/terminal-toolmark.png)

## Inspect the report

Zero-dependency constant-time, fixed-address, timing-profile, and byte-counted
wipe verification gate for compiler-emitted assembly (`asm`) **and** linked
binaries (`linked`), from one policy file (`toolmark.toml`).

Use `toolmark demo --explain-wipe` for byte coverage in the terminal.

![toolmark offline interactive HTML report with byte-coverage maps and control-flow graphs](docs/assets/toolmark-report.png)

## Follow a byte to its recorded stores

In the 0.3.2 source tree, use the **First run** command here to generate the demo HTML and select offset 0 in `demo_overwrite_wipe`. Follow the overwrite link to the instruction table. Compare offset 8 or select the same byte in the stack-copy example.

The view links only stores with recorded intervals for the selected target and an unambiguous instruction row. Straight-line listings show the latest recorded store first. Branches show possible sites without assuming a unique last write. Untracked writes, alias effects and calls may have no exact link. The original coverage result remains authoritative.

## Three wipe failures that counting stores misses

Counting zeroing stores (`min_wipe_ops = 4`) passes all four functions below.
`min_wipe_bytes = 32` (`wipe_target = "arg0"`) tracks exact byte intervals on
every returning path and catches every broken wipe:

| Function | What the compiled instructions do | `min_wipe_ops = 4` | `min_wipe_bytes = 32` (`arg0`) |
| --- | --- | --- | --- |
| `demo_arg_wipe` | Zeroes all 32 bytes of `*arg0` | PASS | **32/32 B — PASS (exit 0)** |
| `demo_stack_copy_wipe` | Wipes a 32-byte stack copy; `*arg0` untouched | PASS | **0/32 B — RULE FAILURE (exit 1)** |
| `demo_overlap_wipe` | Four stores overwrite the same 16 bytes twice | PASS | **16/32 B — RULE FAILURE (exit 1)** |
| `demo_overwrite_wipe` | Zeroes 32 bytes, then writes 8 non-zero bytes back | PASS | **24/32 B — RULE FAILURE (exit 1)** |

Pass `--explain-wipe` to print the byte-coverage map, lost intervals, weakest
exit, and last clobbering instruction (`█` = proven zero, `?` = not established):

```text
  symbol demo_overwrite_wipe
    min_wipe_bytes: FAILED: 24 bytes of arg0 proven zero on every path that returns; the floor is 32
      wipe map (arg0, 24/32 bytes proven zero; █ = proven zero, ? = not established):
        [0..32)  ????????████████████████████████  (24/32 B zero)
        proven zero: [8, 32)
        missing: [0, 8)
        weakest exit: <embedded:demo.s>:44: retq
        last clobber: <embedded:demo.s>:43: movq %rax, (%rdi): store not shown to be zero overwrites arg0[0..8)
```

## Catching secret-indexed S-box lookups (`fixed_addresses = true`)

A table lookup has zero divisions and zero branches, so `forbid_division` and
`no_branches` both pass. Enabling `fixed_addresses = true` requires every
memory load and store to resolve to a tracked argument pointer, stack pointer,
or fixed PC/RIP-relative static address plus a constant offset—failing closed
on register-indexed lookups and loop-stepped addresses:

```text
  symbol demo_sbox_lookup
    forbid_division: ok: 0 division instructions or division-routine calls in 3 instructions
    no_branches: ok: 0 conditional branches or indirect jumps in 3 instructions
    fixed_addresses: FAILED: 1 non-fixed or untracked memory access(es) across 1 memory operation(s) in 3 instructions

  RULE FAILURE: demo_sbox_lookup: fixed_addresses: `movzbl (%rsi,%rax,1), %eax` at <embedded:demo.s>:52 (demo.rs:65):
    memory operand `(%rsi,%rax,1)` does not resolve to a tracked argument, stack or static address plus a constant offset
```

## Quick start

```sh
cargo install --path .            # installs toolmark and cargo-toolmark
rustup component add llvm-tools   # llvm-objdump, for linked mode only
```

**Prebuilt binaries** for Linux (x86-64) and macOS (arm64, x86-64) ship with each tagged release.
Run `cargo binstall toolmark`, or download the archive and `SHA256SUMS` from the
release page and check it with `sha256sum -c SHA256SUMS --ignore-missing`.

Write `toolmark.toml`:

```toml
version = 1

[artifact]
forbid_symbols = ["memcmp", "bcmp", "__udivti3"]
require_symbols = ["mycrate::sbox::substitute"]

[[symbol]]
name = "mycrate::sbox::substitute"
forbid_division = true
no_branches = true
fixed_addresses = true
follow_calls = true               # transitively check direct callees (fail closed on external helpers)
allow_callees = ["core::hint::*"]
timing_profile = "intel-doit"     # or "arm-dit" on aarch64 (arch-checked, SHA-256-digested)

[[symbol]]
name = "<mycrate::Key as core::ops::drop::Drop>::drop"
require_wipe = true
min_wipe_ops = 4
min_wipe_bytes = 32               # or required_zero_ranges = ["0..32", "64..96"]
wipe_target = "arg0"
```

Run before LTO (`asm`), after linking (`linked`), on artifact symbol tables
(`--forbid-symbol` / `--require-symbol`), and across compiler upgrades (`compare`):

```sh
# Pre-LTO per-crate assembly (.file/.loc source lines attached automatically):
cargo rustc --release --lib -- -C codegen-units=1 --emit=asm=target/mycrate.s
toolmark asm --target x86_64-unknown-linux-gnu --explain-wipe target/mycrate.s

# Post-LTO linked binary (exact input_kind reported; optional --source-lines):
cargo build --release
toolmark linked --explain-wipe --source-lines --format sarif --evidence evidence.json target/release/myapp

# Standalone binary symbol-closure audit (ELF, Mach-O, PE, or WebAssembly; no policy file needed):
toolmark linked --forbid-symbol '*aes*' --forbid-symbol memcmp --require-symbol main target/release/myapp

# Diff two JSON reports across a compiler or LLVM upgrade (unchanged deltas suppressed; --all to list all):
toolmark compare --evidence diff.json baseline.json candidate.json
```

`cargo toolmark ...` invokes the exact same CLI. The crate has **zero**
`crates.io` dependencies (`#![forbid(unsafe_code)]`; SHA-256, JSON, TOML, and
Rust symbol demangling are built in). The only external tool is `llvm-objdump`,
and only in `linked` mode.

## Exit codes & honest claims

| Code | Verdict | Meaning |
| --- | --- | --- |
| `0` | **PASS** | Every rule held on every checked symbol, and nothing prevented complete inspection. |
| `1` | **RULE FAILURE** | At least one instruction or wipe floor broke a rule (or `compare` found a regression). |
| `2` | **INSPECTION ERROR** | Incomplete inspection (absent/ambiguous symbol, decode gap, missing disassembler, arch/profile mismatch, malformed policy). **Never a pass.** |

Every report states its exact `input_kind` (`executable`, `shared_library`,
`static_archive`, `relocatable_object`, `assembly`, or `replayed_listing`) so
`linked` mode never over-claims post-LTO executable coverage on a `.o` or `.a`.
`--format sarif` emits SARIF 2.1.0 with `executionSuccessful = false` on exit 2
so inspection gaps never masquerade as 0 alerts.

`--evidence <file>` writes a deterministic, unsigned `thulite-evidence-v1`
receipt for checks (`asm`, its alias `check`, or `linked`) and `compare`.
It binds the input bytes, policy and any report files by SHA-256. A comparison
binds the two JSON reports. Check `complete` as well as `outcome`. A rule
failure can coexist with incomplete coverage. Exit 2 yields `unknown` and
`complete: false`. The embedded demo uses `info` and exit 0, with the
intentionally failing checks in `details`.

A reachable path that runs past the last instruction of a body is an
inspection error for every rule, because the code it runs into was not
checked. A call as the last instruction is taken to be a call that does not
return. Wipe floors also fail if a path reaches an undecoded end label or
uses an unsupported system exit such as `syscall`, `sysretq` or `iretq`. Traps such as `ud2` and `brk` end the path without a return. A body
still needs a reachable return or tail call. The analysis assumes calls,
including panic calls, can return. It makes no claim about cleanup on panic,
trap termination or unwinding.

## Explore a report offline

```sh
toolmark demo --html demo.html
toolmark asm --policy tests/captures/riscv64/toolmark.toml \
  --target riscv64gc-unknown-linux-gnu --html mix.html tests/captures/riscv64/scalar.s
```

Open the resulting file locally. Select a basic block or opcode to jump to
its instructions. A `file:line` link highlights instructions sharing that
source location. Select a byte to inspect its signed offset and status.
Large ranges have 64-byte pages and a direct offset field. All styles,
scripts and SVG graphs are embedded. The report never fetches source files.

## Hardware timing profiles

`intel-doit` rejects indirect calls and jumps, memory bit tests and variable
repeat counts. A repeated store needs a proven constant count. Neither
`intel-doit` nor `arm-dit` verifies runtime enablement of
`IA32_UARCH_MISC_CTL.DOITM` or `PSTATE.DIT`.

For RV64, pair the profile with address and branch checks.

```toml
version = 1
[[symbol]]
name = "mix"
arch = "riscv64"
timing_profile = "riscv-zkt"
fixed_addresses = true
no_branches = true        # also spelled forbid_branches
forbid_division = true
```

`riscv-zkt-v2` follows the RV64 column of the
[ratified Scalar Crypto Zkt listings](https://docs.riscv.org/reference/isa/v20240411/unpriv/scalar-crypto.html#_zkt_listings).
It covers the listed integer ALU, shift, upper-immediate, multiply and
compressed operations plus Zbkb, Zbkc, Zbkx, Zkne, Zknd, Zknh, Zksed and
Zksh. **Loads, stores and all control flow fall outside the normative Zkt
data-independent execution latency (DIEL) guarantee.** The checker counts
integer loads, stores and canonical returns separately as permitted glue.
It rejects division, remainder, conditional branches, jumps and calls
(including `jal` and non-return `jalr`), and `fence`. Check linked code for
alias expansion and relaxation. The profile cannot establish silicon support,
HINT encodings, fixed addresses or cache behavior.

## Documentation & verification

- Full policy key reference, data-flow model, SARIF/`thulite-evidence-v1`
  schemas, fixtures, and verification matrix: **[`docs/REFERENCE.md`](docs/REFERENCE.md)**
- GitHub Action composite wrapper: **[`action.yml`](action.yml)**
- Local checks (all enforced in CI on Linux x86-64 and ARM64):

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked --offline -- -D warnings
cargo test --workspace --locked --offline
RUSTDOCFLAGS="-D warnings" cargo doc --locked --offline --no-deps
sh scripts/check-zero-deps.sh
sh scripts/leak-scan.sh
```

## Licence

Dual-licensed under [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT licence](LICENSE-MIT) at your option.
