# toolmark

Check named functions for division instructions, conditional branches, and
missing wipes, in the assembly a compiler emits **and** in the final linked
binary, from one policy file. `fixture_reduce` in this captured AArch64
assembly divides and branches, so the check exits 1.

```console
$ toolmark asm --policy reduce.toml --target aarch64-unknown-none-softfloat leaky-div.s
toolmark 0.2.0
mode: asm
claim: pre-LTO: this run read compiler-emitted assembly of single crates. It says nothing about what link-time optimization and inlining into callers do afterwards.
target: aarch64-unknown-none-softfloat (aarch64)
input: leaky-div.s
input sha256: 191410a68f1bbce1a0c5e2ce435055b984b4fcd316c58c188a98dbe509ed8430
assembly dialect: ELF for aarch64
policy: reduce.toml
policy sha256: e7cf855331f2d1133586b0baa224015a5ad4a8f7e00a614678c28782a6b9e666

checked (asm claims, 1 symbols):
  symbol fixture_reduce
    policy: `fixture_reduce` (policy line 3)
    resolved: leaky-div.s:233..248 (8 instructions)
    forbid_division: FAILED: 1 division instructions or division-routine calls in 8 instructions
    no_branches: FAILED: 1 conditional branches or indirect jumps in 8 instructions
    forbid_vt_compare: ok: 0 variable-time comparison calls or tail calls

rule failures (2):
  RULE FAILURE: fixture_reduce: forbid_division: `udiv x8, x0, x1` at leaky-div.s:237: integer division instruction
  RULE FAILURE: fixture_reduce: no_branches: `cbz x1, .LBB4_2` at leaky-div.s:236: conditional branch

result: RULE FAILURE: 2 instruction(s) break a rule. (exit 1)
$ echo $?
1
```

`leaky-div.s` is `tests/captures/aarch64-elf/leaky-div.s` (Rust 1.100.1,
`aarch64-unknown-none-softfloat`). `reduce.toml` is:

```toml
version = 1

[[symbol]]
name = "fixture_reduce"
forbid_division = true
no_branches = true
```

The same policy on `tests/captures/aarch64-elf/clean.s` reports PASS and
exits 0. A run ends in one of three ways: pass, rule failure, or inspection
error.

Constant-time code is written in a high-level language and shipped as machine
code, and the compiler and the linker are free to change it in between. A
selection written with masks can come out as a branch. A division by a
constant can become a division by a register after a refactor. A buffer wipe
can be deleted as a dead store. `toolmark` reads the instructions that
were actually produced and fails the build when a named function breaks a
rule.

It has no dependencies. SHA-256, the policy reader and Rust symbol demangling
are part of the crate. The one external tool it runs is `llvm-objdump`, and
only in linked mode.

## Two modes, two different claims

| | `asm` | `linked` |
| --- | --- | --- |
| Reads | `.s` files the compiler wrote for single crates | the final executable, shared library, static library or object file |
| When | before link-time optimization | after linking and link-time optimization |
| Sees | every function of the crate, under its own name | only the symbols that still exist in the artifact |
| A pass means | the rules held in each crate's own code | the rules held in the code that ships, for the symbols found there |
| Does not show | what LTO and inlining into callers do later | functions that were inlined away (they are reported as not checked) |

The two are not interchangeable and the report never merges them. Every
report starts with a `claim:` line that says which one it is, and a pass ends
with "This is a pre-LTO claim only." or "This is a linked-artifact claim
only."

Use `asm` as the per-symbol authority for a library: every function is
present, so nothing can hide by being inlined. Use `linked` on the thing you
ship, because fat LTO re-optimizes the whole program and a per-crate check
cannot see the result.

## Relation to cargo-checkct

[`cargo-checkct`](https://github.com/Ledger-Donjon/cargo-checkct) (Ledger Donjon)
drives Binsec on release binaries of `#![no_std]` drivers. Each `#[checkct]`
entry point is checked, by symbolic execution, for secret-dependent control
flow and memory access, and optionally for multiplication and division. The
targets Binsec covers today are bare-metal thumb, riscv32, and
`x86_64-unknown-linux-gnu` with a baseline `cpuid` model. The tool needs
Binsec, an OCaml toolchain and a pinned nightly Rust. When Binsec cannot
decide a path, `--skip-unknown` controls whether that path fails the run.

`toolmark` is a zero-dependency regression gate with two separate claims:
`asm` on the compiler's pre-LTO assembly, and `linked` on `llvm-objdump` of the
final artifact. A gap in either inspection is exit 2, so a missing symbol, a
decode hole or a missing disassembler is never a pass. Wipe rules include a
byte-counted floor (`min_wipe_bytes`) of one object on every path that returns.
The gate checks the instructions of the symbols the policy names; it does not
carry out Binsec's symbolic proof.

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | **PASS.** Every rule held on every symbol that was checked, and nothing kept the gate from checking what the policy asks for. |
| `1` | **RULE FAILURE.** At least one instruction breaks a rule. The report names the symbol, the rule, the instruction and its address (or file and line). |
| `2` | **INSPECTION ERROR.** No rule was seen broken, but the inspection is incomplete, so no pass is claimed. |

Exit 2 covers everything that would otherwise be a silent gap:

- a policy symbol is not in the input and is not marked `allow_inlined`;
- a name matches more than one function;
- the disassembly of a symbol has a gap, stops short of the symbol's size,
  or holds bytes that did not decode as instructions;
- the symbol table names no function (a stripped binary);
- `llvm-objdump` is missing, fails, or prints a warning;
- the policy is malformed, or no entry in it applies to the run;
- the artifact does not match the target, or is in a format the gate does not
  read;
- nothing was checked at all;
- the command line cannot be acted on.

When a run has both a broken rule and an inspection error, it exits 1 and
lists both.

## Quick start

```sh
cargo install --path .            # installs toolmark and cargo-toolmark
rustup component add llvm-tools   # llvm-objdump, for linked mode
```

Write a `toolmark.toml` next to your `Cargo.toml`:

```toml
version = 1

[[symbol]]
name = "mycrate::field::select"
forbid_division = true
no_branches = true

[[symbol]]
name = "<mycrate::Key as core::ops::drop::Drop>::drop"
require_wipe = true
min_wipe_ops = 4
min_wipe_bytes = 32       # 32 distinct bytes of *self (arg0) zero at every return
```

Before LTO, on the crate's own assembly:

```sh
cargo rustc --release --lib -- -C codegen-units=1 --emit=asm=target/mycrate.s
toolmark asm --target x86_64-unknown-linux-gnu target/mycrate.s
```

After linking, on the artifact you ship (build it with your own release
profile; keep its symbol table):

```sh
cargo build --release
toolmark linked target/release/myapp
```

`cargo toolmark asm ...` and `cargo toolmark linked ...` are the same program.
It builds with Rust 1.96 or later.
`--policy FILE` names a policy other than `./toolmark.toml`, and
`--report FILE` also writes the report to a file. `--format json` and `--json`
write that same report as JSON with `"schema_version": 1`: the mode, the exact
`claim` string, each input SHA-256, the policy SHA-256, the target triple, and
in linked mode the disassembler's path, version and invocations. `coverage`
lists `checked`, `allowed_inlined_omitted`, `out_of_scope` and `incomplete`.
Findings and inspection errors are arrays. `--compiler-provenance <TEXT>` stores
that text in `caller_supplied_provenance`. Observed digests, facts and
disassembler output stay under `observed`. The field holds the flag's text; the
tool does not read compiler flags out of the binary or the assembly.

In linked mode a function has to keep a symbol of its own to be checked. The
usual way is a small harness (or your real binary) whose boundary functions
are `#[inline(never)]`; the fixtures in `fixtures/` are written that way.

## What a report holds

Both samples use Rust 1.100.1 and LLVM 23.1.5 on x86-64 Linux. This
excerpt shows the regressed `leaky-div` fixture with shortened paths.

```text
toolmark 0.2.0
mode: linked
claim: linked: this run read the disassembly of the final linked artifact, after link-time optimization. It covers only the symbols that still exist there.
target: x86_64-unknown-linux-gnu (x86_64)
input: target/release/consumer-leaky-div
input sha256: e35d4f969c6db9a8e43ab0e8a800a05a2ce90cc2a825ec678cf8a55d22f67c70
file format: elf64-x86-64 (1 file or archive member(s))
target source: the host of rustc; pass --target to state it
disassembler: .../bin/llvm-objdump (LLVM version 23.1.5-rust-1.100.1-stable)
disassembler runs: --syms, --dynamic-reloc (read), -d -r -z
policy: fixtures/toolmark.toml
policy sha256: 63472937075e9d48a26c6d9b6cdbe4cf161b238c2df63e56c6c51890c56b8104

checked (linked claims, 7 symbols):
  ...
  symbol fixture_reduce
    policy: `fixture_reduce` (policy line 15)
    resolved: 0x101e0..0x10213 (51 bytes, 19 instructions, size from the symbol table) in .text
    forbid_division: FAILED: 2 division instructions or division-routine calls in 19 instructions
    no_branches: FAILED: 2 conditional branches or indirect jumps in 19 instructions
    forbid_vt_compare: ok: 0 variable-time comparison calls or tail calls
  symbol fixture_mix_and_wipe
    policy: `fixture_mix_and_wipe` (policy line 21)
    resolved: 0x10150..0x101d1 (129 bytes, 24 instructions, size from the symbol table) in .text
    forbid_division: ok: 0 division instructions or division-routine calls in 24 instructions
    no_branches: ok: 0 conditional branches or indirect jumps in 24 instructions
    forbid_vt_compare: ok: 0 variable-time comparison calls or tail calls
    require_wipe: ok: 4 zeroing stores and 0 wipe calls observed; the floor is 4
      zeroing store at 0x101ac: movq $0x0, -0x8(%rsp)
      zeroing store at 0x101b5: movq $0x0, -0x10(%rsp)
      zeroing store at 0x101be: movq $0x0, -0x18(%rsp)
      zeroing store at 0x101c7: movq $0x0, -0x20(%rsp)
  ...

rule failures (4):
  RULE FAILURE: fixture_reduce: forbid_division: `divq %rsi` at 0x101f6: integer division instruction
  RULE FAILURE: fixture_reduce: forbid_division: `divl %esi` at 0x10201: integer division instruction
  RULE FAILURE: fixture_reduce: no_branches: `je 0x10206` at 0x101e3: conditional branch
  RULE FAILURE: fixture_reduce: no_branches: `je 0x101fd` at 0x101ef: conditional branch

result: RULE FAILURE: 4 instruction(s) break a rule. (exit 1)
```

The report binds its result to the SHA-256 of every inspected file and of the
policy, the target triple, the file format, the disassembler's version, the
range each symbol resolved to, and the instructions each wipe result rests
on. A symbol that was absent and allowed to be is listed under
`not checked`; policy entries that belong to the other mode or another
architecture are listed under `policy entries outside this run`.

## The `toolmark.toml` policy

The file starts with `version = 1` and holds one `[[symbol]]` entry per
function (or group of functions).

| Key | Type | Meaning |
| --- | --- | --- |
| `name` | string | One function. Choose one of `name`, `prefix`, or `drop_impls`. |
| `prefix` | string | Every function whose name starts with this text. `""` selects every function in the input. |
| `drop_impls` | string | Every demangled `<path::Type as core::ops::drop::Drop>::drop` under this crate or module path. Applies to the implementing type, excluding similarly named modules and `drop_in_place` glue. |
| `no_float_div` | bool | Reject floating-point division alone (x86-64 `divss`, `divsd`, `divps`, `divpd`, `vdiv*`, x87 `fdiv`, `fdivp`, `fdivr`, `fdivrp`, `fidiv`, `fidivr`; AArch64 `fdiv` and SVE `fdivr`). |
| `forbid_division` | bool | Includes `no_float_div`. Also fail on an integer division instruction (`div`, `idiv` on x86-64; `udiv`, `sdiv` on AArch64) and on a call to a division routine of the compiler's support library (`__udivti3`, `__umodti3`, `__aeabi_uidiv` and the like). |
| `forbid_mnemonics` | array of strings | Fail on any of these mnemonics, for example `["divsd", "fdiv"]`. |
| `no_branches` | bool | Fail on a conditional branch (`jcc`, `loop`; `b.cond`, `cbz`, `cbnz`, `tbz`, `tbnz`), an indirect jump (`jmp *%reg`, a jump table, mutable `jmp *slot(%rip)`, `br`), and an indirect call (`call *%reg`, mutable `call *slot(%rip)`, `blr`). Verified linker GOT slots (`*sym@GOTPCREL(%rip)` or resolved dynamic-relocation slots) are fixed targets. Calls and tail calls to `memcmp`, `bcmp`, `__memcmpeq`, `wmemcmp`, `strcmp`, `strncmp` and the C library's `__memcmp_*`, `__strcmp_*` and `__strncmp_*` variants (such as `__memcmp_avx2_movbe`) still fail as `forbid_vt_compare`. |
| `slice_ct_eq` | bool | Check a scalar byte-slice equality loop with public length guards. Use instead of `no_branches`. Includes the comparison-helper ban. |
| `allow_loop_back_edges` | bool | With `no_branches`: accept a conditional branch back to an earlier instruction of the same symbol, and list it. |
| `require_wipe` | bool | Require zeroing stores or wipe calls in the body. |
| `min_wipe_ops` | integer ≥ 1 | With `require_wipe`: the least number of zeroing stores and wipe calls together. Default 1. |
| `wipe_calls` | array of strings | With `require_wipe`, count calls to these helpers only after their own `require_wipe` entry passes in the same run. |
| `min_memset_bytes` | integer ≥ 1 | With `require_wipe`, require one reachable, proven zero fill of at least this many bytes. |
| `min_wipe_bytes` | integer ≥ 1 | With `require_wipe`, require at least this many distinct bytes of `wipe_target` to be proven zero on every path that returns. See below for what is counted. |
| `wipe_target` | `"arg0"` … `"arg5"`, `"stack"` or `"any"` | With `min_wipe_bytes`: the object counted. `"argN"` is the memory the N-th integer argument register pointed to on entry (`%rdi`, `%rsi`, `%rdx`, `%rcx`, `%r8`, `%r9`; `x0` to `x5`). `"stack"` is the function's own frame. `"any"` is whichever one of these has the most counted bytes. Default `"arg0"`. |
| `require_wipe_in_loop` | bool | With `require_wipe`, require a counted store or call on a reachable control-flow cycle. |
| `require_call_in_loop` | string | With `require_wipe`, require a counted call to this specific helper on a reachable cycle. This also lists the helper. |
| `min_barriers` | integer | With `require_wipe`, `asm` mode only: the least number of matched inline-assembly marker pairs (`#APP`/`#NO_APP`, `//APP`/`//NO_APP`, or `InlineAsm Start`/`InlineAsm End`) in the body. |
| `allow_inlined` | bool | The symbol may be absent. It is then reported as "not present in linked artifact, not checked" and the run can still pass. Default `false`: absence is an inspection error. |
| `all_matches` | bool | With `name`: check every function the name matches. Default `false`: more than one match is an inspection error. |
| `mode` | `"asm"` or `"linked"` | Apply the entry in this mode only. |
| `arch` | `"x86_64"` or `"aarch64"` | Apply the entry to this architecture only. |

An entry must turn at least one rule on. Unknown keys, wrong value types, two
entries that would both apply to the same name, and a policy with no entries
are errors (exit 2).

`mode` and `arch` exist because a floor is a fact about one build. The same
function may wipe with eleven stores before LTO on x86-64 and with two on
AArch64, so give each its own entry:

```toml
[[symbol]]
name = "mycrate::Scratch::clear"
mode = "linked"
arch = "x86_64"
require_wipe = true
min_wipe_ops = 11

[[symbol]]
name = "mycrate::Scratch::clear"
mode = "linked"
arch = "aarch64"
require_wipe = true
min_wipe_ops = 2
```

The policy reader takes a strict subset of TOML: comments, bare keys,
`[[symbol]]` headers, strings (`"..."` with `\"`, `\\`, `\n`, `\t`, `\r`, or
`'...'`), integers, booleans and arrays of strings. Anything else (dotted
keys, inline tables, multi-line strings, floats, dates) is refused with a
line number.

### How names match

A `name` matches a symbol by any of these spellings:

- the raw symbol name (`fixture_ct_select`, `_ZN8ct_prims10wipe_limbs17h...E`);
- the demangled Rust path, without the hash (`ct_prims::wipe_limbs`,
  `<mycrate::Key as core::ops::drop::Drop>::drop`);
- for an inherent method, both `mycrate::Fe::mul` and `<mycrate::Fe>::mul`,
  so the same line works under the legacy and the v0 mangling scheme;
- the path without generic arguments (`mycrate::reduce` for
  `mycrate::reduce::<u64>`); if that matches several instantiations, name one
  in full or set `all_matches = true`;
- on Mach-O, the name without the extra leading underscore.

The gate demangles names itself and reads raw names from the disassembler,
so a name means the same in both modes. Both Rust schemes are covered: legacy
in full, v0 for paths, impls, generic arguments, common types and integer,
`bool` and `char` constants. A v0 name that uses a function-pointer or `dyn`
type, a bound lifetime or a non-ASCII identifier is not demangled and can be
named by its raw name only. Names from other languages are matched raw.

## What the rules do and do not show

- **`forbid_division`** covers integer and floating-point division and known integer division helpers. Other instructions can also have data-dependent timing.
- **`no_branches`** flags every conditional branch, whether or not it depends
  on a secret. A branch on a public length fails too, unless it is a
  loop back-edge you allowed. Indirect
  jumps and indirect calls (including non-GOT `*(%rip)` slots and AArch64
  `br`/`blr`) are flagged, and so are x86-64 string instructions that stop
  early on the data they read (`repe`, `repne`). Conditional moves, selects,
  and direct calls generally pass. The separate `forbid_vt_compare` result
  checks named calls and tail calls, including resolved GOT and PLT targets
  and Rust paths ending in a comparison helper name.
- **`slice_ct_eq`** expects the two slice lengths in the second and fourth
  argument registers, a length-mismatch guard and an empty-slice guard before
  input loads, and one conditional back-edge spanning the first load. Calls,
  in-loop exits and additional branches fail. This deliberately narrow
  shape may reject vectorized, unrolled or differently arranged clean loops.
  It cannot prove which values are public. The check is structural: it does
  not detect a loop counter that the compared data changes (through `cmov`,
  `csel` or arithmetic), so a loop that ends early that way can pass.
- **`require_wipe`** counts reachable zero stores and calls, including
  `rep stos` with a zero accumulator, `dc zva`, `bzero`, `explicit_bzero`
  and zero-fill `memset`. A listed helper needs an unambiguous raw target
  and passing wipe evidence of its own. Entries can appear in either order.
  Mutual calls alone cannot satisfy either helper. Reachability starts at
  function entry and follows fallthrough and resolved local jumps. A loop
  check requires a path back to the wipe itself. Neither check proves that
  every execution wipes every element.
- **`min_memset_bytes`** takes the largest single proven zero fill. For
  `memset`, `memset_explicit`, `explicit_memset` and
  `compiler_builtins::mem::memset`, the gate needs a zero fill and a
  constant length in the same basic block (SysV `%esi` and `%rdx`, or
  AArch64 `w1` and `x2`). It also recognizes immediate-count `rep stos`
  and a narrow set of counted scalar loops. It never adds separate fills
  together. **It cannot tell what the store overwrites.** A stack wipe
  can satisfy it even if a caller's buffer remains untouched; use
  `min_wipe_bytes` for that.
- **`min_wipe_bytes`** counts distinct bytes of one object (`wipe_target`)
  that are proven zero when the function returns or tail calls. It is a
  forward data-flow pass over the reachable instructions of the one body:
  - *Pointers.* A store counts only when its address is an argument
    register's value on entry or the stack pointer's value on entry plus a
    known constant. The pass follows register copies (callee-saved
    registers included), `lea`, `add`/`sub`/`inc`/`dec` of constants, AArch64
    `mov` and `add`/`sub` immediates, and pre- and post-indexed write-back.
    A pointer loaded from memory (a spill, or a field such as a heap
    buffer's address) is not tracked.
  - *Zero stores.* Immediate zero; a register shown to hold zero (`xor` or
    `sub` of itself, `mov $0`, AArch64 `xzr`/`wzr`); a vector register
    zeroed at the stored width (`pxor`, `xorps`, `vpxor`, `movi #0`, `fmov
    d, xzr`) stored with `movups`, `movdqu`, `vmovdqu*`, AArch64 `str q`/`stp
    q` and the like; `push $0` while the stack pointer is tracked; `stos`, and
    `rep stos` with a known `%rcx` count, with a zero accumulator and the
    direction flag clear; and a call or tail call to `memset`, `memset_explicit`,
    `explicit_memset`, `bzero` or `explicit_bzero` with a tracked
    destination, a zero fill byte and a constant length in the argument
    registers. A byte written twice counts once.
  - *Overwrites.* A store not shown to write zero takes its bytes back.
    Pointers in two argument registers may point to the same memory, so it
    also drops everything counted for the other arguments. A store of
    unknown width drops the whole object, and a non-zero store to an
    untracked address drops everything. A zero store to an untracked
    address is listed and not counted. Stack bytes at or above the stack
    pointer on entry belong to the caller and are not counted.
  - *Calls.* Any call or tail call other than the fills above drops
    everything counted, because the callee may write it, and every call
    drops counted stack bytes below the stack pointer, where the callee's
    frame goes. A function that wipes and then calls a deallocator fails;
    put the floor on the function that does the stores.
  - *The stack pointer.* `sub`/`add` of constants, `push`, `pop`, `leave`,
    `and` alignment (which starts a new frame base) and moves from a
    register that holds a frame address are followed. Any other write
    (`mov %rdi, %rsp`, `sub %rax, %rsp`, `mov sp, x8`) forgets the stack
    pointer, every register that held a frame address and every stack byte
    counted so far, even if the old value is put back later. Stores through
    them, pushes included, then count for nothing, and a later call drops
    everything.
  - *Control flow.* The pass starts at the entry and follows fallthrough
    and resolved local branches, so unreachable stores count for nothing.
    Where paths join, a byte counts only if it is counted on every incoming
    path. The floor must hold at every reachable return and tail call, and
    the report gives the smallest count. A path that ends in a trap (`ud2`,
    `brk`) or unwinds does not return and is not measured. A jump table or
    other unresolved jump measures 0. A pointer stepped in a loop is not
    tracked across the back edge, so a loop that walks a buffer counts
    nothing unless it is `rep stos` or one of the fill calls. A store inside
    a loop to a fixed offset of a pointer the loop does not change still
    counts its bytes on the paths that leave the loop after it.
  - *Not modelled:* memory contents (a value stored and loaded back is
    unknown), x87 and MMX stores, masked AVX-512 stores (listed, not
    counted), SVE stores, `dc zva`, arguments after the sixth, and
    asynchronous writes such as a signal handler's frame below the x86-64
    red zone. Every other instruction that writes memory is treated as a
    non-zero store to its address. The pass assumes the calling convention
    (System V on x86-64, AAPCS64 on AArch64), that incoming arguments do not
    point into the function's own frame, and that the fill routines do what
    their names say. Within those assumptions the count can be too low and
    is meant never to be too high.
- A call is counted only when its target is named in the input. In a linked
  x86-64 ELF file, a call through a global offset table slot is named from
  the dynamic relocations. In a linked AArch64 file such a call (an `adrp`,
  `ldr`, `blr` sequence) is not resolved and not counted, which can make a
  floor fail but cannot make it pass.

The gate does not look at memory access patterns (a table lookup indexed by a
secret passes), does not model caches or speculation, and only checks
callees selected by the policy. Code the compiler split out of a function into a
symbol of its own (a `.cold` part, an outlined function) is checked only if
the policy names that symbol too. x86-64 assembly is read in AT&T syntax,
which is what `rustc` emits by default; a file that switches to Intel syntax
is an inspection error. It is a regression gate for properties you already
established some other way. It is not a proof of constant-time behaviour.

## How linked mode resolves a symbol

1. `llvm-objdump --syms` gives each function its section, address and, on
   ELF, its size. A Mach-O symbol runs to the next symbol in its section.
   Symbols that share an address are one body with several names.
2. Each policy entry selects functions by name. None found is "not present
   in linked artifact, not checked". Several found is "ambiguous".
3. `llvm-objdump -d -r -z` is read as a stream and only the instructions in
   the selected ranges are kept, so a large binary does not need a large
   amount of memory.
4. Each range must be covered exactly: first instruction at the symbol's
   address, no gaps, last instruction ending at the symbol's end, every byte
   decoded. Otherwise the symbol is an inspection error and its rules are not
   reported as passing.

The disassembler is found in this order: `--objdump PATH`, the
`TOOLMARK_OBJDUMP` environment variable, the active Rust toolchain
(`rustup component add llvm-tools`), then `llvm-objdump` on `PATH`. Its
version goes into the report. Any warning it prints is an inspection error.

Static libraries are read member by member. The same symbol defined in two
members is ambiguous.

## The fixtures

`fixtures/` is a separate workspace built with `lto = "fat"`,
`opt-level = 3`, `codegen-units = 1`. A library crate, `ct-prims`, holds
small constant-time functions and a deliberately regressed twin of each. Five
consumer crates call it across the crate boundary from `#[inline(never)]`,
unmangled boundary functions, and are all checked against the one policy in
`fixtures/toolmark.toml`:

| Consumer | What it does | Linked result |
| --- | --- | --- |
| `clean` | masked select, compare without early exit, modulus by a constant, volatile wipe | exit 0 |
| `leaky-div` | the modulus arrives at run time, so `fixture_reduce` divides | exit 1, names `fixture_reduce` and the `div` instructions |
| `secret-branch` | `fixture_ct_select` branches on its secret bit | exit 1, names `fixture_ct_select` and the branch |
| `elided-wipe` | the wipe is an ordinary assignment, which the optimizer deletes | exit 1, `fixture_mix_and_wipe` is below its floor of 4 |
| `inlined` | `fixture_ct_select` is `#[inline(always)]` and leaves no symbol | exit 2; exit 0 with `allow_inlined = true`, listed as not checked |

`tests/live_linked.rs` builds these and runs the gate on the linked
executables with the toolchain's `llvm-objdump`. It also emits each crate's
assembly and runs `asm` mode on it.

## Offline regression probes

The standalone workspace in `fixtures/pq` has no dependencies. On x86-64
Linux, check the optimized executable with both policies and use the size
profile to reproduce the out-of-line array comparison.

```sh
cargo build --release --locked --offline --manifest-path fixtures/pq/Cargo.toml
toolmark linked --policy fixtures/pq/clean.toml fixtures/pq/target/release/pq-probes
toolmark linked --policy fixtures/pq/regressions.toml fixtures/pq/target/release/pq-probes
cargo build --profile small --locked --offline --manifest-path fixtures/pq/Cargo.toml
toolmark linked --policy fixtures/pq/array.toml fixtures/pq/target/small/pq-probes
```

The clean policy expects exit 0. Both regression runs expect exit 1.
Each probe is a function in the same executable. For example, the
`pq-mlkem-div` probe exports `pq_mlkem_div`.

| Probe | Passing case | Rejected case on Rust 1.100.1 |
| --- | --- | --- |
| `pq-mlkem-div` | Barrett quotient with modulus 3329 | Runtime modulus produces `divl %esi` |
| `pq-mldsa-branch` | Mask with an optimization barrier | Conditional decomposition produces `jbe` |
| `pq-keccak-wipe` | 200-byte state | 100-byte fill |
| `hmac-partial-wipe` | 224-byte helper | 112-byte helper and its caller both fail |
| `ct-eq-early-exit` | `ct-eq-clean` accumulates differences | A mismatch branches out of the loop |
| Array equality | XOR accumulation | `a == b` calls `bcmp` in the size profile |
| Floating-point division | — | `divsd` |

`fixtures/pq/floors.toml` (exit 0) and `fixtures/pq/floor-regressions.toml`
(exit 1) check the byte-floor probes in `fixtures/pq/src/floors.rs`:

| Probe | Policy | Result |
| --- | --- | --- |
| `floor_arg_wipe`: four zero stores to the caller's block | 32 bytes of `arg0` | 32, holds |
| `floor_second_arg_wipe`: zeroes the second argument | 32 bytes of `arg1` / `arg0` | 32, holds / 0, fails |
| `floor_stack_wipe`: wipes a stack copy, caller's block untouched | 32 bytes of `stack` / `arg0` | 32, holds / 0, fails, while `min_wipe_ops = 4` passes |
| `floor_overlap_wipe`: four stores to the same 16 bytes | 32 bytes of `arg0` | 16, fails |
| `floor_overwrite_wipe`: zeroes 32 bytes, then writes 8 non-zero | 32 bytes of `arg0` | 24, fails |
| `floor_repointed_stack`: pushes zeros through `%rsp`/`sp` aimed at the block | 32 bytes of `any` | 0, fails |
| `floor_page_wipe` / `floor_page_short`: `memset` of 4096 / 2048 bytes | 4096 bytes of `arg0` | holds / 2048, fails |

```sh
toolmark linked --policy fixtures/pq/floors.toml fixtures/pq/target/release/pq-probes
toolmark linked --policy fixtures/pq/floor-regressions.toml fixtures/pq/target/release/pq-probes
```

For example, require each emitted destructor in a module to call a checked
wipe helper inside a loop.

```toml
version = 1

[[symbol]]
drop_impls = "mycrate::buffers"
require_wipe = true
require_call_in_loop = "mycrate::clear"

[[symbol]]
name = "mycrate::clear"
require_wipe = true
min_memset_bytes = 200
```

## The `subtle` demo

`examples/subtle-demo/` is a small program that uses
[`subtle`](https://crates.io/crates/subtle) 2.6.1 (`ConstantTimeEq`,
`ConditionallySelectable`) and is built with fat LTO. Its policy checks the
three boundary functions of the program and `subtle::black_box`, the one
function of `subtle` that keeps a symbol of its own after LTO:

```sh
cargo build --release --locked --offline --manifest-path examples/subtle-demo/Cargo.toml
toolmark linked --policy examples/subtle-demo/toolmark.toml \
    examples/subtle-demo/target/release/subtle-demo
```

```text
checked (linked claims, 4 symbols):
  symbol demo_tags_equal
    policy: `demo_tags_equal` (policy line 5)
    resolved: 0xf220..0xf558 (824 bytes, 241 instructions, size from the symbol table) in .text
    forbid_division: ok: 0 division instructions or division-routine calls in 241 instructions
    no_branches: ok: 0 conditional branches or indirect jumps in 241 instructions
    forbid_vt_compare: ok: 0 variable-time comparison calls or tail calls
  ...
  symbol subtle::black_box::<u8>
    raw: _RINvCsjUogecshZPp_6subtle9black_boxhECs8cxQvWfSBl2_11subtle_demo
    policy: `subtle::black_box` (policy line 23)
    resolved: 0xea60..0xea6b (11 bytes, 3 instructions, size from the symbol table) in .text
    forbid_division: ok: 0 division instructions or division-routine calls in 3 instructions
    no_branches: ok: 0 conditional branches or indirect jumps in 3 instructions
    forbid_vt_compare: ok: 0 variable-time comparison calls or tail calls

result: PASS: every rule held on 4 symbol(s) of the linked input. This is a linked-artifact claim only. (exit 0)
```

`subtle` is a dependency of the demo only, pinned by the demo's own lock
file. `tests/subtle_demo.rs` builds it offline; if the crate was never
downloaded on your machine, run
`cargo fetch --locked --manifest-path examples/subtle-demo/Cargo.toml` once.

This shows that these four bodies, in this build, hold no division and no
conditional branch. It is not a statement about `subtle` in general.

## What was verified, and where

- **x86-64 Linux, live.** The fixture and demo tests build with fat LTO and
  disassemble the linked ELF executables. Run on Rust 1.96.0 (LLVM 22, legacy
  mangling by default) and Rust 1.100.1 (LLVM 23, v0 mangling by default).
  The clean fixture was also checked by hand when linked with mold, lld and
  GNU ld, which lay out the global offset table differently.
- **AArch64, ELF and Mach-O, from captures.** `tests/captures/` holds what
  `llvm-objdump` and `rustc --emit=asm` printed for fat-LTO builds of the same
  fixtures for `aarch64-unknown-none-softfloat` and `aarch64-apple-darwin`.
  `tests/aarch64_captures.rs` runs the real command line on them: clean,
  `udiv`, branch, missing wipe, inlined symbol, a symbol defined twice, and
  listings with a gap, a short end, undecoded bytes or no symbols.
  `scripts/regen-aarch64-captures.sh` makes the captures again. The captured
  objects are the single object fat LTO produces for each consumer's static
  library. They are relocatable files, not executables.
- **Byte floors, x86-64 and AArch64, from captures.** `tests/captures/floors/`
  holds the assembly and the object listings of the byte-floor probes built
  alone with Rust 1.100.1 for `x86_64-unknown-linux-gnu` and
  `aarch64-unknown-none-softfloat` (`scripts/regen-floor-captures.sh`).
  `tests/floor_captures.rs` runs both modes on them. The same probes run
  live in `tests/pq.rs` on x86-64 Linux.
- **Not verified:** a live run on an AArch64 or macOS host, linked AArch64
  executables, x86-64 Mach-O, and any compiler other than rustc. Windows
  (PE/COFF) is not supported. The live tests are compiled only on x86-64
  Linux.

## Checks

CI runs these checks with `RUSTUP_TOOLCHAIN` set to `1.96.0` and `1.100.1`.
Install `llvm-tools`, `rustfmt` and `clippy` for each toolchain and cache
the demo dependency as described above before running offline.

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked --offline -- -D warnings
cargo test --workspace --locked --offline
RUSTDOCFLAGS="-D warnings" cargo doc --locked --offline --no-deps
sh scripts/check-zero-deps.sh
sh scripts/leak-scan.sh
```

`check-zero-deps.sh` fails if the crate gains a dependency of any kind.
`leak-scan.sh` scans the tracked files and the author, committer and message
of every commit on every branch and tag for home directory paths, keys,
tokens and stray email addresses; point
`TOOLMARK_LEAK_EXTRA` at a pattern file kept outside the repository to scan
for names of your own.

## Licence

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT licence](LICENSE-MIT) at your option. Unless you explicitly state
otherwise, any contribution you intentionally submit for inclusion in this
work shall be dual licensed as above, without any additional terms or
conditions.
