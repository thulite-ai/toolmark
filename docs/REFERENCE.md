# toolmark Reference

Complete reference for `toolmark` policies, modes, artifact-kind claims,
data-flow rules, hardware timing allowlists, output formats, fixtures, and
verification coverage.

## Two modes and exact `input_kind` claims

| `input_kind` | Produced by | What a pass means | What it does **not** claim |
| --- | --- | --- | --- |
| `assembly` | `toolmark asm` | Rules held on single-crate pre-LTO assembly (`.s`). | What LTO, linker relaxation, or inlining into callers do afterwards. |
| `executable` | `toolmark linked` on ELF `ET_EXEC`/PIE or Mach-O `MH_EXECUTE` | Rules held on the symbols present in the final linked executable. | Functions inlined away or stripped (reported under `not checked`). |
| `shared_library` | `toolmark linked` on ELF non-PIE `ET_DYN` or Mach-O `MH_DYLIB`/`MH_BUNDLE` | Rules held on the symbols present in the linked shared library. | Callers in executables that link against it, or inlined functions. |
| `static_archive` | `toolmark linked` on `!<arch>` / `!<thin>` `.a` / `.rlib`, or with symbol-closure rules on a Windows `.lib` | Rules held on archive members before final linking. | Final post-LTO executable coverage. |
| `relocatable_object` | `toolmark linked` on ELF `ET_REL` or Mach-O `MH_OBJECT` `.o`, or with symbol-closure rules on a COFF `.obj` | Rules held on the object file before final linking. | Final post-LTO executable coverage. |
| `wasm_module` | `toolmark linked` on `.wasm` with symbol-closure rules | `forbid_symbols` / `require_symbols` held across imports, exports, `name` sections, and the symbols of object files. | WebAssembly bytecode disassembly. |
| `replayed_listing` | `toolmark linked` via a replay disassembler wrapper | Rules held on captured disassembler listings. | Verification of a live binary on disk. |

## Policy reference (`toolmark.toml`)

A policy starts with `version = 1` and holds `[artifact]` / top-level symbol-closure
keys and/or one or more `[[symbol]]` entries.
The reader accepts a strict subset of TOML (comments, bare keys, `[artifact]`, `[[symbol]]`,
basic/literal strings, integers, booleans, arrays of strings). Unknown keys,
duplicate overlapping entries, empty policies, or entries with no active rule
exit `2`.

### Artifact-wide keys (top-level or `[artifact]`)

| Key | Type | Meaning |
| --- | --- | --- |
| `forbid_symbols` | string array | Fail with `RULE FAILURE` (exit `1`) if any defined or undefined/imported symbol in the artifact matches any pattern (exact match or `*` glob; matches raw and demangled Rust spellings). Also available via repeatable `--forbid-symbol <pattern>`. |
| `require_symbols` | string array | Fail with `RULE FAILURE` (exit `1`) if any pattern matches zero symbols in the artifact's audited symbol table. Also available via repeatable `--require-symbol <pattern>`. |
| `allow_stripped` | bool | A stripped file does not name its internal functions, so `forbid_symbols` exits `2` on it: an ELF or Mach-O file that lost the names of its local functions, a stripped WebAssembly module, or a PE file without a COFF symbol table, also as a member of an archive. `true` accepts such a file and checks its imports and exports only. When only some functions have no name, as with hand-written assembly, the check goes on and `non_claims` says how many. Also available as `--allow-stripped`. |

### Per-symbol keys (`[[symbol]]`)

| Key | Type | Meaning |
| --- | --- | --- |
| `name` | string | Select one function by raw name, demangled Rust path (legacy or v0), or un-genericized path. Choose one of `name`, `prefix`, or `drop_impls`. |
| `prefix` | string | Select every function whose demangled name starts with this prefix (`""` selects all functions). |
| `drop_impls` | string | Select every `<path::Type as core::ops::drop::Drop>::drop` under this crate/module path (excludes `drop_in_place` glue). |
| `no_float_div` | bool | Reject floating-point division instructions (x86-64 `divss`, `divsd`, `divps`, `divpd`, `vdiv*`, x87 `fdiv*`/`fidiv*`/`fprem*`; AArch64 `fdiv`/`fdivr`; RV64 `fdiv.*`, `vfdiv.*`) and calls to routines that divide in software (`__divdf3`, `fmod`). |
| `forbid_division` | bool | Includes `no_float_div` plus integer division (`div`/`idiv`, `udiv`/`sdiv`, RV64 `div*`, `rem*`, `vdiv*` and `vrem*`) and compiler-rt/libgcc division helper calls (`__udivti3`, `__aeabi_uidiv`, `__udivei4`, etc.). |
| `forbid_mnemonics` | string array | Reject any listed mnemonic (for example `["divsd", "fdiv"]`). |
| `no_branches` or `forbid_branches` | bool | Reject conditional branches, indirect jumps (`jmp *%reg`, jump tables, non-GOT `jmp *slot(%rip)`, `br`), indirect calls (`call *%reg`, `blr`), and conditional string repeats (`repe`/`repne`). Verified linker GOT slots pass. Also enforces `forbid_vt_compare` (`memcmp`, `bcmp`, `__memcmpeq`, `wmemcmp`, `strcmp`, `strncmp`, and libc `__memcmp_*`/`__strcmp_*`/`__strncmp_*` variants). |
| `allow_loop_back_edges` | bool | With `no_branches`: accept conditional branches jumping backward inside the same body and list them. |
| `slice_ct_eq` | bool | Structural check for a scalar byte-slice equality loop with public length guards. Mutually exclusive with `no_branches`. Includes `forbid_vt_compare`. |
| `fixed_addresses` | bool | Require every reachable memory load and store to resolve on the converged fixed-point state to a tracked entry-argument pointer + constant offset, the tracked stack pointer + constant offset, or a fixed PC/RIP-relative/static symbol address. Rejects register-indexed lookups (S-box/table indexing), `xlat`, gather/scatter, pointers loaded from memory, loop-stepped pointers, and unsettled analyses (exit `1`). |
| `timing_profile` | `"arm-dit"`, `"intel-doit"`, or `"riscv-zkt"` | Apply a versioned, SHA-256-digested opcode list with selected operand checks and the glue described below. Architecture mismatch exits `2`. Always emits an explicit non-claim that allowlist membership does not prove runtime CPU mode bits (`PSTATE.DIT` / `IA32_UARCH_MISC_CTL.DOITM`) are enabled. |
| `require_wipe` | bool | Require reachable zeroing stores or verified wipe calls in the body. |
| `min_wipe_ops` | integer ≥ 1 | With `require_wipe`: minimum combined count of zeroing stores and wipe calls (default `1`). |
| `wipe_calls` | string array | With `require_wipe`: count calls to these helpers only after their own `require_wipe` entry passes in the same run (mutual cycles cannot bootstrap). |
| `min_memset_bytes` | integer ≥ 1 | With `require_wipe`: require a single proven zero fill (`memset`/`memset_explicit`/`explicit_memset`, `rep stos`, or simple counted scalar loop) of at least this many bytes. |
| `min_wipe_bytes` | integer ≥ 1 | With `require_wipe`: require at least this many distinct bytes of `wipe_target` proven zero at every reachable return or tail-call exit. |
| `required_zero_ranges` | string array | With `require_wipe`: require every listed half-open byte interval (for example `["0..32", "64..96"]` or `["-32..0"]`) of `wipe_target` to be proven zero at every reachable return or tail-call exit. |
| `wipe_target` | `"arg0"`..`"arg5"`, `"stack"`, `"any"` | With `min_wipe_bytes` or `required_zero_ranges`: target object counted (default `"arg0"`). `"any"` takes the object with the most proven zero bytes at each exit, so the object may differ from one exit to the next. |
| `require_wipe_in_loop` | bool | With `require_wipe`: require a counted zero store or wipe call on a reachable control-flow cycle. |
| `require_call_in_loop` | string | With `require_wipe`: require a counted call to this specific helper on a reachable cycle. |
| `min_barriers` | integer | With `require_wipe` (`asm` mode only): minimum matched inline-assembly barrier marker pairs (`#APP`/`#NO_APP`, `//APP`/`//NO_APP`, `InlineAsm Start`/`End`). |
| `allow_inlined` | bool | Allow the symbol to be absent from the input (reported under `not checked` instead of exit `2`). |
| `all_matches` | bool | With `name`: check every function the name matches instead of failing as ambiguous. |
| `follow_calls` | bool | Transitively inspect direct call and tail-call targets under the same constant-time rules (cycle-protected, depth-bounded to 16), failing closed on unchecked external or indirect targets not matching `allow_callees`. Code that the compiler split off from the function is checked without it (see below). |
| `allow_callees` | string array | With `follow_calls = true`: exact names or `*` glob patterns for known-safe external callees exempted from transitive inspection. |
| `mode` | `"asm"` or `"linked"` | Scope this entry to one mode. |
| `arch` | `"x86_64"`, `"aarch64"` or `"riscv64"` | Scope this entry to one architecture. |

## CLI subcommands & output formats

- **`toolmark asm --policy <file> --target <triple> [--explain-wipe] <file.s>...`**
  Also spelled `toolmark check`. Reads compiler-emitted AT&T x86-64, AArch64
  or RV64 assembly. Automatically parses
  `.file` and `.loc` directives (DWARF 4 & 5) when present to attach
  `source_file` and `source_line` to rule failures.
- **`toolmark linked [--policy <file>] [--target <triple>] [--objdump <path>] [--forbid-symbol <pat>]... [--require-symbol <pat>]... [--explain-wipe] [--source-lines] <artifact>`**
  Disassembles ELF64 or 64-bit Mach-O binaries with `llvm-objdump`, or reads
  the symbol tables of ELF, Mach-O, PE, COFF object, static archive, Windows
  import library and WebAssembly files directly for symbol-closure rules
  (`forbid_symbols` / `require_symbols`). Those runs take the target from the
  file, and a `--target` that disagrees with it exits `2`. Passing
  `--source-lines` invokes `llvm-objdump -d -r -z --line-numbers` to attach
  debug source `file:line` locations without relaxing strict byte-coverage
  contiguity checks, and emits a diagnostic warning if no DWARF line info is
  present.
- **`toolmark compare [--all] [--format text|json] [--report <file>] [--evidence <file>] <old-report.json> <new-report.json>`**
  Diffs two schema 1 JSON reports across a compiler/LLVM upgrade, reporting
  newly failing rules, wipe-byte regressions, newly inlined/omitted symbols,
  fixed rules, and per-symbol instruction-count deltas (unchanged `N -> N (0)`
  symbols are suppressed by default unless `--all` is given). Rules on
  symbol names appear as `whole artifact`, and the second function of one name
  as `name (2)`. Exits `0` on no
  regressions, `1` when any regression is detected, and `2` on invalid inputs.
- **`toolmark demo [--explain-wipe] [--html <file>] [--format text|json|sarif] [--report <file>] [--evidence <file>]`**
  Runs the live inspection engine on five embedded x86-64 functions (32/32
  clean wipe, 0/32 stack-copy wipe, 16/32 overlapping wipe, 24/32 overwritten
  wipe, and secret-indexed S-box lookup) with zero LLVM required. Prints a
  concise 5-row `held`/`caught` summary table by default; pass `--explain-wipe`
  for full byte-coverage maps.
- **`--format json` / `--json`**: Schema 1 JSON including `input_kind`,
  `claim`, `non_claims`, `caller_supplied_provenance` (separated from
  `observed`), structured `wipe_coverage` byte intervals (`zero_intervals`,
  `required_intervals`, `missing_intervals`, `weakest_exit`, `last_clobber`,
  `ascii_map`), `instruction_count`, and finding `source_file`/`source_line`.
- **`--format sarif`**: SARIF 2.1.0 with `runs[0].invocations[0].executionSuccessful = false`
  and error-level `toolExecutionNotifications` whenever any inspection error
  occurs (exit `2`), so incomplete runs never look like 0 alerts.
- **`--html <file>`** writes an offline report for `asm`, `check`, `linked` or
  `demo`. Each graph uses the same intraprocedural exits and branch targets as
  the wipe analysis. Calls may return. Links refer only to local instruction
  rows. Source annotations require debug locations. The heatmap uses the
  weakest exit for a byte floor or the intersection across exits for exact
  ranges. A byte floor counts distinct bytes and does not require a particular
  interval. Unproven bytes can exist even when a floor passes.
- **`--evidence <file>`** emits exactly eleven fields in `thulite-evidence-v1`.
  They are `schema`, `tool`, `tool_version`, `command`, `outcome`, `complete`,
  `exit_code`, `subjects`, `claims`, `non_claims` and `details`. A check places
  its schema 1 report in `details`. A comparison places its diff there.
  Subjects sort by `role`, `name` and lowercase `sha256`. Roles include
  `assembly`, `binary`, `policy`, `baseline_report`, `candidate_report`,
  `report` and `html`. The receipt itself is unsigned. Require
  `outcome = "pass"` and `complete = true` for a clean gate. Other outcomes
  are `fail`, `unknown` and `info` (demo). A failed comparison describes
  regressions between reports and does not authenticate either input.

## Instruction scope

Both readers keep GNU x86 prefix chains for diagnostics and classify the base
opcode. Unknown leading tokens before instructions cause inspection errors.
`fixed_addresses` rejects unmodeled opcodes, indirect jumps and calls,
register-indexed memory bit tests, untracked string pointers, implicit or
extended state accesses, and unresolved cache or maintenance operands.
`intel-doit` rejects memory bit tests even with an immediate index, all
indirect jumps and calls, and variable-count string repeats. The accepted
`rep stos*` forms need a straight-line immediate count. `rep movs*` is outside
the Intel opcode list.

The RV64 reader accepts little-endian ELF and GNU assembly, ABI and numbered
register names, local labels and 16/32-bit LLVM disassembly. The
[Scalar Crypto 1.0.1 Zkt tables](https://docs.riscv.org/reference/isa/v20240411/unpriv/scalar-crypto.html#_zkt_listings)
supply the RV64 normative list for `riscv-zkt-v2`. Its digest covers the version
and listed mnemonics. ALU aliases are identified separately. Integer loads
and stores (including compressed forms) and canonical returns (`ret`, `jr ra`,
`c.jr ra` or `jalr zero,0(ra)`) are allowed as glue. Memory and control flow
have no normative Zkt DIEL guarantee. Use `fixed_addresses` and `no_branches`
(`forbid_branches`) alongside this profile. Other control transfers, fences,
division and remainder fail the profile. RV64 byte tracking supports
base-plus-immediate integer accesses and simple pointer copies and offsets.
The operation floor counts direct zero-register stores. RV64 `slice_ct_eq`
and `min_memset_bytes` are unsupported and cause exit 2.

### Which code belongs to a function

Compilers do not always keep a function in one piece. They move code that
rarely runs to another section, and they share code between functions. The
rules for `f` cover this code too:

- **Parts.** A jump or branch from `f` into code elsewhere makes that code a
  part of `f`, unless another function starts there. `f.cold`, `f.__part.1` and
  `f.eh` are parts of `f` by their name, also when only a jump table leads to
  them. The report gives the place of each part.
- **Split-off functions.** `f` calls `f.part.0`, `f.extracted` and the
  `OUTLINED_FUNCTION_*` of LLVM. The constant-time rules of `f` hold for them as
  well, reported as the check `split_code`.
- **Changed copies.** `f.constprop.0`, `f.isra.0`, `f.specialized.1` and
  `f.clone.0` are copies that callers use in place of `f`. A copy that no policy
  entry checks is a warning.

A jump to the start of another function is a tail call. `follow_calls` covers
those.

`toolmark asm` reads what compilers write. What it does not follow is an
inspection error for the function around it: bytes from a data directive, a
macro, `.rept`, `.if`, an unknown directive, a switch to another syntax or to
code that is not 64-bit, a `.size` that ends somewhere else, and a branch to a
label that the file does not have. A name that stands for one of several
functions, picked when the program starts (`@gnu_indirect_function`), is an
error as well. Name those functions instead.

### What a call reaches in a finished file

The disassembly of a finished file gives a call as an address. `toolmark linked`
turns the address back into a name, because some rules know a routine such as
`memcmp` or `__udivti3` by its name:

- An address in the file has the name that the symbol table gives it.
- A call to another file goes through a small stub or a slot that the dynamic
  linker fills. The dynamic relocations of an ELF file (`.plt`, `.plt.sec`) and
  the indirect symbol table of a Mach-O file (`__stubs`, `__got`) name them.
  For RISC-V, whose slots have the relocations of ordinary pointers, those in
  the section `.got` count.
- AArch64 and RISC-V code can make an address in two instructions, such as
  `auipc` and `jalr`. Both are read together.
- An AArch64 call reaches 128 MB. The linker sends one that goes further through
  a few instructions of its own, such as `__AArch64ADRPThunk_memcmp` or
  `_memcmp.thunk.0`. It counts as a call to `memcmp`.

A jump to code that the file does not name is an inspection error, since that
code could belong to the function. A call to such code is a warning in entries
with constant-time rules. So is a jump to a stub, or to an address where the
list of functions in a Mach-O file says that one starts.

Some files need another way:

- **Universal macOS files** hold one program for each processor. `--target`
  picks the one whose instructions are checked. Rules about names cover all.
- **RISC-V object files built with linker relaxation** name all their labels
  `.L0 `, so a branch cannot be followed. Check the linked file.
- **macOS for x86-64**: compilers place jump tables between the functions, and a
  function with one is an inspection error. Check its assembly with
  `toolmark asm`.

## Data-flow model & explicit limitations

The forward data-flow pass (`min_wipe_bytes`, `required_zero_ranges`,
`fixed_addresses`) operates intraprocedurally on one symbol body:

- **Pointers tracked:** entry argument registers (`%rdi`..`%r9`, `x0`..`x5`, `a0`..`a5`),
  entry stack pointer (`%rsp`, `sp`) across constant shifts, `push`/`pop`,
  `leave`, and power-of-two frame alignment, plus fixed PC/RIP-relative and
  static/GOT addresses (`disp(%rip)`, `adrp`+`:lo12:`/`@PAGEOFF`, `%fs:const`).
- **Overwrites & aliasing:** a non-zero store removes its byte interval and
  drops bytes counted for potentially aliasing argument objects. A non-zero
  store to an untracked address drops all counted bytes. Any non-fill call
  drops all counted bytes and drops counted stack bytes below the stack
  pointer. Repointing the stack pointer to a non-frame value forgets every
  stack position and counted stack byte.
- **Control flow:** meets intersect proven-zero spans and require identical
  register derivations at join points. A loop-stepped pointer is dropped at
  the loop back-edge and fails closed under both `min_wipe_bytes` and
  `fixed_addresses`. Traps (`ud2`, `brk`) do not return and are not measured as
  returning exits. Panic calls are treated as potentially returning. Cleanup
  on panic termination, traps and unwinding is outside the claim. Fallthrough
  off the end, branches to an end label and system exits (`syscall`, `sysret*`,
  `iret*`) provide no proven bytes, even if a different return is fully wiped.
- **Not modelled (explicit non-claims):** memory contents (spilled/loaded
  pointers fail closed), x87/MMX/SVE/masked AVX-512 stores, `dc zva` block
  sizes, arguments past the sixth, asynchronous signal frames, CPU mode bits
  (`PSTATE.DIT`, `IA32_UARCH_MISC_CTL.DOITM`), cache hierarchies, and
  speculative execution. `toolmark` is a machine-code regression gate, not a
  formal constant-time proof.

## Relation to `cargo-checkct`

[`cargo-checkct`](https://github.com/Ledger-Donjon/cargo-checkct) drives Binsec
symbolic execution on `#![no_std]` drivers (requiring Binsec, OCaml, and pinned
nightly Rust). `toolmark` is a zero-dependency regression gate covering pre-LTO
assembly and linked binaries on stable Rust (1.96+), failing closed (exit `2`)
on every inspection gap and combining structural rules, fixed-address memory
checking, versioned hardware timing allowlists, and byte-interval wipe tracking.

## Fixtures, captures, and verification matrix

- `tests/captures/riscv64/scalar.s` and the corresponding `llvm-objdump`
  symbol table and disassembly (`-d -r -z -M no-aliases`) exercise RV64GC
  with Zkne, Zknh and Zbkc in both modes. The `mix` function passes.
  The `reduce` function contains a compressed branch, division and remainder.
- `tests/captures/split` and `tests/captures/linked` hold small programs that
  GCC and LLVM split, and finished files for Linux and macOS whose calls lead to
  other files. `tests/split.rs` and `tests/linked.rs` say how each was built.

- **`fixtures/`**: fat-LTO x86-64 workspace (`clean`, `leaky-div`,
  `secret-branch`, `elided-wipe`, `inlined`) tested live in `tests/live_linked.rs`
  and from captured ELF/Mach-O AArch64 listings in `tests/aarch64_captures.rs`.
- **`fixtures/pq/`**: standalone zero-dep probes for ML-KEM Barrett division,
  ML-DSA masking, Keccak/HMAC zero fills, slice equality, byte floors
  (`floors.rs`), and S-box `fixed_addresses` + `required_zero_ranges`
  (`sbox.rs`). Verified live on x86-64 Linux (`tests/pq.rs`, `tests/upgrades.rs`)
  and from Rust 1.100.1 captures for both `x86_64-unknown-linux-gnu` and
  `aarch64-unknown-none-softfloat` (`tests/floor_captures.rs`, `tests/upgrades.rs`,
  regenerated by `scripts/regen-floor-captures.sh` and
  `scripts/regen-sbox-captures.sh`).
- **`examples/subtle-demo/`**: fat-LTO `subtle` 2.6.1 consumer (`tests/subtle_demo.rs`).
- **CI**: pinned `actions/checkout`, running on Linux x86-64 (`ubuntu-24.04`,
  Rust 1.96.0 and 1.100.1) and Linux ARM64 (`ubuntu-24.04-arm`, Rust 1.100.1).
  Windows PE and COFF files are read for symbol-closure rules only.
