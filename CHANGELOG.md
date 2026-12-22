# Changelog

## 0.4.0 · 2026-12-22

### Added

- `forbid_symbols` and `require_symbols` read COFF object files (also the `/bigobj` kind), Windows import libraries, Rust libraries for Windows and UEFI, and universal Mach-O files with 64-bit offsets. Every `riscv64` target name is accepted.
- Both modes check a function together with the code that the compiler placed elsewhere. `gcc -O2` moves code that rarely runs to `f.cold`, and LLVM can put each block in a section of its own. A division there used to pass `forbid_division` on `f`. The report gives the place of each part.
- `toolmark linked` checks universal macOS files. `--target` says which of the programs in the file is checked. The names in all of them count for `forbid_symbols` and `require_symbols`, also when the file holds static libraries.
- A call to code that the file does not name is a warning in an entry with constant-time rules, since those know a routine such as `memcmp` by its name. A jump to such code is an inspection error, unless the file still says that a function or a stub starts there, as a stripped Mach-O file does. That is a call as the last step, and also a warning.
- Functions that the compiler split off and that a checked function calls, such as `f.part.0` and `OUTLINED_FUNCTION_3`, are held to the same constant-time rules (`split_code`). A changed copy such as `f.constprop.0` that no policy entry checks is a warning.

### Fixed

- Names with a module such as `error`, `debug` or `group` are shown as they are. `mycrate::error::handle` used to be printed as `mycrate\u003a:error\u003a:handle` in every report.
- A name cannot give commands to the CI runner that shows the log. Reports already covered `##[error]` in text; a JSON or SARIF report on standard output and the form `##vso[...]` of Azure Pipelines are now covered too. Characters that show as nothing, such as zero-width spaces, are printed as escapes.
- A report that cannot be written to standard output is now an inspection error with exit code 2, and `--evidence` says `unknown`. On a full disk the command used to stop with a panic message and status 101. A reader that leaves early, such as `head`, does not change the exit code.
- A command line that is refused, for example for a misspelled option, turns an older receipt at its `--evidence` path into `unknown`. It used to stay there and say `pass`.
- An option that takes no value refuses one. `--json=false` used to print JSON.
- `--report`, `--html` and `--evidence` never replace an input file. `toolmark linked --report app app` used to write its report over the program it had just checked. Two outputs that name one file, and an output option without its path, are inspection errors too: `--html --evidence r.json` used to write a file called `--evidence`.
- An argument that is not UTF-8, such as an oddly named file that `*.s` picks up, is an inspection error with exit code 2. It used to stop with a panic message and status 101.
- AArch64 `movi v0.4s, #0, msl #8` no longer counts as zero. It shifts ones in and leaves 0xff in each lane.
- AArch64 `mov v0.s[1], wzr` and other single-lane moves no longer mark the whole vector register as zero. A later `str q0` could count 16 zero bytes when only 4 were written.
- AArch64 register-offset addresses with `sxtw` now sign-extend the index. A negative index held in a `w` register was read as a large positive offset, so a store that overwrote wiped bytes was not seen.
- Byte wipe floors now drop every counted byte at an instruction the model does not know. Before, such an instruction only cleared the register it named last, so `maskmovdqu` and `movdir64b` stores through %rdi, `rdpkru` writing %eax and %edx, FEAT_MOPS `setp`/`setm`/`sete` and `ld64b` could leave a floor passing.
- A body whose last reachable instruction runs into the next function, such as `f: nop` followed by `g: divq %rcx`, is now an inspection error. Before, `forbid_division` and `no_branches` passed `f` though a call to it runs the code of `g`. A call as the last instruction still ends a body.
- `forbid_division` now catches the SVE reversed integer divisions `sdivr` and `udivr`, division and remainder in RISC-V vector code (`vdivu`, `vrem`) and x87 `fprem`. It also catches the routines that divide floating-point numbers in software (`__divdf3`, `fmod`) and integers of any width (`__udivei4`). `no_float_div` catches the floating-point ones.
- `no_branches` now catches conditional branches in AArch64 assembly from GCC, which writes `beq` where LLVM writes `b.eq`. It also catches the compare-and-branch forms such as `cbeq`, x86-64 `xbegin` and branches with a hint (`jne,pt`), and RISC-V branches that compare with a constant or test one bit (`beqi`, `nds.bbc`).
- `toolmark linked` knows which routine a call reaches in finished macOS files, in RISC-V files, also through the global offset table, in x86-64 files for indirect branch tracking (`.plt.sec`) and in AArch64 files where the linker adds helpers for calls over 128 MB. The disassembly does not name it there, so calls to `memcmp` and to division routines used to pass.
- With `follow_calls`, a function in a finished file that calls itself is no longer a violation.
- When several assembly files each have a function of the same name that no other file can use, such as `OUTLINED_FUNCTION_0`, a call is followed to the one in its own file.
- `toolmark asm` reads the code behind a jump table. GCC writes the table into the middle of a function, and everything after it was left out.
- `toolmark asm` no longer passes a function when it skipped something in it. Bytes from any data directive, macros, `.rept`, `.if`, `.include`, unknown directives, a switch to Intel syntax or to 32-bit code, and a branch to a label that does not exist are inspection errors. So is a function that the program picks among several when it starts.
- `toolmark asm` reads names in quotes, `/* */` comments over several lines, names given with `.set`, and Apple functions without a leading underscore, such as Objective-C methods.
- `forbid_symbols` and `require_symbols` on an ELF or Mach-O file now give an inspection error when part of a symbol table cannot be read: a table, entry or name outside the file, a table that ends inside an entry, or a name with no terminator. Before, the reader cut such a name short or dropped the symbol, and a ban on it could pass. The same now holds for PE files, WebAssembly modules and every member of an archive.
- `forbid_symbols` no longer passes on an object from a link-time-optimized build that holds compiler bytecode in place of code. The error says to check the linked file.
- Archives with more than 4,096 members and ELF files with more than 65,279 sections are read to their end. Before, the rest was left out without a word.
- The symbol reader finds PE delay-load imports and the functions that a WebAssembly object file defines.
- `forbid_symbols` no longer passes on a file that does not name its internal functions: a stripped ELF or Mach-O file, a stripped WebAssembly module, or a PE file without its own symbol table. It exits 2. With `allow_stripped = true` or `--allow-stripped` it checks imports and exports only, as before. When a file leaves out only some names, as with hand-written assembly, the report says how many. The same holds for object files, for every member of a static library, and for the files that a thin archive names.
- In assembly, `forbid_symbols` and `require_symbols` know every symbol that the file names, also data and a function whose address is taken, as in `movl $external, %eax`. They used to know functions and calls only. A file that can hide a name, with a macro, `.rept`, `.include` or Intel syntax, is an inspection error for them.
- `forbid_symbols` no longer passes over a function whose name starts with `$` or `@`, such as `$evil`. Of several names that differ only after an `@`, as in C++ code for Windows, it compared the first one only, and now compares them all.
- `forbid_symbols` and `require_symbols` find `memcmp` in 32-bit Windows files, which spell it `_memcmp`. Exports that a DLL passes on to another DLL, Mach-O common symbols and Mach-O aliases are read too.
- A damaged universal Mach-O file no longer keeps the command busy for ever. One of 92 bytes was enough. Thousands of archives inside each other are an inspection error and no longer exhaust the stack.
- A report on names alone says that it read symbol tables and gives the target of the file. It used to speak of a disassembly and name the computer it ran on. A `--target` that disagrees with the file is an inspection error, also for processors whose instructions no rule knows, such as i386.
- `toolmark linked` reads x86-64 functions with an atomic instruction. `llvm-objdump` prints the prefixes `lock`, `xacquire` and `xrelease` on lines of their own, and each of them was an inspection error.
- `toolmark.toml` may start with a byte order mark. Control characters, integers such as `+-5` and a name used for both a key and a table are errors.
- `compare` refuses a report in which a JSON object has the same name twice.
- `compare` finds a new failure of `forbid_symbols` or `require_symbols` also when the baseline failed another rule already. Of several functions with one name it compared the last one only, and now compares each: the second is `f (2)`.
- A baseline from an older version lists `f.cold` by itself. `compare` does not call it missing when the new report counts it to `f`.
- The release archives hold the license notices for the fonts in the HTML report (`THIRD_PARTY_NOTICES.md`).
- The GitHub Action downloads the release of its tag also where GitHub does not tell it the tag, which can happen in an action made of steps. It used to build toolmark from source there, which takes longer.

### Changed

- Byte wipe floors join paths in linear time. A listing with 4,096 separate wiped spans and 1,000 branches took 15.5 s and now takes 0.42 s (median of five runs).
- Symbol rules prepare each name once. Checking 40 patterns on a library with 134,138 symbols took 3.7 s and now takes 0.7 s.
- The HTML report draws its control-flow graph at a readable size on phones, shows signs such as `->` and `!=` as typed, and prints graphs and tables in full. Its header and panels are solid, so nothing behind them is blurred.
- Messages count in plain words, such as `1 violation` and `4 bytes`. The JSON fields are unchanged.
- In the library, `objdump::Decoded` holds each relocation as a `Reloc`, `objdump::Symbol` says whether a symbol is local or picks one of several functions, and the inspection can run its disassembler more than once (`FnMut`).
- Code that uses the library may need changes: `AsmFunction` has a private field, so only the reader can make one. `Body` has the new field `parts`, and `Policy` the new field `allow_stripped`; code that lists every field needs them. `Report::arch_name` is no longer a `const fn`.

## 0.3.2 · 2026-12-19

Select a byte in a wipe report and follow links to the recorded stores. Ambiguous control flow shows possible sites, with no claim that a single write ran last.

## [0.3.1] - 2026-12-17

### Fixed

- Satisfy Rust 1.100 `clippy::assert_is_empty` under `-D warnings` in `src/policy.rs` unit tests.

## [0.3.0] - 2026-12-17

### Added

- Artifact-wide symbol-closure verification via `forbid_symbols` and
  `require_symbols` in `toolmark.toml` (top-level or `[artifact]` table) and
  repeatable CLI flags `--forbid-symbol <pattern>` and `--require-symbol <pattern>`
  (exact match or `*` glob). Built-in zero-dependency binary symbol reader covers
  both defined and undefined/imported symbols across ELF (`.symtab` and `.dynsym`),
  Mach-O (`LC_SYMTAB`), PE (export, import, and COFF tables), static archives,
  WebAssembly (import, export, and custom `name` sections), and assembly files.
- Transitive call-closure verification via `follow_calls = true` and
  `allow_callees = [...]` on `[[symbol]]` entries, applying constant-time rules
  across direct calls and tail calls with cycle protection, a bounded call depth
  of 16, and fail-closed reporting on unchecked external or indirect targets.
- `default-run = "toolmark"` in `Cargo.toml` so `cargo run -- demo` works
  without passing `--bin toolmark`.
- TTY-only subtle ANSI coloring for text verdicts, warnings, and wipe-coverage
  maps, respecting `NO_COLOR`, `TERM=dumb`, non-TTY streams, and `--report` files.
- `compare --all` flag to show zero-delta symbols alongside nonzero deltas.
- `action.yml` downloads `SHA256SUMS`-verified prebuilt release archives for
  tagged action refs (falling back to an offline build from `$GITHUB_ACTION_PATH`),
  emits GitHub Actions `::error` and `::warning` annotations, and exposes
  `forbid-symbol`, `require-symbol`, and `html-file` inputs.

### Changed

- `toolmark demo` prints a concise 5-row summary table (`held` / `caught`,
  exiting `0`) by default; the full byte-coverage dump moves to
  `toolmark demo --explain-wipe`.
- `toolmark compare` suppresses unchanged `N -> N (0)` instruction deltas by
  default and shows an `(N unchanged)` count.
- `--source-lines` emits an explicit diagnostic warning when no DWARF line info
  is present in the binary (`set [profile.release] debug = "line-tables-only"`).
- `--help` includes `check` under `USAGE` and documents `--forbid-symbol`,
  `--require-symbol`, and `--all`.
- Single-file offline `--html` reports are redesigned in Thulite's Vein OLED
  black + static SVG starfield aesthetic with a prominent verdict banner,
  failing-first symbol ordering, collapsed passing symbols, highlighted offending
  instruction rows and failing CFG blocks, meaningful CFG block labels, unclipped
  SVG viewBoxes, hidden empty `Source` and `Profile` columns, and symbol-closure
  sections.

## [0.2.0] - 2026-12-14

### Added

- `min_wipe_bytes` and `wipe_target` (`"arg0"` to `"arg5"`, `"stack"` or
  `"any"`; default `"arg0"`): a byte-counted wipe floor. The gate tracks where
  argument registers and the stack pointer point (x86-64 and AArch64), counts
  distinct zeroed bytes of the chosen object, takes back bytes a later
  non-zero store overwrites, and requires the floor on every path that
  returns. Zero stores to the stack no longer satisfy a floor for the
  caller's buffer.
- A stack pointer moved to a value that is not a known frame offset
  (`mov %rdi, %rsp`, `sub %rax, %rsp`, `mov sp, x8`) forgets every stack
  position, so pushes and stack-relative stores after it count for nothing.
- `slice_ct_eq` checks the control flow of a scalar byte-slice comparison.
- `no_float_div` bans floating-point division alone.
- `min_memset_bytes` checks one proven zero fill. `require_wipe_in_loop` and
  `require_call_in_loop` check for wipe evidence on a reachable cycle.
- `drop_impls` selects Drop implementations by the crate or module of the
  implementing type.
- Offline probes for ML-KEM, ML-DSA, Keccak and HMAC code shapes, slice
  equality and byte floors (`fixtures/pq`), and byte-floor captures for
  x86-64 and AArch64 (`tests/captures/floors`,
  `scripts/regen-floor-captures.sh`).
- CI runs Rust 1.96.0 and 1.100.1, documentation warnings and release
  hygiene.

### Changed

- `forbid_division` includes floating-point division: SSE and AVX `div*`,
  x87 `fdiv`, `fdivp`, `fdivr`, `fdivrp`, `fidiv` and `fidivr`, and AArch64
  `fdiv` and SVE `fdivr`.
- `no_branches` and `slice_ct_eq` reject calls and tail calls to
  variable-time comparison helpers: `memcmp`, `bcmp`, `__memcmpeq`,
  `wmemcmp`, `strcmp`, `strncmp`, and the C library's tuned `__memcmp_*`,
  `__strcmp_*` and `__strncmp_*` variants.
- Wipe checks ignore unreachable instructions. Helpers listed in
  `wipe_calls` count only after their own wipe check passes in the same run.

## [0.1.0]

- Initial release with assembly and linked inspection for x86-64 and AArch64,
  policy-based division, branch and wipe checks, and SHA-256 reports.
