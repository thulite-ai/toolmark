# Changelog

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
