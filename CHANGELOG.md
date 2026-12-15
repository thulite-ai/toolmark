# Changelog

## [Unreleased] — 0.2.0-dev

- `no_branches` also rejects calls and tail calls to variable-time comparison helpers.
- `forbid_division` now includes floating-point division. Use `no_float_div` for just the floating-point check.
- `slice_ct_eq` checks the control flow of a scalar byte-slice comparison.
- Wipe checks ignore unreachable instructions. Listed helpers now need a passing wipe check in the same run.
- `min_memset_bytes` checks one proven zero fill. `require_wipe_in_loop` and `require_call_in_loop` check for wipe evidence on a reachable cycle.
- `drop_impls` selects Drop implementations by the crate or module of the implementing type.
- Added offline ML-KEM, ML-DSA, Keccak, HMAC and equality probes. CI checks Rust 1.96.0 and 1.100.1, documentation warnings and release hygiene.

## [0.1.0]

- Initial release with assembly and linked inspection for x86-64 and AArch64, policy-based division, branch and wipe checks, and SHA-256 reports.
