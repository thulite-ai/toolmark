# Security

## Reporting a problem

Email contact@thulite.ca with "SECURITY" in the subject. Please don't open a
public issue for something that could hurt people using crypto-ct-gate. Tell us
what you found, how to reproduce it, and what version or commit you used.
We'll answer within a week and keep you posted until it's fixed.

Only the latest release gets fixes.

## What crypto-ct-gate defends, and what it doesn't

- **Regression gate, not a constant-time proof.** `crypto-ct-gate` checks named
  functions for division instructions, conditional branches/indirect jumps, and
  zeroing stores or wipe calls in compiler-emitted assembly or a linked binary.
  A pass means those rules held for the checked symbols in that build; it does
  not model cache timing, memory access patterns, speculation, or called
  functions.
- **Fail closed on incomplete inspection.** Missing symbols (unless explicitly
  marked `allow_inlined`), ambiguous names, disassembly gaps, undecoded bytes,
  malformed policies, or disassembler warnings exit `2` (inspection error)
  rather than reporting a pass.
- **No unsafe code and no dependencies.** The crate forbids `unsafe`
  (`unsafe_code = "forbid"`) and depends only on the Rust standard library.
  In `linked` mode it invokes `llvm-objdump` on the binary you specify.
- **Out of scope:** untrusted `llvm-objdump` binaries, untrusted build
  environments, or side channels outside the checked instruction rules.
