#!/bin/sh
# Stands in for llvm-objdump in tests/aarch64_captures.rs: it prints listings
# that the real llvm-objdump produced earlier (see
# scripts/regen-aarch64-captures.sh), so the gate's command line can be run
# end to end on AArch64 input without an AArch64 toolchain.
#
#   TOOLMARK_REPLAY=tests/captures/aarch64-elf/clean replay-objdump.sh --syms FILE
set -eu
base=${TOOLMARK_REPLAY:?set TOOLMARK_REPLAY to a capture path without its suffix}
case "${1:-}" in
    --version) echo "replay of captured llvm-objdump listings, version 0" ;;
    --syms) cat "$base.syms.txt" ;;
    --dynamic-reloc) ;;
    -d) cat "$base.disasm.txt" ;;
    *) echo "replay-objdump: unexpected arguments: $*" >&2; exit 64 ;;
esac
