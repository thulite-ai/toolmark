#!/bin/sh
# regen-floor-captures.sh: rebuild the byte-floor captures under
# tests/captures/floors/.
#
# tests/floor_captures.rs runs the gate on what rustc and llvm-objdump
# printed for the probes in fixtures/pq/src/floors.rs, built for x86-64 and
# AArch64, so both architectures are covered in both modes on any host. The
# probes use `core` only. They are built alone, as one library crate, at
# opt-level 3 with one codegen unit. For each target this writes
#
#   TARGET.s            rustc --emit=asm
#   TARGET.syms.txt     llvm-objdump --syms on the object
#   TARGET.disasm.txt   llvm-objdump -d -r -z on the object
#
# for x86_64-unknown-linux-gnu and aarch64-unknown-none-softfloat, plus
# TOOLCHAIN.txt. The objects are relocatable files, not executables.
#
# Needs a Rust toolchain with the aarch64-unknown-none-softfloat target and
# llvm-tools:
#   rustup target add aarch64-unknown-none-softfloat
#   rustup component add llvm-tools
#
#   sh scripts/regen-floor-captures.sh
set -eu

cd "$(dirname "$0")/.."
root=$(pwd)
out=$root/tests/captures/floors
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

bin=$(dirname "$(find "$(rustc --print sysroot)/lib/rustlib" -name llvm-objdump | head -n 1)")
[ -x "$bin/llvm-objdump" ] || { echo "regen: no llvm-objdump in the toolchain (rustup component add llvm-tools)" >&2; exit 1; }

mkdir -p "$out"
rm -f "$out"/*.txt "$out"/*.s
cp fixtures/pq/src/floors.rs "$work/floors.rs"
printf '%s\n' '#![no_std]' 'pub mod floors;' > "$work/lib.rs"

for target in x86_64-unknown-linux-gnu aarch64-unknown-none-softfloat; do
    (
        # Run from here so no listing names a directory.
        cd "$work"
        rustc --edition 2024 --crate-type lib --crate-name floor_probes \
            -C opt-level=3 -C panic=abort -C codegen-units=1 \
            --target "$target" --emit "asm=$target.s,obj=$target.o" lib.rs
        "$bin/llvm-objdump" --syms "$target.o" > "$out/$target.syms.txt"
        "$bin/llvm-objdump" -d -r -z "$target.o" > "$out/$target.disasm.txt"
        cp "$target.s" "$out/$target.s"
    )
done

{
    echo "Captured by scripts/regen-floor-captures.sh."
    rustc --version
    "$bin/llvm-objdump" --version | grep -i 'version'
} > "$out/TOOLCHAIN.txt"

echo "regen: wrote $(find "$out" -type f | wc -l) files under tests/captures/floors"
