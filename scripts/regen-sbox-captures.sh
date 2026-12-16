#!/bin/sh
# regen-sbox-captures.sh: rebuild the S-box fixed_addresses and
# required_zero_ranges captures under tests/captures/sbox/.
#
#   RUSTUP_TOOLCHAIN=1.100.1 sh scripts/regen-sbox-captures.sh
set -eu

cd "$(dirname "$0")/.."
root=$(pwd)
out=$root/tests/captures/sbox
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

bin=$(dirname "$(find "$(rustc --print sysroot)/lib/rustlib" -name llvm-objdump | head -n 1)")
[ -x "$bin/llvm-objdump" ] || { echo "regen: no llvm-objdump in the toolchain (rustup component add llvm-tools)" >&2; exit 1; }

mkdir -p "$out"
rm -f "$out"/*.txt "$out"/*.s
cp fixtures/pq/src/sbox.rs "$work/sbox.rs"
printf '%s\n' '#![no_std]' 'pub mod sbox;' > "$work/lib.rs"

for target in x86_64-unknown-linux-gnu aarch64-unknown-none-softfloat; do
    (
        cd "$work"
        rustc --edition 2024 --crate-type lib --crate-name sbox_probes \
            -C opt-level=3 -C panic=abort -C codegen-units=1 \
            --target "$target" --emit "asm=$target.s,obj=$target.o" lib.rs
        "$bin/llvm-objdump" --syms "$target.o" > "$out/$target.syms.txt"
        "$bin/llvm-objdump" -d -r -z "$target.o" > "$out/$target.disasm.txt"
        cp "$target.s" "$out/$target.s"
    )
done

{
    echo "Captured by scripts/regen-sbox-captures.sh."
    rustc --version
    "$bin/llvm-objdump" --version | grep -i 'version'
} > "$out/TOOLCHAIN.txt"

echo "regen: wrote $(find "$out" -type f | wc -l) files under tests/captures/sbox"
