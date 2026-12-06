#!/bin/sh
# regen-aarch64-captures.sh: rebuild the AArch64 captures under tests/captures/.
#
# The tests in tests/aarch64_captures.rs run the gate on text that real tools
# printed for real fat-LTO builds of the consumer fixtures, so that AArch64 is
# covered on a machine that can only build for itself. This script makes that
# text again:
#
#   aarch64-elf/     built for aarch64-unknown-none-softfloat (ELF)
#   aarch64-macho/   built for aarch64-apple-darwin (Mach-O)
#
# For each fixture it writes
#
#   NAME.syms.txt    llvm-objdump --syms on the linked object
#   NAME.disasm.txt  llvm-objdump -d -r -z on the linked object
#   NAME.s           rustc --emit=asm for the consumer crate (before LTO)
#
# plus ct-prims.s (the library crate's own assembly) and twice.*, a static
# library that holds two objects defining the same symbols.
#
# "The linked object" is the one object that fat LTO produces for the
# consumer's static library, taken out of the archive; the archive's other
# members are the compiler's support library and hold no fixture code.
#
# Needs: a Rust toolchain with both targets and llvm-tools, for example
#   rustup target add aarch64-unknown-none-softfloat aarch64-apple-darwin
#   rustup component add llvm-tools
# No linker for either target is needed: a static library is not linked.
#
#   sh scripts/regen-aarch64-captures.sh
set -eu

cd "$(dirname "$0")/.."
root=$(pwd)
out=$root/tests/captures
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
# A new build directory every time: Cargo runs the compiler, and so writes
# the assembly files, only for crates it has to rebuild.
export CARGO_TARGET_DIR="$work/target"

bin=$(dirname "$(find "$(rustc --print sysroot)/lib/rustlib" -name llvm-objdump | head -n 1)")
[ -x "$bin/llvm-objdump" ] || { echo "regen: no llvm-objdump in the toolchain (rustup component add llvm-tools)" >&2; exit 1; }

fixtures='clean leaky-div secret-branch elided-wipe inlined'

for pair in aarch64-unknown-none-softfloat:aarch64-elf aarch64-apple-darwin:aarch64-macho; do
    target=${pair%%:*}
    dir=${pair##*:}
    mkdir -p "$out/$dir" "$work/$dir"
    rm -f "$out/$dir"/*.txt "$out/$dir"/*.s

    cargo rustc --release --offline --locked --manifest-path fixtures/Cargo.toml \
        -p ct-prims --lib --target "$target" -- \
        -C codegen-units=1 --emit=asm="$out/$dir/ct-prims.s"

    for name in $fixtures; do
        lib=libconsumer_$(printf '%s' "$name" | tr - _).a
        # Before LTO: the consumer crate's own assembly.
        cargo rustc --release --offline --locked --manifest-path fixtures/Cargo.toml \
            -p "consumer-$name" --lib --features freestanding --target "$target" -- \
            -C codegen-units=1 --emit=asm="$out/$dir/$name.s"
        # After fat LTO: the static library.
        cargo rustc --release --offline --locked --manifest-path fixtures/Cargo.toml \
            -p "consumer-$name" --lib --crate-type staticlib --features freestanding \
            --target "$target"
        archive=$CARGO_TARGET_DIR/$target/release/$lib
        member=$("$bin/llvm-ar" t "$archive" | grep '^consumer_')
        [ "$(printf '%s\n' "$member" | wc -l)" -eq 1 ] || { echo "regen: expected one consumer object in $lib" >&2; exit 1; }
        (
            cd "$work/$dir"
            "$bin/llvm-ar" x "$archive" "$member"
            mv "$member" "$name.o"
            # Run from here so the listings name the file and not a directory.
            "$bin/llvm-objdump" --syms "$name.o" > "$out/$dir/$name.syms.txt"
            "$bin/llvm-objdump" -d -r -z "$name.o" > "$out/$dir/$name.disasm.txt"
        )
    done

    (
        cd "$work/$dir"
        "$bin/llvm-ar" rcs twice.a clean.o leaky-div.o
        "$bin/llvm-objdump" --syms twice.a > "$out/$dir/twice.syms.txt"
        "$bin/llvm-objdump" -d -r -z twice.a > "$out/$dir/twice.disasm.txt"
    )

    {
        echo "Captured by scripts/regen-aarch64-captures.sh."
        echo "target: $target"
        rustc --version
        "$bin/llvm-objdump" --version | grep -i 'version'
    } > "$out/$dir/TOOLCHAIN.txt"
done

echo "regen: wrote $(find "$out" -type f | wc -l) files under tests/captures"
