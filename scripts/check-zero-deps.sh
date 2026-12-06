#!/bin/sh
# check-zero-deps.sh: fail unless crypto-ct-gate builds from its one crate
# alone, with no crates.io (or git) dependency of any kind.
#
#   sh scripts/check-zero-deps.sh
#
# Three independent checks: the [dependencies] tables of Cargo.toml, what
# `cargo tree` resolves for every kind of dependency, and every [[package]]
# in Cargo.lock.
#
# fixtures/ and examples/subtle-demo/ are consumers with workspaces and lock
# files of their own. They are not part of this crate; the last check makes
# sure the root workspace does not reach into them.
set -eu

cd "$(dirname "$0")/.."

want='crypto-ct-gate'

# 1. No dependency table in the manifest holds an entry.
tables=$(awk '
    /^\[/ { in_deps = ($0 ~ /^\[(.*\.)?(dev-|build-)?dependencies(\..*)?\]/) ; next }
    in_deps && /^[[:space:]]*[A-Za-z0-9_-]+[[:space:]]*(=|\.)/ { print }
' Cargo.toml)
if [ -n "$tables" ]; then
    echo "check-zero-deps: Cargo.toml declares dependencies:" >&2
    printf '%s\n' "$tables" >&2
    exit 1
fi

# 2. Nothing but the crate itself resolves, for any dependency kind.
tree=$(cargo tree --locked --offline --workspace -e normal,build,dev \
    --prefix none --format '{p}' | sed -e 's/ .*//' -e '/^$/d' | sort -u)
if [ "$tree" != "$want" ]; then
    echo "check-zero-deps: cargo tree resolves more than the crate:" >&2
    printf '%s\n' "$tree" >&2
    exit 1
fi

# 3. The lock file lists the crate and nothing else, from no registry.
lock=$(sed -n 's/^name = "\(.*\)"$/\1/p' Cargo.lock | sort -u)
if [ "$lock" != "$want" ]; then
    echo "check-zero-deps: Cargo.lock lists packages beyond the crate:" >&2
    printf '%s\n' "$lock" >&2
    exit 1
fi
if grep -q '^source = ' Cargo.lock; then
    echo "check-zero-deps: Cargo.lock names a registry or git source" >&2
    exit 1
fi

# The nested consumers stay outside the root workspace.
members=$(cargo metadata --locked --offline --no-deps --format-version 1 \
    | tr ',' '\n' | grep -c '"manifest_path"')
if [ "$members" -ne 1 ]; then
    echo "check-zero-deps: the root workspace has $members packages, expected 1" >&2
    exit 1
fi

echo "check-zero-deps: 0 external crates (crypto-ct-gate)"
