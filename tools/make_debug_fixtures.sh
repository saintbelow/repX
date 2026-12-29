#!/bin/sh
# Build the DWARF fixtures from crates/repx-core/tests/fixtures/debug.c:
#   libdebug_x64.so     DWARF 5, x86-64        libdebug_a64.so   DWARF 5, AArch64
#   libdebug4_x64.so    DWARF 4, x86-64
# Needs LLVM's clang (LLVM=/opt/homebrew/opt/llvm/bin by default) and
# rustup's rust-lld.
set -eu
LLVM=${LLVM:-/opt/homebrew/opt/llvm/bin}
HERE=$(cd "$(dirname "$0")/.." && pwd)
FIX="$HERE/crates/repx-core/tests/fixtures"
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
RUST_LLD=$(dirname "$(rustup which rustc)")/../lib/rustlib/$(rustc -vV | sed -n 's/^host: //p')/bin/rust-lld
ln -s "$RUST_LLD" "$TMP/ld.lld"
cd "$FIX"
build() { # target, -g flag, output
  "$LLVM/clang" --target=$1-linux-gnu -O1 $2 -fPIC -fvisibility=hidden -fdebug-prefix-map="$FIX"=. \
    -c debug.c -o "$TMP/d.o"
  "$TMP/ld.lld" -shared --build-id=none -o "$3" "$TMP/d.o"
}
build x86_64 -gdwarf-5 libdebug_x64.so
build aarch64 -gdwarf-5 libdebug_a64.so
build x86_64 -gdwarf-4 libdebug4_x64.so
ls -l libdebug*.so
# What llvm-dwarfdump reads from each line table, for the tests to agree with:
# address, line, column, file index, and whether the row starts a statement.
for f in libdebug_x64.so libdebug_a64.so libdebug4_x64.so; do
  "$LLVM/llvm-dwarfdump" --debug-line "$f" | awk '/^0x[0-9a-f]+ / { s = ($0 ~ /is_stmt/) ? 1 : 0; printf "%s %d %d %d %d\n", $1, $2, $3, $4, s }' > "$f.lines"
done
