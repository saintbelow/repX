#!/bin/sh
# Build the library-signature fixtures:
#   libsig.a          siglib.c, built position-independent, as an archive
#   sigprog_x64.so    sigprog.c linked with libsig.a, stripped
#   sigprog_x64.syms  the same link unstripped: where each function really is
# Needs LLVM's clang and llvm-ar (LLVM=/opt/homebrew/opt/llvm/bin by default)
# and rustup's rust-lld.
set -eu
LLVM=${LLVM:-/opt/homebrew/opt/llvm/bin}
HERE=$(cd "$(dirname "$0")/.." && pwd)
FIX="$HERE/crates/repx-core/tests/fixtures"
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
RUST_LLD=$(dirname "$(rustup which rustc)")/../lib/rustlib/$(rustc -vV | sed -n 's/^host: //p')/bin/rust-lld
ln -s "$RUST_LLD" "$TMP/ld.lld"
cd "$FIX"
"$LLVM/clang" --target=x86_64-linux-gnu -O2 -fPIC -fvisibility=hidden -fno-builtin -c siglib.c -o "$TMP/siglib.o"
rm -f libsig.a
"$LLVM/llvm-ar" rcs --format=gnu libsig.a "$TMP/siglib.o"
"$LLVM/clang" --target=x86_64-linux-gnu -O2 -fPIC -fvisibility=hidden -fno-builtin -c sigprog.c -o "$TMP/sigprog.o"
"$TMP/ld.lld" -shared --build-id=none -o "$TMP/full.so" "$TMP/sigprog.o" libsig.a
"$TMP/ld.lld" -shared --strip-all --build-id=none -o sigprog_x64.so "$TMP/sigprog.o" libsig.a
"$LLVM/llvm-nm" --defined-only "$TMP/full.so" | awk '$2 ~ /[Tt]/ { print $1, $3 }' | sort > sigprog_x64.syms
ls -l libsig.a sigprog_x64.so sigprog_x64.syms
