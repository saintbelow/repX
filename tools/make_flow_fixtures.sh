#!/bin/sh
# Build the control-flow fixtures from crates/repx-core/tests/fixtures/flow.c:
#   flow_x64.o, flow_x86.o, flow_a64.o     objects with symbols (clang -O2)
#   libflow_x64.so, libflow_a64.so         stripped libraries (PIC tables)
#   flow_x64.dll, flow_x86.dll             clang-cl /O2, lld-link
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
ln -s "$RUST_LLD" "$TMP/lld-link"
cd "$FIX"
"$LLVM/clang" --target=x86_64-linux-gnu -O2 -fno-pic -c flow.c -o flow_x64.o
"$LLVM/clang" --target=i686-linux-gnu -O2 -fno-pic -c flow.c -o flow_x86.o
"$LLVM/clang" --target=aarch64-linux-gnu -O2 -fno-pic -c flow.c -o flow_a64.o
for t in x86_64:x64 aarch64:a64; do
  "$LLVM/clang" --target=${t%%:*}-linux-gnu -O2 -fPIC -fvisibility=hidden -c flow.c -o "$TMP/f.o"
  "$TMP/ld.lld" -shared --strip-all --build-id=none -o "libflow_${t##*:}.so" "$TMP/f.o"
done
for t in x86_64:x64 i686:x86; do
  "$LLVM/clang-cl" --target=${t%%:*}-pc-windows-msvc /c /O2 /GS- /Fo"$TMP/f.obj" flow.c
  "$TMP/lld-link" /dll /nodefaultlib /noentry /force:unresolved /Brepro /out:"flow_${t##*:}.dll" \
    /implib:"$TMP/f.lib" "$TMP/f.obj" >/dev/null 2>&1 || true
done
ls -l flow_*.o libflow_*.so flow_*.dll
