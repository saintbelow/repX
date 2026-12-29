#!/bin/sh
# Build the C++ fixtures phase 4's analyzers are tested on, from
# crates/repx-core/tests/fixtures/classes.cpp:
#   cxx_x64.o            ELF object, symbols kept (checked against llvm-cxxdump)
#   libzoo_x86_64.so     stripped ELF libraries, hidden symbols: classes come
#   libzoo_aarch64.so    from RTTI alone
#   zoo_x64.dll          clang-cl /GR /EHsc, lld-link: Microsoft RTTI
#   zoo_x86.dll
# Needs LLVM's clang (LLVM=/opt/homebrew/opt/llvm/bin by default) and
# rustup's rust-lld, which answers as ld.lld and lld-link.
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
"$LLVM/clang++" --target=x86_64-linux-gnu -std=c++17 -O1 -fPIC -c classes.cpp -o cxx_x64.o
for arch in x86_64 aarch64; do
  "$LLVM/clang++" --target=$arch-linux-gnu -std=c++17 -O1 -fPIC -fvisibility=hidden \
    -fvisibility-inlines-hidden -c classes.cpp -o "$TMP/z_$arch.o"
  "$TMP/ld.lld" -shared --strip-all --build-id=none -o "libzoo_$arch.so" "$TMP/z_$arch.o"
done
# No C++ runtime is linked: what it would provide stays unresolved (zero).
for t in x86_64:x64 i686:x86; do
  "$LLVM/clang-cl" --target=${t%%:*}-pc-windows-msvc /c /O1 /GR /EHsc /GS- /Zc:threadSafeInit- \
    /std:c++17 /Fo"$TMP/zoo.obj" classes.cpp
  "$TMP/lld-link" /dll /nodefaultlib /noentry /force:unresolved /Brepro /out:"zoo_${t##*:}.dll" \
    /implib:"$TMP/zoo.lib" "$TMP/zoo.obj" >/dev/null 2>&1 || true
done
ls -l cxx_x64.o libzoo_*.so zoo_*.dll
