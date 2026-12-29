#!/bin/sh
# Build the structured-exception fixture from crates/repx-core/tests/
# fixtures/seh.c: seh_x64.dll (clang-cl /O1, lld-link), whose __try blocks
# are .pdata entries handled by __C_specific_handler, with scope tables,
# and seh_x64.pdb, which names each filter and __finally funclet.
# Needs LLVM (LLVM=/opt/homebrew/opt/llvm/bin by default) and rustup's
# rust-lld.
set -eu
LLVM=${LLVM:-/opt/homebrew/opt/llvm/bin}
HERE=$(cd "$(dirname "$0")/.." && pwd)
FIX="$HERE/crates/repx-core/tests/fixtures"
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
RUST_LLD=$(dirname "$(rustup which rustc)")/../lib/rustlib/$(rustc -vV | sed -n 's/^host: //p')/bin/rust-lld
ln -s "$RUST_LLD" "$TMP/lld-link"
cd "$FIX"
for d in kernel32seh vcruntime140; do "$LLVM/llvm-dlltool" -m i386:x86-64 -d $d.def -l "$TMP/$d.lib"; done
"$LLVM/clang-cl" --target=x86_64-pc-windows-msvc /c /O1 /GS- /Z7 /Fo"$TMP/seh.obj" seh.c
"$TMP/lld-link" /dll /nodefaultlib /noentry /noimplib /Brepro /debug /pdbaltpath:seh_x64.pdb /out:seh_x64.dll \
  /pdb:seh_x64.pdb "$TMP/seh.obj" "$TMP/kernel32seh.lib" "$TMP/vcruntime140.lib"
ls -l seh_x64.dll seh_x64.pdb
