#!/bin/sh
# Build the PDB fixtures from crates/repx-core/tests/fixtures/debug.c, the
# same source the DWARF tests read:
#   debug_x64.dll + debug_x64.pdb     clang-cl /Z7, lld-link /debug
# Needs LLVM's clang-cl (LLVM=/opt/homebrew/opt/llvm/bin by default) and
# rustup's rust-lld.
set -eu
LLVM=${LLVM:-/opt/homebrew/opt/llvm/bin}
HERE=$(cd "$(dirname "$0")/.." && pwd)
FIX="$HERE/crates/repx-core/tests/fixtures"
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
RUST_LLD=$(dirname "$(rustup which rustc)")/../lib/rustlib/$(rustc -vV | sed -n 's/^host: //p')/bin/rust-lld
ln -s "$RUST_LLD" "$TMP/lld-link"
cd "$FIX"
"$LLVM/clang-cl" --target=x86_64-pc-windows-msvc /c /O1 /Z7 /GS- -Wno-everything \
  -fdebug-compilation-dir=. /Fo"$TMP/debug.obj" debug.c
"$TMP/lld-link" /dll /debug /pdb:debug_x64.pdb /pdbaltpath:debug_x64.pdb /noentry /nodefaultlib \
  /force:unresolved /Brepro /export:packet_ok /export:run_handler /export:sum_history /export:chain \
  /out:debug_x64.dll /implib:"$TMP/d.lib" "$TMP/debug.obj" >/dev/null 2>&1 || true
ls -l debug_x64.dll debug_x64.pdb
