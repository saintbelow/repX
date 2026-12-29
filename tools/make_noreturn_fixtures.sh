#!/bin/sh
# Build the non-returning-name fixtures from crates/repx-core/tests/
# fixtures/noreturn.c, into crates/repx-core/tests/fixtures/noreturn/:
#   noreturn_x64.o, noreturn_a64.o   ELF objects (clang -O1)
#   noreturn_x64.dll                 a DLL importing kernel32 and rpcrt4
#   <file>.ghidra                    Ghidra 12.0.3's analysis of each:
#                                    which functions never return
# Needs LLVM's clang (LLVM=/opt/homebrew/opt/llvm/bin by default), rustup's
# rust-lld, and for the .ghidra files a Ghidra release and a JDK:
#     GHIDRA=/path/to/ghidra_12.0.3_PUBLIC JAVA_HOME=/opt/homebrew/opt/openjdk \
#       sh tools/make_noreturn_fixtures.sh
set -eu
LLVM=${LLVM:-/opt/homebrew/opt/llvm/bin}
HERE=$(cd "$(dirname "$0")/.." && pwd)
SRC="$HERE/crates/repx-core/tests/fixtures/noreturn.c"
FIX="$HERE/crates/repx-core/tests/fixtures/noreturn"
mkdir -p "$FIX"
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
RUST_LLD=$(dirname "$(rustup which rustc)")/../lib/rustlib/$(rustc -vV | sed -n 's/^host: //p')/bin/rust-lld
ln -s "$RUST_LLD" "$TMP/lld-link"
"$LLVM/clang" --target=x86_64-linux-gnu -O1 -fno-pic -fno-asynchronous-unwind-tables -c "$SRC" -o "$FIX/noreturn_x64.o"
"$LLVM/clang" --target=aarch64-linux-gnu -O1 -fno-pic -fno-asynchronous-unwind-tables -c "$SRC" -o "$FIX/noreturn_a64.o"
printf 'LIBRARY kernel32.dll\nEXPORTS\nExitProcess\nFreeLibraryAndExitThread\nSleep\n' > "$TMP/kernel32.def"
printf 'LIBRARY rpcrt4.dll\nEXPORTS\nRpcRaiseException\n' > "$TMP/rpcrt4.def"
for d in kernel32 rpcrt4; do "$LLVM/llvm-dlltool" -m i386:x86-64 -d "$TMP/$d.def" -l "$TMP/$d.lib"; done
"$LLVM/clang-cl" --target=x86_64-pc-windows-msvc /c /O1 /GS- /Fo"$TMP/n.obj" -- "$SRC"
"$TMP/lld-link" /dll /nodefaultlib /noentry /noimplib /Brepro /out:"$FIX/noreturn_x64.dll" \
  "$TMP/n.obj" "$TMP/kernel32.lib" "$TMP/rpcrt4.lib" > /dev/null
ls -l "$FIX"
if [ -n "${GHIDRA:-}" ]; then
  PROJ="$HERE/target/ghidra-headless/noreturn"
  mkdir -p "$PROJ"
  for f in "$FIX"/noreturn_x64.o "$FIX"/noreturn_a64.o "$FIX"/noreturn_x64.dll; do
    "$GHIDRA/support/analyzeHeadless" "$PROJ" noreturn -import "$f" -overwrite -deleteProject \
      -scriptPath "$HERE/tools/ghidra_headless" -postScript PrintFunctions.java "$f.ghidra" \
      > "$PROJ/$(basename "$f").log" 2>&1
    echo "$(basename "$f"): $(grep '^noreturn' "$f.ghidra" | tr '\n' ' ')"
  done
fi
