#!/bin/sh
# Build the function-start fixtures from crates/repx-core/tests/fixtures/
# fstart.c, into crates/repx-core/tests/fixtures/fstart/:
#   fstart_<cpu>          a program with no symbols and no unwind tables
#   fstart_<cpu>.syms     its functions, from the symbol table of the same
#                         build before stripping (llvm-nm; lld-link's map)
#   fstart_<cpu>.ghidra   what Ghidra 12.0.3 finds in the stripped program:
#                         every function, and those its function-start
#                         pattern search made (tools/ghidra_headless/)
# for x86-64, x86, AArch64, ARM (Thumb), MIPS and PowerPC ELF programs and
# x86 and x86-64 PE programs.
#
# Needs LLVM's clang (LLVM=/opt/homebrew/opt/llvm/bin by default), rustup's
# rust-lld, and for the .ghidra files a Ghidra release and a JDK:
#     GHIDRA=/path/to/ghidra_12.0.3_PUBLIC JAVA_HOME=/opt/homebrew/opt/openjdk \
#       sh tools/make_fstart_fixtures.sh
set -eu
LLVM=${LLVM:-/opt/homebrew/opt/llvm/bin}
HERE=$(cd "$(dirname "$0")/.." && pwd)
SRC="$HERE/crates/repx-core/tests/fixtures/fstart.c"
FIX="$HERE/crates/repx-core/tests/fixtures/fstart"
mkdir -p "$FIX"
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
RUST_LLD=$(dirname "$(rustup which rustc)")/../lib/rustlib/$(rustc -vV | sed -n 's/^host: //p')/bin/rust-lld
ln -s "$RUST_LLD" "$TMP/ld.lld"
ln -s "$RUST_LLD" "$TMP/lld-link"
CFLAGS="-O1 -ffreestanding -fno-builtin -fno-asynchronous-unwind-tables -fno-unwind-tables \
  -fno-stack-protector -fno-omit-frame-pointer -fno-pic"
elf() { # target name extra-flags
  "$LLVM/clang" --target="$1" $CFLAGS $3 -c "$SRC" -o "$TMP/$2.o"
  "$TMP/ld.lld" -static -e main --build-id=none -o "$TMP/$2" "$TMP/$2.o"
  "$TMP/ld.lld" -static -e main --build-id=none --strip-all -o "$FIX/fstart_$2" "$TMP/$2.o"
  "$LLVM/llvm-nm" -n --defined-only "$TMP/$2" | awk '$2 ~ /^[Tt]$/ { print $1, $3 }' > "$FIX/fstart_$2.syms"
}
elf x86_64-linux-gnu x64 ""
elf i686-linux-gnu x86 ""
elf aarch64-linux-gnu a64 ""
elf armv7a-linux-gnueabihf thumb "-mthumb"
elf mips-linux-gnu mips ""
elf powerpc-linux-gnu ppc ""
pe() { # target name
  "$LLVM/clang-cl" --target="$1" /c /O1 /GS- /Oy- -Xclang -fno-builtin /Fo"$TMP/$2.obj" -- "$SRC"
  "$TMP/lld-link" /entry:main /subsystem:console /nodefaultlib /Brepro /map:"$TMP/$2.map" \
    /out:"$FIX/fstart_$2.exe" "$TMP/$2.obj" > /dev/null
  # The map's symbols in .text: "0001:offset name Rva+Base ...".
  awk '$1 ~ /^0001:/ && $3 ~ /^[0-9a-f]+$/ { n = $2; sub(/^_/, "", n); print $3, n }' "$TMP/$2.map" \
    | sort > "$FIX/fstart_$2.exe.syms"
}
pe i686-pc-windows-msvc x86
pe x86_64-pc-windows-msvc x64
ls -l "$FIX"
if [ -n "${GHIDRA:-}" ]; then
  PROJ="$HERE/target/ghidra-headless/fstart"
  mkdir -p "$PROJ"
  for f in "$FIX"/fstart_*; do
    case "$f" in *.syms | *.ghidra) continue ;; esac
    "$GHIDRA/support/analyzeHeadless" "$PROJ" fstart -import "$f" -overwrite -deleteProject \
      -scriptPath "$HERE/tools/ghidra_headless" -preScript PatternBookmarks.java \
      -postScript PrintFunctions.java "$f.ghidra" > "$PROJ/$(basename "$f").log" 2>&1
    echo "$(basename "$f"): $(grep -c '^function' "$f.ghidra") functions, $(grep -c '^pattern' "$f.ghidra") by patterns"
  done
fi
