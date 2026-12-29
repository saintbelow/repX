#!/bin/sh
# Build reference tools from the C++ in a Ghidra release, for checking
# repX's ports of Ghidra against Ghidra itself (development only):
#   target/ghidra-oracle/cpp/decomp_test_dbg   Ghidra's own test runner
#   target/ghidra-oracle/cpp/decomp_opt        Ghidra's console decompiler
#   target/ghidra-oracle/pcode_dump            each instruction's p-code
#
#     GHIDRA=/path/to/ghidra_12.0.3_PUBLIC sh tools/ghidra_oracle.sh
#
# The release is only read: its C++ is copied under target/ (ignored by
# git) and built there, without the GNU BFD loaders, which the reference
# doesn't need. Ghidra's Makefile builds for x86-64 (Rosetta on Apple
# silicon). Check with:
#   target/ghidra-oracle/cpp/decomp_test_dbg -sleighpath "$GHIDRA" -path ../datatests datatests
set -eu
: "${GHIDRA:?set GHIDRA to a Ghidra release folder}"
HERE=$(cd "$(dirname "$0")/.." && pwd)
SRC="$GHIDRA/Ghidra/Features/Decompiler/src/decompile"
O="$HERE/target/ghidra-oracle"
rm -rf "$O"
mkdir -p "$O"
cp -R "$SRC/cpp" "$SRC/unittests" "$SRC/datatests" "$SRC/zlib" "$O/"
cd "$O/cpp"
rm -f loadimage_bfd.cc loadimage_bfd.hh bfd_arch.cc bfd_arch.hh analyzesigs.cc analyzesigs.hh codedata.cc codedata.hh
mkdir -p com_opt com_dbg test_dbg sla_opt sla_dbg
make -j8 BFDLIB= decomp_test_dbg decomp_opt libdecomp.a > "$O/build.log" 2>&1 || { tail -20 "$O/build.log"; exit 1; }
clang++ -arch x86_64 -O2 -std=c++11 -I. -o "$O/pcode_dump" "$HERE/tools/ghidra_oracle/pcode_dump.cc" libdecomp.a -lz
echo "built in $O"
