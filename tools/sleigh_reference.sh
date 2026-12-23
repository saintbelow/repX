#!/bin/sh
# Build a SLEIGH home for the reference tools out of the specifications repX
# vendors (third_party/ghidra/Processors), compiled with the SLEIGH compiler
# of a Ghidra release, so Ghidra translates exactly the spec text repX
# compiles (development only):
#
#     GHIDRA=/path/to/ghidra_12.0.3_PUBLIC sh tools/sleigh_reference.sh
#
# The result, target/sleigh-ref, is laid out like a Ghidra install
# (Ghidra/Processors/<P>/data/languages/...), so it can stand in for one.
# It also builds target/sleigh-ref/sleigh_dump (tools/ghidra_oracle/
# sleigh_dump.cc) against the library tools/ghidra_oracle.sh built, found
# in $ORACLE (default target/ghidra-oracle):
#     target/sleigh-ref/sleigh_dump target/sleigh-ref <language id> <file> <base>
# The release is only read. Pass processor names to rebuild only those.
set -eu
: "${GHIDRA:?set GHIDRA to a Ghidra release folder}"
HERE=$(cd "$(dirname "$0")/.." && pwd)
OUT="$HERE/target/sleigh-ref"
case "$(uname -s)-$(uname -m)" in
    Darwin-arm64) OS=mac_arm_64 ;;
    Darwin-x86_64) OS=mac_x86_64 ;;
    Linux-x86_64) OS=linux_x86_64 ;;
    *) echo "no Ghidra sleigh binary for this host" >&2; exit 1 ;;
esac
SLEIGH="$GHIDRA/Ghidra/Features/Decompiler/os/$OS/sleigh"
[ -x "$SLEIGH" ] || { echo "missing $SLEIGH" >&2; exit 1; }
if [ $# -gt 0 ]; then
    PROCS="$*"
else
    PROCS=$(ls "$HERE/third_party/ghidra/Processors")
fi
for P in $PROCS; do
    SRC="$HERE/third_party/ghidra/Processors/$P/data/languages"
    DST="$OUT/Ghidra/Processors/$P/data/languages"
    rm -rf "$DST"
    mkdir -p "$DST"
    cp -R "$SRC"/. "$DST"/
done
# One compiler run per .slaspec, eight at a time.
for P in $PROCS; do
    find "$OUT/Ghidra/Processors/$P/data/languages" -name '*.slaspec'
done | xargs -P 8 -I{} sh -c '"$0" "$1" > "$1.log" 2>&1 || { echo "failed: $1"; tail -5 "$1.log"; exit 255; }' "$SLEIGH" {}
# Ghidra's C++ looks register names up by case and V850.cspec spells one
# lower case; the reference's copy names it as the spec defines it, so the
# language loads. Only the compiler specification is touched, and only for
# loading: the SLEIGH text is as vendored.
V850="$OUT/Ghidra/Processors/V850/data/languages/V850.cspec"
if [ -f "$V850" ]; then
    sed -i.orig 's/name="ctbp"/name="CTBP"/' "$V850" && rm -f "$V850.orig"
fi
ORACLE=${ORACLE:-$HERE/target/ghidra-oracle}
clang++ -arch x86_64 -O2 -std=c++11 -I"$ORACLE/cpp" -o "$OUT/sleigh_dump" \
    "$HERE/tools/ghidra_oracle/sleigh_dump.cc" "$ORACLE/cpp/libdecomp.a" -lz
echo "built $OUT"
