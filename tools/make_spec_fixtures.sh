#!/bin/sh
# Record how Ghidra's own C++ reads the language files repX vendors, for
# repx_core::spec's tests (crates/repx-core/tests/fixtures/spec/):
#   ghidra_specs.txt   spec_dump's output (tools/ghidra_oracle/spec_dump.cc)
#
# spec_dump is linked against the libdecomp.a tools/ghidra_oracle.sh builds.
# It reads a Ghidra tree made under target/ from the vendored .ldefs, .pspec
# and .cspec (third_party/ghidra/Processors) and the release's compiled .sla
# files, so Ghidra reads exactly the text repX embeds.
#
#     GHIDRA=/path/to/ghidra_12.0.3_PUBLIC sh tools/make_spec_fixtures.sh
set -eu
: "${GHIDRA:?set GHIDRA to a Ghidra release folder}"
HERE=$(cd "$(dirname "$0")/.." && pwd)
ORACLE=${ORACLE:-$HERE/target/ghidra-oracle}
OUT="$HERE/target/ghidra-spec"
FIX="$HERE/crates/repx-core/tests/fixtures/spec"
mkdir -p "$OUT" "$FIX"
clang++ -arch x86_64 -O1 -std=c++11 -I"$ORACLE/cpp" -o "$OUT/spec_dump" \
  "$HERE/tools/ghidra_oracle/spec_dump.cc" "$ORACLE/cpp/libdecomp.a" -lz
ROOT="$OUT/root"
rm -rf "$ROOT"
# Folders under data/languages (such as RISCV's old/) hold languages too.
cd "$HERE/third_party/ghidra"
find Processors -path '*/data/languages/*' \( -name '*.ldefs' -o -name '*.pspec' -o -name '*.cspec' \) -type f |
while read -r f; do
  mkdir -p "$ROOT/Ghidra/$(dirname "$f")"
  ln -s "$HERE/third_party/ghidra/$f" "$ROOT/Ghidra/$f"
done
cd "$GHIDRA/Ghidra"
find Processors -path '*/data/languages/*' -name '*.sla' -type f |
while read -r f; do
  mkdir -p "$ROOT/Ghidra/$(dirname "$f")"
  ln -s "$GHIDRA/Ghidra/$f" "$ROOT/Ghidra/$f"
done
cd "$HERE"
printf 'repx' > "$OUT/blank.bin"
"$OUT/spec_dump" "$ROOT" "$OUT/blank.bin" > "$FIX/ghidra_specs.txt" 2> "$OUT/spec_dump.log"
echo "languages: $(grep -c '^language ' "$FIX/ghidra_specs.txt")"
echo "language and compiler pairs: $(grep -c '^spec ' "$FIX/ghidra_specs.txt")"
echo "pairs Ghidra could not load: $(grep -c '^ error ' "$FIX/ghidra_specs.txt" || true)"
