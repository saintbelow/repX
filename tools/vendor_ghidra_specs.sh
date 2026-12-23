#!/bin/sh
# Copy the language description files repX reads (repx_core::spec) from a
# Ghidra release into third_party/ghidra/, byte for byte:
#   Processors/*/data/languages/*.{ldefs,pspec,cspec,opinion}
#   Processors/*/data/patterns/*.xml          function-start patterns
#   Features/FileFormats/data/languages/*.opinion
#   Features/Base/data/noReturnFunctionConstraints.xml, *FunctionsThatDoNotReturn
# Files already vendored are left as they are (some came from a later
# release; see third_party/ghidra/README.md), so this only adds.
#
#     GHIDRA=/path/to/ghidra_12.0.3_PUBLIC sh tools/vendor_ghidra_specs.sh
set -eu
: "${GHIDRA:?set GHIDRA to a Ghidra release folder}"
HERE=$(cd "$(dirname "$0")/.." && pwd)
DST="$HERE/third_party/ghidra"
cd "$GHIDRA/Ghidra"
{
  find Processors -path '*/data/languages/*' \( -name '*.ldefs' -o -name '*.pspec' -o -name '*.cspec' -o -name '*.opinion' \) -type f
  find Processors -path '*/data/patterns/*' -name '*.xml' -type f
  find Features/FileFormats/data/languages -name '*.opinion' -type f
  echo Features/Base/data/noReturnFunctionConstraints.xml
  find Features/Base/data -maxdepth 1 -name '*FunctionsThatDoNotReturn' -type f
} | LC_ALL=C sort | while read -r f; do
  if [ ! -e "$DST/$f" ]; then
    mkdir -p "$DST/$(dirname "$f")"
    cp "$f" "$DST/$f"
    echo "$f"
  fi
done
