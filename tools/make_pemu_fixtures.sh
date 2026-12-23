#!/bin/sh
# Rebuild the p-code emulator's fixtures from Ghidra itself
# (crates/repx-core/tests/fixtures/pemu/), for tests/pemu.rs:
#
#   opbehavior_cpp.txt.xz    Ghidra's C++ OpBehavior on every opcode and size
#                            (tools/ghidra_oracle/opbehavior_dump.cc)
#   opbehavior_java.txt.xz   Ghidra's Java emulator arithmetic on wide values
#                            and half, x87 and quad floats
#                            (tools/ghidra_oracle/OpBehaviorDump.java)
#   programs, their p-code and languages: tools/make_pemu_programs.py
#
#     GHIDRA=/path/to/ghidra_12.0.3_PUBLIC sh tools/make_pemu_fixtures.sh
#
# Needs the reference build from tools/ghidra_oracle.sh (target/ghidra-oracle)
# and a JDK. Nothing in the Ghidra release is changed; build outputs stay in
# target/pemu-oracle.
set -eu
: "${GHIDRA:?set GHIDRA to a Ghidra release folder}"
HERE=$(cd "$(dirname "$0")/.." && pwd)
ORACLE=${ORACLE:-$HERE/target/ghidra-oracle}
OUT="$HERE/target/pemu-oracle"
FIX="$HERE/crates/repx-core/tests/fixtures/pemu"
mkdir -p "$OUT" "$FIX"

# C++: link against Ghidra's own libdecomp.a (x86-64; Rosetta on Apple silicon).
clang++ -arch x86_64 -O2 -std=c++11 -I"$ORACLE/cpp" -o "$OUT/opbehavior_dump" \
  "$HERE/tools/ghidra_oracle/opbehavior_dump.cc" "$ORACLE/cpp/libdecomp.a" -lz
"$OUT/opbehavior_dump" > "$OUT/opbehavior_cpp.txt"
xz -9e -c "$OUT/opbehavior_cpp.txt" > "$FIX/opbehavior_cpp.txt.xz"

# Java: Ghidra's own jars.
CP=$(find "$GHIDRA/Ghidra/Framework" -name '*.jar' | tr '\n' ':')
javac -d "$OUT/java" -cp "$CP" "$HERE/tools/ghidra_oracle/OpBehaviorDump.java"
java -cp "$OUT/java:$CP" OpBehaviorDump > "$OUT/opbehavior_java.txt"
xz -9e -c "$OUT/opbehavior_java.txt" > "$FIX/opbehavior_java.txt.xz"

# Programs: lang_dump, then Ghidra's p-code for each CPU's program.
clang++ -arch x86_64 -O2 -std=c++11 -I"$ORACLE/cpp" -o "$OUT/lang_dump" \
  "$HERE/tools/ghidra_oracle/lang_dump.cc" "$ORACLE/cpp/libdecomp.a" -lz
clang++ -arch x86_64 -O2 -std=c++11 -I"$ORACLE/cpp" -o "$OUT/emulate_dump" \
  "$HERE/tools/ghidra_oracle/emulate_dump.cc" "$ORACLE/cpp/libdecomp.a" -lz
GHIDRA="$GHIDRA" ORACLE="$ORACLE" python3 "$HERE/tools/make_pemu_programs.py"

ls -l "$FIX"
