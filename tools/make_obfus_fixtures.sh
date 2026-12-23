#!/bin/sh
# Build the obfuscation fixtures from crates/repx-core/tests/fixtures/
# obfus.c: obfus_x64.o, obfus_x86.o, obfus_a64.o (clang -O1) and
# obfus_x64.dll (clang-cl /O1, lld-link).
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
for t in x86_64:x64 i686:x86 aarch64:a64; do
  "$LLVM/clang" --target=${t%%:*}-linux-gnu -O1 -fno-pic -fno-stack-protector -c obfus.c -o "obfus_${t##*:}.o"
done
"$LLVM/clang-cl" --target=x86_64-pc-windows-msvc /c /O1 /GS- /Fo"$TMP/o.obj" obfus.c
"$TMP/lld-link" /dll /nodefaultlib /noentry /noimplib /force:unresolved /Brepro /export:stack_url \
  /export:stack_command /export:stack_wide /export:stack_words /export:resolve /export:is_wpm \
  /export:hash_name /export:reveal_url /export:enc_url,DATA /export:enc_agent,DATA /export:enc_cmd,DATA \
  /out:obfus_x64.dll "$TMP/o.obj" >/dev/null 2>&1 || true
ls -l obfus_*.o obfus_x64.dll
