#!/bin/sh
# Build the calling-convention fixture from crates/repx-core/tests/fixtures/
# conv.cpp: conv_x86.obj, a 32-bit Windows object whose decorated symbols
# (_f, _f@8, @f@8, ?f@C@@QAE...) say each function's convention.
# Needs LLVM's clang-cl (LLVM=/opt/homebrew/opt/llvm/bin by default).
set -eu
LLVM=${LLVM:-/opt/homebrew/opt/llvm/bin}
HERE=$(cd "$(dirname "$0")/.." && pwd)
cd "$HERE/crates/repx-core/tests/fixtures"
"$LLVM/clang-cl" --target=i686-pc-windows-msvc /c /O2 /GS- /Foconv_x86.obj conv.cpp
ls -l conv_x86.obj
