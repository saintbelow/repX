#!/bin/sh
# Build the Rust panic-location fixtures from crates/repx-core/tests/
# fixtures/panics.rs (no_std, panic=abort):
#   libpanics_a64.dylib   rustc for aarch64-apple-darwin, a stripped dylib
#   panics_x64.obj        rustc for x86_64-pc-windows-msvc, an object
# Needs rustup with both targets (rustup target add x86_64-pc-windows-msvc).
set -eu
HERE=$(cd "$(dirname "$0")/.." && pwd)
cd "$HERE/crates/repx-core/tests/fixtures"
RUSTC=$(rustup which rustc)
FLAGS="--edition 2021 -C panic=abort -C opt-level=2 -C debuginfo=0 --remap-path-prefix=$PWD=."
"$RUSTC" $FLAGS --crate-type cdylib --target aarch64-apple-darwin -C strip=symbols -C link-arg=-lSystem panics.rs -o libpanics_a64.dylib
"$RUSTC" $FLAGS --crate-type lib --emit obj --target x86_64-pc-windows-msvc panics.rs -o panics_x64.obj
rm -f libpanics.rlib
ls -l libpanics_a64.dylib panics_x64.obj
