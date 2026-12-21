#!/usr/bin/env sh
# Build the repX landing page: compile repx-core + repx-assist to WebAssembly
# and place the module next to the static page. Serve the site/ directory:
#
#   site/build.sh && python3 -m http.server -d site 8000
#
# Requires wasm-pack and the wasm32-unknown-unknown target (via rustup).
set -eu
cd "$(dirname "$0")/.."

# If another rustc (e.g. Homebrew's) shadows rustup on PATH, cargo can't find
# rustup's wasm32 standard library. Prefer rustup's toolchain for this build.
if command -v rustup >/dev/null 2>&1; then
  PATH="$(dirname "$(rustup which cargo)"):$PATH"
  export PATH
fi

wasm-pack build crates/repx-wasm --target web --release \
  --out-dir ../../site/pkg --no-pack

# The workspace is the page `repx gui` serves. Here it finds no local server
# and runs on the WebAssembly module instead.
mkdir -p site/workspace/pkg
cp crates/repx-cli/gui/* site/workspace/
cp crates/repx-slm/model/repx.slm site/workspace/model.slm # fetched when chat is first used
echo 'export * from "../../pkg/repx_wasm.js"; export { default } from "../../pkg/repx_wasm.js";' > site/workspace/pkg/repx_wasm.js

# The sample buttons load real compiler-produced ELF objects: one for the
# inspector, and a small set for the graph (main.o resolves helpers from
# liba.o; all share a compiler).
mkdir -p site/sample
F=crates/repx-core/tests/fixtures
cp "$F/hello_x64.o" site/sample/hello_x64.o
cp "$F/mind_x64.o" site/sample/mind_x64.o # the live panel at the top of the page
cp "$F/sample.wasm" site/sample/sample.wasm
cp "$F/graph_main_x64.o" site/sample/main.o
cp "$F/graph_liba_x64.o" site/sample/liba.o
for a in x86 a64 a64be armeb; do cp "$F/hello_$a.o" "site/sample/hello_$a.o"; done

echo "site ready: python3 -m http.server -d site 8000"
