# Contributing

Contributions are welcome. repX is under the [MIT + No Capture License](LICENSE),
MITNC-1.1.

## Ground rules

1. **Claims match the code.** If you add or remove a capability, update the
   README and the [roadmap](docs/ROADMAP.md) in the same change.
2. **Logic comes with tests.** Compare with an independent source where one
   exists: LLVM for decoding, a C compiler for the decompiler.
3. **Input is hostile.** Parsers read untrusted files, so every access is
   bounds-checked and every size in a header is a claim. Nothing may panic, hang
   or allocate without limit.
4. **No new dependencies** in the native crates. Only `repx-wasm` has any.
5. **Facts come from the bytes.** Findings are rules that cite evidence. Add a rule
   with a file that should trigger it and a look-alike that shouldn't. repX has no
   language model and shouldn't gain one.
6. **Authorized use only.** Don't add features whose only purpose is abuse.

## Build and test

```bash
cargo build
cargo test
cargo fmt --all
cargo clippy --workspace --all-targets -- -D warnings
```

Before changing the decoders or the decompiler, also run:

```bash
cargo build --release -p repx-cli
python3 tools/decompile_check.py                # needs clang

llvm-objdump -d --print-imm-hex FILE > ref.dis
cargo run --release -p repx-core --example disasm_check -- aarch64 ref.dis
cargo run --release -p repx-core --example decompile_all -- FILE
```

Before changing the emulator or the debugger:

```bash
cargo build --release -p repx-core --example emulate_check
python3 tools/emulate_check.py                  # needs clang

cc -O2 -w -o audit tools/audit.c                # compares each step with the CPU
cargo run --release -p repx-debug --example audit -- ./audit 10000
```

After editing anything in `design/`, run `python3 tools/design.py`.

## Add a finding

1. Add a rule to `analyze` in `crates/repx-assist/src/findings.rs`, with a severity,
   an id, a title, and the evidence that fired it.
2. Add a test there with input that triggers it and input that shouldn't.

Reference bytes that repX also searches for must be stored masked, or repX will
find them in itself.

## Add a window or a command

A part of the workspace can keep to files of its own, so two people can work on two
windows at once:

1. `crates/repx-assist/src/workbench/NAME.rs`: what it asks the engine, listed in
   `PARTS` in `workbench.rs`. Name the requests that change nothing.
2. `crates/repx-cli/gui/NAME.js`: a function given `app`, listed in `gui/parts.js` and
   in `ASSETS` in `src/gui.rs`. It adds windows, commands and context-menu lines.
3. `design/features/parts/NAME.json` and `NAME.txt`: its commands and features, each
   with the test that proves it. Then run `python3 tools/design.py`.
4. `tools/gui/NAME.mjs`: its scenarios, run by `node tools/gui_check.mjs NAME.what`.

The page is built into the binary. To see edits without building again, name its
folder: `REPX_GUI_DIR=crates/repx-cli/gui repx gui FILE`, and reload.

## Add an assembly primitive

1. Write the portable Rust version in a `reference` module.
2. Add `global_asm!` versions, using the `concat!` symbol trick so macOS and
   Linux both link.
3. Test a known answer, and compare both versions on many inputs.
4. Fall back to the reference on other targets.

## Commits and pull requests

- Keep commits small and focused.
- Say why, not only what.
- Mention changes to a crate's public API.
