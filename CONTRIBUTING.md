# Contributing

Contributions are welcome. repX is MIT-licensed.

## Ground rules

1. **Claims match the code.** If you add or remove a capability, update the
   README and the [roadmap](docs/ROADMAP.md) in the same change.
2. **Logic comes with tests.** Compare with an independent source where one
   exists: LLVM for decoding, a C compiler for the decompiler.
3. **Input is hostile.** Parsers read untrusted files, so every access is
   bounds-checked and every size in a header is a claim. Nothing may panic, hang
   or allocate without limit.
4. **No new dependencies** in the native crates. Only `repx-wasm` has any.
5. **Facts come from the analysis.** The reasoning engine is rules that cite
   evidence. Add a rule, with a function that should match it and a look-alike
   that shouldn't. The built-in model only chooses and phrases, and is trained on
   nothing but examples repX writes itself.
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

## Teach the model something

1. Add phrases, or a new kind of request, to `tools/slm/generate.py`. A new action
   also needs a line in `spec.py` and code in `crew.rs` or `desk.rs`.
2. Add questions to `tools/slm/exam.txt` in your own words. The generator refuses to
   train on them. Look only at the odd half while you work.
3. Train with `tools/slm/train.py`, which needs an Apple silicon Mac, and report the
   scores in [docs/MODEL.md](docs/MODEL.md).

To add to what repX knows, write an entry in `knowledge/languages.txt` or
`knowledge/topics.txt`. That needs no training.

## Add a behaviour to the reasoning engine

1. Write a small function that shows it in
   `crates/repx-core/tests/fixtures/mind.c`, and an innocent one that looks
   similar. The build command is at the top of that file.
2. Add a `Case` to `infer` in `crates/repx-assist/src/mind.rs`. Give each piece
   of evidence a weight and the address it came from.
3. Add both functions to `crates/repx-assist/tests/mind.rs`.

Reference bytes that repX also searches for must be stored masked, or repX will
find them in itself.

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
