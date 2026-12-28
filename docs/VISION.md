# Vision

Reverse engineering should be open, local and honest about what it knows. repX
aims to be the tool you reach for first: install it in one step, open any
executable, and see exactly what is in it, with every fact traceable to the bytes.

## Principles

1. **Honesty over hype.** Claims match code that exists. When repX is unsure, it
   says so; when it can't follow something, it says where.
2. **Evidence for every conclusion.** An answer without an address to check is
   not an answer.
3. **Our own engine.** Parsing, decoding, analysis and decompiling are written here,
   in code you can read, with no language model guessing at what code means.
4. **You decide.** repX shows structure and evidence. A person chooses each name,
   comment and patch, and every patch can be undone.
5. **Local first.** Files and everything you do with them stay on your machine.
6. **Authorized use.** repX is for work you have permission to do.
7. **Source you can read.** All of it is public, under the
   [MIT + No Capture License](../LICENSE), MITNC-1.1.

## What it is measured against

Ghidra, IDA, Binary Ninja, radare2 and x64dbg represent decades of work. repX
doesn't match them yet, and the [roadmap](ROADMAP.md) says where it falls short.
It earns its place one verified feature at a time.
