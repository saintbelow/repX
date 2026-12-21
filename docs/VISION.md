# Vision

Reverse engineering should be open, local and honest about what it knows. repX
aims to be the tool you reach for first: install it in one step, open any
executable, and see what it does and why repX thinks so.

## Principles

1. **Honesty over hype.** Claims match code that exists. When repX is unsure, it
   says so; when it can't follow something, it says where.
2. **Evidence for every conclusion.** An answer without an address to check is
   not an answer.
3. **Our own engine.** The analysis and the reasoning are written here, in code you
   can read. The language model is trained here from nothing, on examples repX
   writes itself, and it never supplies a fact.
4. **You decide.** repX suggests names and shows behaviour. A person chooses each
   rename and each patch, and every patch can be undone.
5. **Local first.** Files stay on your machine. Looking something up sends only the
   words of a question, shows its source, and can be turned off.
6. **Authorized use.** repX is for work you have permission to do.
7. **Open source.** MIT-licensed.

## What it is measured against

Ghidra, IDA, Binary Ninja, radare2 and x64dbg represent decades of work. repX
doesn't match them yet, and the [roadmap](ROADMAP.md) says where it falls short.
It earns its place one verified feature at a time.
