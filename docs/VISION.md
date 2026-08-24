# repX — Vision

repX is an open-source, AI-assisted reverse-engineering and binary-analysis
framework. The goal is a multi-architecture toolkit that a reverse engineer
drives with prompts (and later voice), backed by a native **assembly ↔ Rust**
runtime for the hot paths and a distributed node network (**trnX**) that shares
work and a growing analysis library.

- **repX** — the *mainframe*: the tool the user runs, its UI, orchestration, and
  the local model client.
- **trnX** — the *node network*: interconnected workers and a shared library of
  analyzed artifacts and signatures, so the system gets better as more binaries
  flow through it.

## Principles

1. **Honesty over hype.** Every claim in the README maps to code that exists or a
   roadmap item that doesn't pretend to. The `Reality check` table is a feature.
2. **Human-in-the-loop.** The assistant *proposes*; a human *approves*. Patches
   are well-scoped and reversible. No autonomous, unbounded binary modification.
3. **Authorized use only.** repX is for binaries you own or are permitted to
   analyze — malware research, CTFs, interoperability, security auditing.
4. **Native where it counts.** Assembly kernels for the genuinely hot loops,
   Rust for everything else. Assembly is a scalpel, not the whole body.
5. **Open source, forever.** MIT-licensed. Contributions welcome.

## What repX is *not* (by design)

- Not a from-scratch reimplementation of a language model in assembly. Modern
  models run on optimized C++/CUDA/Rust kernels; repX *calls* a local model, it
  does not hand-write one in asm.
- Not a magic "patch any binary however it likes" button. That is neither safe
  nor achievable; see principle 2.
- Not a drop-in replacement for Ghidra/IDA on day one. Those are decades of
  work. repX aims to be a genuinely useful, open, scriptable alternative that
  earns its place feature by feature.

See `ARCHITECTURE.md` for how the pieces fit and `ROADMAP.md` for order of work.
