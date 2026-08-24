# Contributing to repX

Thanks for your interest — repX is open source (MIT) and contributions are
welcome.

## Ground rules

1. **Keep the README honest.** If you add a capability, move it from "planned" to
   "works" in the README `Reality check` and `docs/ROADMAP.md`. Don't claim what
   isn't there.
2. **Tests are not optional** for logic. New parsing/detection/scheduling code
   ships with unit tests. Assembly primitives ship with a Rust reference and a
   cross-check test (see `repx-asm` for the pattern).
3. **No new dependencies without discussion.** The workspace is dependency-free
   today; that is a feature. A disassembler backend is the expected first
   exception, and it should be discussed in an issue first.
4. **Authorized-use framing stays.** Security tooling here is for authorized
   analysis. Don't add features whose only purpose is abuse.

## Getting started

```bash
cargo build
cargo test                 # runs every crate's tests, incl. asm cross-checks
cargo fmt --all
cargo clippy --all-targets # if you have clippy installed
```

## Adding an assembly primitive

1. Write the portable Rust reference first, under a `reference` module.
2. Add the `global_asm!` implementation per target arch; use the `concat!`
   symbol-decoration trick so macOS and Linux both link.
3. Add a known-answer test and a reference cross-check (small + fuzzed).
4. Expose a safe wrapper that falls back to the reference on unsupported targets.

## Commit / PR conventions

- Small, focused commits with clear messages.
- Describe *why*, not just *what*, in the PR body.
- Note any change to the public surface of a crate.
