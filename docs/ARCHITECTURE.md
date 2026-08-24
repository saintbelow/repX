# repX — Architecture

## Workspace crates

```
repx-cli  (bin: repx)     mainframe entry point, subcommands, UI/animation
   │  depends on
   ├── repx-core          format/arch detection, entropy, IR/CFG graph, triage
   │      └── repx-asm     native ASM<->Rust primitives (FNV-1a-64 today)
   └── trnx-node          node registry, heartbeats, worker scheduling
```

Each crate is independently testable. Today the whole workspace has **zero
third-party dependencies** — it builds offline against `std` plus Rust's
`global_asm!` intrinsic.

### repx-asm — the ASM ↔ Rust pipeline

The concrete realization of "instructions over asm and rust back and forth."
A primitive is written once in AArch64 and x86-64 assembly (injected with
`core::arch::global_asm!`) and once in portable Rust as a reference. The public
API calls assembly when the target has it and the Rust reference otherwise, and
every `cargo test` cross-checks the two — including a 512-length fuzz sweep.

Symbol decoration (Mach-O's leading underscore vs. ELF's bare name) is handled
with a `concat!`-built label so the same source works on macOS and Linux.

**Why start here:** it nails the calling convention, ABI, and build integration
on a primitive small enough to verify by hand, so bigger kernels (byte scanners,
entropy windows, disassembly inner loops) can follow the identical pattern.

### repx-core — analysis

- `format`: container + architecture detection from documented magic numbers
  (ELF, PE/COFF, Mach-O thin & fat, Wasm, Java class, DEX, ZIP/APK/JAR, ar).
  Header-only and bounds-checked — safe first-pass triage of untrusted input.
  The Mach-O-fat vs. Java-class `0xCAFEBABE` collision is disambiguated on the
  following field.
- `entropy`: Shannon entropy + a magic-byte dump for packing/encryption hints.
- `ir`: a typed control-flow graph (`Cfg` of `BasicBlock`s and classified
  edges) with `to_dot()` for Graphviz, cyclomatic complexity, and room for a
  future lifter to attach decoded instructions and SSA values.

### trnx-node — the network control plane

An in-memory registry: register nodes, advertise `Capability`s, send heartbeats,
derive `Health` from heartbeat age, and `pick_worker` by capability +
least-loaded + LRU. The clock is injectable so scheduling and health transitions
are deterministically testable. Transport, auth, and discovery are **not** here
yet — see `ROADMAP.md`.

### repx-cli — the mainframe

Hand-rolled arg parsing (no dependency) dispatching `info`, `scan`, `asm`, `ir`,
`nodes`, `banner`, `version`, `help`. The `design` module embeds the
`designs-assets/` files at build time and renders color/animation only on a TTY
(and never when `NO_COLOR` is set).

## Boundaries we keep honest

- **Untrusted input stays data.** Triage reads bytes; it never executes the
  target. Dynamic analysis, when it lands, will be sandboxed and opt-in.
- **The model is a client, not a core.** repX will call a local SLM through a
  narrow interface; the model never gets to mutate binaries without human
  approval.
