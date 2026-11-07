# repX — Architecture

## Workspace crates

```
repx-cli  (bin: repx)     mainframe entry point, subcommands, UI/animation
   │  depends on
   ├── repx-assist        rule-based findings, prompt builder, local-model client
   │      └── repx-core
   ├── repx-core          detection, parsing, strings, JSON, IR/CFG graph, triage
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
- `parse`: structural parsing (`elf`, `macho`, `pe`) into one normalized
  `Program` — entry, segments + RWX perms, sections, symbols, libraries —
  built on `read`, a bounded endian-aware reader where every access returns
  `Option`. Hostile offsets become `None` and a note, never a panic; tests
  truncate and bit-flip real compiler output to enforce that.
- `strings` (ASCII + UTF-16LE with offsets) and `json`, a ~150-line
  dependency-free serializer behind every `--json` flag and the WASM
  `inspect_json`. Addresses are hex strings so JavaScript never rounds them.
- `ir`: a typed control-flow graph (`Cfg` of `BasicBlock`s and classified
  edges) with `to_dot()` for Graphviz, cyclomatic complexity, and room for a
  future lifter to attach decoded instructions and SSA values.

### repx-assist — the assistant

- `findings`: deterministic rules over an `Inspection` plus its strings.
  Each `Finding` has a stable id, a severity, and concrete evidence.
  Capability rules describe what a binary *can* do, never intent.
- `prompt`: packs facts, findings, and a budgeted selection of strings into a
  system/user pair. Strings are attacker-controlled, so they sit inside a
  fence whose delimiters are stripped from the data, with control characters
  escaped and lengths capped. The system prompt marks findings as
  authoritative and the fenced data as non-instructions.
- `http`: hand-rolled HTTP/1.1 over `std::net` (timeouts, `Content-Length`
  and chunked bodies, a 16 MiB cap). Plain `http://` only, so no TLS dependency.
- `client`: the whole model contract is `Model::complete(&Prompt) -> String`,
  with no tools and no callbacks into repX. `OpenAiCompat` talks to
  `/chat/completions` and refuses non-loopback hosts unless `allow_remote`.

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
