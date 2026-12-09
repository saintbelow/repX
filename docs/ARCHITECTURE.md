# repX — Architecture

## Workspace crates

```
repx-cli  (bin: repx)     mainframe entry point, subcommands, UI/animation
   │  depends on
   ├── repx-assist        rule findings, prompts, remX + HTTP model clients, memory
   │      ├── repx-core
   │      └── remx          GGUF model engine (zero deps)
   ├── repx-core          detection, parsing, wasm disassembly, ident, graphs, JSON, IR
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
- `strings` (ASCII + UTF-16LE with offsets) and `json`: a dependency-free
  serializer behind every `--json` flag and the WASM exports, plus a strict,
  depth-limited parser for model-server responses. Addresses are hex strings
  so JavaScript never rounds them.
- `ident`: identification in one multi-pattern pass (patterns bucketed by
  first byte). Signatures are XOR-masked at compile time by a `const fn` and
  unmasked only in memory, so no binary built from this crate — including
  repX — contains them in plaintext and matches itself. Text markers must
  start a token; risky markers get structural checks (NSIS `0xDEADBEEF`
  header, UPX version bytes, Node's SEA fuse `:1`); library versions must look
  like a banner, not prose. Carving validates past the magic (PNG/GIF chains
  walked to the end, xz header CRC-32, SQLite header fields) and labels
  certificates inside a Mach-O code signature. `playbook()` turns hits into
  ordered next steps.
- `graph`: `GraphBuilder` keeps a per-file summary (libraries, imports with
  their binding, exports, sections, ident hits — not the bytes) and builds a
  directed graph: `links` (matched to input files by basename), `resolves`
  (Mach-O imports only against their bound library via the two-level-namespace
  ordinal the Mach-O parser decodes into `Symbol::lib_ordinal`; by-name imports
  prefer direct dependencies), shared `identifies` nodes, and `contains`.
  Serializes to a versioned JSON schema, DOT, and GraphML (XML-escaped, with
  characters XML 1.0 forbids dropped). Contract: `docs/GRAPH.md`.
- `wasm`: WebAssembly module parsing (LEB128 cursor, every section,
  `name` and `producers` custom sections) and an instruction decoder driven
  by opcode tables (MVP, `0xfc` misc, `0xfd` SIMD immediates, `0xfe`
  threads). `disassemble` yields lines with file offset, block depth, and
  resolved call target; `CallMap` decodes every function once (callees,
  callers, indirect-call counts, completeness) and backs `module_json`,
  `call_graph_with` (`function`/`import` nodes, `calls` edges in the graph
  schema), and the browser's `WasmModule`. `to_program` maps a module into
  `Program` so `info`/`sections`/`symbols`/`graph` work on it too. GC-proposal
  opcodes end that function's listing with an explicit error.
- `ir`: a typed control-flow graph (`Cfg` of `BasicBlock`s and classified
  edges) with `to_dot()` for Graphviz, cyclomatic complexity, and room for a
  future lifter to attach decoded instructions and SSA values.

### remx — the model engine

Runs open-weight GGUF transformers in-process (details: `docs/REMX.md`).
`gguf` (bounds-checked, mmap'd), `quant` (+ `neon`, `wsimd`: integer dot
products over 8-bit activations, unpack-once rows for batches), `tokenizer`
(byte-level BPE, hand-written pre-tokenizers), `model` (attention, RoPE,
SwiGLU, MoE; batched prompt processing), `pool` (persistent threads),
`sample`, `chat` (templates that encode content with specials disabled, and
the `Stepper` generation state machine), `catalog` (model discovery and
tiers), `toy` (an in-memory model for tests).

### repx-assist — the assistant

- `findings`: deterministic rules over an `Inspection` plus its strings.
  Each `Finding` has a stable id, a severity, and concrete evidence.
  Capability rules describe what a binary *can* do, never intent. String
  needles (UPX markers, URL schemes, shell paths) are XOR-masked like `ident`'s
  signatures, so repX never reports its own rule text.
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
- `local`: `Model` served by remX in this process, with streaming events
  (prompt progress, text) and a per-conversation KV cache.
- `memory`: analyst-approved notes and Q&A (`~/.repx/remx/memory.jsonl`),
  BM25 recall by words and by file hash, chat-format export.

### trnx-node — the network control plane

An in-memory registry: register nodes, advertise `Capability`s, send heartbeats,
derive `Health` from heartbeat age, and `pick_worker` by capability +
least-loaded + LRU. The clock is injectable so scheduling and health transitions
are deterministically testable. Transport, auth, and discovery are **not** here
yet — see `ROADMAP.md`.

### repx-cli — the mainframe

Hand-rolled arg parsing (no dependency) dispatching `id`, `info`, `scan`,
`sections`, `symbols`, `strings`, `hex`, `graph`, `disasm`, `callgraph`,
`explain`, `models`, `ask`, `chat`, `remember`, `memory`, `serve`, `asm`,
`ir`, `nodes`, `banner`, `version`, `help`. `serve` is a hand-rolled
HTTP/1.1 server on loopback (static site + remX API with Host/Origin/
content-type checks). Output to a
closed pipe (`repx disasm big.wasm | head`) ends quietly: the default `SIGPIPE`
disposition is restored at startup. The `design` module embeds the
`designs-assets/` files at build time and renders color/animation only on a TTY
(and never when `NO_COLOR` is set).

## Boundaries we keep honest

- **Untrusted input stays data.** Triage reads bytes; it never executes the
  target. Dynamic analysis, when it lands, will be sandboxed and opt-in.
- **The model is a client, not a core.** repX will call a local SLM through a
  narrow interface; the model never gets to mutate binaries without human
  approval.
