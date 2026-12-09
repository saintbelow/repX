# repX — Roadmap

Ordered by dependency and honesty about effort. Checked items exist in this
repo. This is a foundation, not a finished tool.

## v0.1 — Foundation (this repo)
- [x] Cargo workspace, MIT license, CI-friendly zero-dependency build
- [x] `repx-asm`: AArch64 + x86-64 FNV-1a-64 via `global_asm!`, cross-checked
- [x] `repx-core::format`: ELF/PE/Mach-O/fat/Wasm/class/DEX/ZIP/ar detection
- [x] `repx-core::entropy`: Shannon entropy + magic dump
- [x] `repx-core::ir`: CFG scaffold with Graphviz `to_dot()`
- [x] `trnx-node`: registry, heartbeats, capability scheduling (in-memory)
- [x] `repx` CLI: `info`/`scan`/`asm`/`ir`/`nodes`/`banner`
- [x] `designs-assets`: banner, spinner, palette + TTY/`NO_COLOR`-aware renderer

## v0.2 — Real parsing
- [x] Normalized `Program` model (`repx-core::parse`): entry, segments,
      sections, symbols, libraries — one vocabulary across formats
- [x] ELF: program/section headers, `.symtab`/`.dynsym`, `DT_NEEDED`
      (32/64-bit, LE/BE; regression-tested on real clang output)
  - [ ] ELF relocations, versioned symbols, notes
- [x] Mach-O: load commands, segments/sections, `LC_SYMTAB`, `LC_MAIN`,
      dylibs; fat slices (host-preferred, `--slice N`)
  - [ ] `LC_UNIXTHREAD` entry decode, `LC_DYLD_INFO`/chained fixups, exports trie
- [x] PE: sections + permissions, entry point, import DLLs
  - [ ] PE exports, per-function imports (thunks), resources
- [x] `repx sections` / `symbols` / `strings` (ASCII + UTF-16LE) and `--json`
- [x] Mach-O `LC_CODE_SIGNATURE` range (signing certs/URLs labeled as metadata)
- [x] `repx id`: toolchain/runtime, packers, installers, library versions,
      crypto tables, validated embedded-file carving, next-step playbook;
      masked signature table; `repx hex`
  - [ ] Carve by size for more formats (gzip/zstd streams have no length field
        — needs a decoder pass), YARA-rule import, PE Rich-header decoding
- [x] `repx graph`: multi-file relationship graphs (links, binding-aware
      cross-file `resolves`, shared ident nodes, embedded/sections), JSON
      schema v1 + DOT + GraphML; WASM `GraphBuilder`; standalone interactive
      `graph-view.js` (docs/GRAPH.md)
  - [ ] PE per-function imports (thunks) so PE files get `resolves` edges
  - [ ] Re-exports (`LC_REEXPORT_DYLIB` chains, umbrella frameworks) followed
        when matching Mach-O bindings
  - [x] Call-graph edges for WebAssembly (`repx callgraph`, `calls` edges)
  - [ ] Call-graph edges for native code once disassembly exists (v0.3)
- [x] WebAssembly (`repx-core::wasm`): module parsing (types, imports,
      functions, exports, start, `name` + `producers` sections, memory64,
      shared memory) and a full instruction decoder (MVP, sign-ext, sat-trunc,
      bulk memory, ref types, multi-value, tail calls, EH incl. `try_table`,
      threads, SIMD immediates); `repx disasm` / `repx callgraph`; producers
      and import ABI in `repx id`; browser CODE view via `WasmModule`
  - [ ] GC-proposal (`0xfb`) instructions; SIMD mnemonics for every opcode
  - [ ] Data/element segment views, string recovery from data segments
- [ ] ZIP central-directory walk (APK/JAR member listing, DEX extraction)
- [ ] `repx-asm`: add a SIMD-accelerated byte/pattern scanner kernel

## v0.3 — Disassembly & IR
- [ ] Native linear + recursive-descent disassembly (realistically via a `capstone`-
      style backend or an `iced`-style decoder; hand-rolling all ISAs is not
      sane) feeding `repx-core::ir`
- [ ] Function discovery, real CFG construction, call graph
- [ ] IR normalization pass; render CFGs in the GUI

## v0.3.5 — remX, repX's own model engine
- [x] `crates/remx`: GGUF (mmap), F32/F16/BF16/Q4_0/Q4_1/Q5_0/Q5_1/Q8_0/
      Q4_K/Q5_K/Q6_K kernels (NEON + `sdot`, wasm SIMD), byte-level BPE,
      llama/qwen2/qwen3/qwen3moe, batched prompts, KV-cache reuse, sampling
- [x] Verified against Ollama (precise mode: 240/240 greedy tokens on
      Qwen3-Coder-30B-A3B); browser == native
- [x] `repx models` / `ask` / `chat` / `serve`; `explain` on remX by default
- [x] Memory: `remember`, `--save`, recall into prompts, SFT export
- [x] Web terminal: `ask`, `model load` (Web Worker), [ ASK REMX ]
- [ ] More architectures (Gemma 3, Phi-4, Mistral 3, SmolLM3), SentencePiece,
      Q2_K/Q3_K/IQ formats
- [ ] f16 KV cache, prompt-cache files, `madvise` prefetch for big models
- [ ] LoRA adapters loaded at run time (the fine-tune path from memory export)
- [ ] Multi-threaded wasm (SharedArrayBuffer) for bigger in-tab models

## v0.4 — Interface
- [x] Web GUI (`site/`): windows with minimize/maximize/close + taskbar,
      graph views, hex, WebAssembly code view, in-page shell, switchable CRT
      effects — all client-side
- [ ] Native desktop GUI (graph view, hex/disasm panes) — likely `egui`/`wgpu`
- [x] Prompt-driven assistant as a **thin client** to a local model
      (`repx explain`): offline findings, bounded injection-aware prompt,
      loopback-only OpenAI-compatible client, `--ask`/`--prompt`/`--json`
  - [ ] Structured proposals (JSON) + an approve/reject log that feeds
        renames/annotations back into analysis
  - [ ] Ignore code-signature blobs (Apple CRL URLs) in string indicators;
        analyze only the selected fat slice's strings
- [ ] Scoped, reversible patching workflow (apply/preview/revert)

## v0.5 — trnX network
- [ ] Node transport (gRPC/QUIC), authentication, discovery
- [ ] Distributed job dispatch on top of the existing scheduler
- [ ] Shared, replicated analysis library + signature sharing
- [ ] Raspberry-Pi / heterogeneous worker support

## Research (no promises)
- [ ] Sandboxed dynamic analysis / emulation ("own VM") — large, separate effort
- [ ] Voice capture control (wraps an STT engine)
- [ ] On-device model fine-tuning for RE tasks

## Explicit non-goals
- Reimplementing a language model in assembly (not practical; we call a model).
- Autonomous, unbounded binary modification (unsafe; human stays in the loop).
- "Killing" Ghidra/IDA on a timeline — earn parity feature by feature instead.
