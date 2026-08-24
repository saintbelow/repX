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
- [ ] Full ELF: program/section headers, symbols, relocations, dynamic info
- [ ] Full PE: sections, imports/exports, resources
- [ ] Full Mach-O: load commands, segments, symbol table; walk fat slices
- [ ] ZIP central-directory walk (真 APK/JAR member listing, DEX extraction)
- [ ] `repx-asm`: add a SIMD-accelerated byte/pattern scanner kernel

## v0.3 — Disassembly & IR
- [ ] Linear + recursive-descent disassembly (realistically via a `capstone`-
      style backend or an `iced`-style decoder; hand-rolling all ISAs is not
      sane) feeding `repx-core::ir`
- [ ] Function discovery, real CFG construction, call graph
- [ ] IR normalization pass; render CFGs in the GUI

## v0.4 — Interface
- [ ] Interactive GUI (graph view, hex/disasm panes) — likely `egui`/`wgpu`
- [ ] Prompt-driven assistant as a **thin client** to a local SLM; propose
      annotations/renames/patch suggestions, human approves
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
