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
- [ ] ZIP central-directory walk (APK/JAR member listing, DEX extraction)
- [ ] `repx-asm`: add a SIMD-accelerated byte/pattern scanner kernel

## v0.3 — Disassembly & IR
- [ ] Linear + recursive-descent disassembly (realistically via a `capstone`-
      style backend or an `iced`-style decoder; hand-rolling all ISAs is not
      sane) feeding `repx-core::ir`
- [ ] Function discovery, real CFG construction, call graph
- [ ] IR normalization pass; render CFGs in the GUI

## v0.4 — Interface
- [ ] Interactive GUI (graph view, hex/disasm panes) — likely `egui`/`wgpu`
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
