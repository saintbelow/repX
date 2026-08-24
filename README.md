<!-- designs-assets/banner.txt is the canonical ASCII logo; keep in sync -->
```
   ██████╗ ███████╗██████╗ ██╗  ██╗
   ██╔══██╗██╔════╝██╔══██╗╚██╗██╔╝
   ██████╔╝█████╗  ██████╔╝ ╚███╔╝
   ██╔══██╗██╔══╝  ██╔═══╝  ██╔██╗
   ██║  ██║███████╗██║     ██╔╝ ██╗
   ╚═╝  ╚═╝╚══════╝╚═╝     ╚═╝  ╚═╝
```

# repX — an open, AI-assisted reverse-engineering toolkit

**Author:** Rishi Saha · **License:** MIT · **Status:** `v0.1` foundation (this repo)

repX is an open-source reverse-engineering and binary-analysis framework. The
long-term vision is a multi-architecture toolkit with a high-density IR graph, a
native **assembly ↔ Rust** runtime pipeline, static and dynamic analysis, and an
optional local AI assistant driven by prompts (and eventually voice). `repX` is
the **mainframe**; `trnX` is the interconnected **node network** that shares work
and a growing analysis library across machines (workstations, Raspberry Pis,
cloud runners).

This repository is the **honest foundation** — not the finished product. It
already builds and runs real code. See the [Reality check](#reality-check) below
so nobody is misled about what exists today versus what is a research goal.

---

## What works right now

- **`repx` CLI** — static triage of a binary: container format, CPU architecture,
  word size, endianness, size, content hash, entropy, and magic bytes.
- **Native ASM ↔ Rust pipeline** (`repx-asm`) — a hand-written FNV-1a-64 hash
  primitive implemented in **AArch64 and x86-64 assembly**, called directly from
  Rust via `global_asm!`, with a pure-Rust reference and cross-check tests. This
  is the seed of the "instructions over asm and rust back and forth" idea.
- **Format & architecture detection** (`repx-core::format`) — ELF, PE/COFF,
  Mach-O (thin + fat), WebAssembly, Java class, ZIP-family (APK/JAR), and `ar`
  archives, decoded from documented magic numbers — no external crates.
- **IR / CFG skeleton** (`repx-core::ir`) — a typed control-flow graph with a
  `to_dot()` Graphviz exporter, the seed of the "IR graph".
- **`trnX` node registry** (`trnx-node`) — in-memory node registration,
  heartbeats, capabilities, and least-recently-used worker selection.
- **`designs-assets/`** — ASCII logo, spinner frames, and color palette consumed
  by an animated, `NO_COLOR`-aware terminal renderer (the "fun like Claude Code"
  layer).

The **native toolchain** (`repx-asm`/`repx-core`/`trnx-node`/`repx-cli`) has zero
third-party dependencies — it compiles against `std` plus the Rust `global_asm!`
intrinsic and builds offline. The only crate that pulls dependencies is the
optional **`repx-wasm`** bridge (`wasm-bindgen`/`serde`), which is excluded from the
default workspace set so a bare `cargo build`/`cargo test` stays dependency-free.

- **WebAssembly bridge** (`repx-wasm`) — compiles `repx-core::triage` to `wasm32`
  and exposes `triage_json(bytes)` to JavaScript. This powers a **live, in-browser
  triage demo** on rsaha.tech (the file never leaves your machine) and a Vercel Edge
  API. Built and published (`@saintbelow/repx-wasm`) by `.github/workflows/wasm.yml`;
  see [`docs/SERVERLESS_API.md`](docs/SERVERLESS_API.md).

GitHub Actions builds & tests on Linux/macOS/Windows and ships cross-architecture
`repx` binaries (linux/macOS x86-64 + aarch64, windows x86-64) on every `v*` tag.

## Quick start

```bash
cargo build
cargo test                       # includes the asm-vs-reference hash check
cargo run -p repx-cli -- banner  # animated logo
cargo run -p repx-cli -- info  /bin/ls
cargo run -p repx-cli -- scan  /bin/ls    # adds entropy + magic
cargo run -p repx-cli -- nodes            # trnX registry demo
```

## Workspace layout

```
repX/
├── crates/
│   ├── repx-asm/     ASM<->Rust native pipeline (hand-written primitives)
│   ├── repx-core/    format + architecture detection, IR/CFG graph
│   ├── trnx-node/    trnX node-network skeleton
│   ├── repx-cli/     the `repx` mainframe entry point
│   └── repx-wasm/    repx-core → WebAssembly bridge (powers rsaha.tech)
├── designs-assets/   ASCII art, spinner frames, palette, renderer inputs
└── docs/             VISION.md · ARCHITECTURE.md · ROADMAP.md
```

## Reality check

The `/mars` brief for this project is deliberately huge. Being honest about
feasibility is the fastest path to actually shipping. Roughly:

| Vision item | Status / honest note |
|---|---|
| ASM ↔ Rust native pipeline | **Real & working** in `repx-asm` (small, will grow). |
| Multi-format loader (ELF/PE/Mach-O/APK/…) | **Started**; header detection works, full parsing is next. |
| High-density IR graph | **Skeleton exists**; needs a disassembler/lifter to fill it. |
| Multi-architecture disassembly | **Planned.** Realistically leans on `capstone`/`iced`-style backends. |
| Dynamic analysis / own VM | **Research.** A real sandbox/emulator is a large, separate effort. |
| `trnX` distributed node network | **Skeleton**; transport, auth, discovery are TODO. |
| Local LLM assistant to explain/patch binaries | **Planned & realistic** as a *thin* client to a local model (e.g. an on-device SLM). See note below. |
| Voice capture control | **Planned** (later; wraps a speech-to-text engine). |
| "SLM fully developed through assembly" | **Not feasible as literally stated.** Training/running a modern language model is done in optimized C++/CUDA/Rust; hand-writing one in assembly is not practical. repX will *call* a model, not reimplement one in asm. |
| "Model that patches any binary however it likes" | **Reframed for safety & realism:** the assistant *proposes* patches; a human approves them, and repX applies well-scoped, reversible edits. Never autonomous, never unbounded. |
| "Ex-terminator of Ghidra/IDA/x64dbg" | Treat as motivation, not a v1 deliverable. Those tools represent many thousands of engineer-years. |

None of that is a reason not to build — it's the map for building the right
things in the right order. See `docs/ROADMAP.md`.

## Responsible use

repX is dual-use security software for **authorized** reverse engineering,
malware research, CTFs, and interoperability work. Analyze only binaries you own
or are explicitly permitted to examine. See `SECURITY.md`.

## Contributing

Open source and PRs welcome — see `CONTRIBUTING.md`.
