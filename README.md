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

- **remX — repX's own model engine** (`crates/remx`, `repx ask` / `chat` /
  `serve`) — a from-scratch, dependency-free Rust inference engine that runs
  open-weight GGUF models inside repX: memory-mapped loading, quantized
  integer kernels (AArch64 `sdot` in inline asm, NEON, wasm SIMD), byte-level
  BPE, grouped-query attention, RoPE, and mixture-of-experts routing. It runs
  Llama, Qwen2/3 and Qwen3-MoE models from `~/.repx/models` or Ollama's store
  with no server and no network, from a 0.6B model in a browser tab up to
  Qwen3-Coder-30B-A3B on a laptop. Verified token-for-token against Ollama
  (240/240 greedy tokens in precise mode on the 30B MoE). It doesn't train
  models; it **grows** through memory the analyst approves (`repx remember`,
  `--save`), recalled into later prompts and exportable as fine-tuning data.
  Details, tiers, speeds and the serve API: [`docs/REMX.md`](docs/REMX.md).
- **Identification + playbook** (`repx id`, `repx-core::ident`) — the "what is
  this, and where do I start?" pass, in one static scan:
  - **toolchain/runtime**: Go (with version), Rust (rustc commit), C++,
    Swift/Objective-C, .NET, Java/DEX, PyInstaller, Electron, Node SEA/pkg,
    Nim, Delphi, AutoIt, kernel modules, and compilers from their embedded
    banners (GCC, clang, MSVC Rich header);
  - **packers & installers** (UPX, MPRESS, ASPack, PECompact, NSIS, Inno Setup,
    and commercial protectors — flagged only);
  - **library versions** (OpenSSL/LibreSSL/BoringSSL, zlib, libcurl, libpng,
    Lua…) for vulnerability lookups;
  - **crypto constant tables** (AES, SHA-1/2, MD5, CRC-32, ChaCha/Salsa,
    Blowfish, Base64) to cross-reference into crypto code;
  - **embedded files**, binwalk-style: executables, archives and compressed
    streams, images, certificates/PEM, filesystems, device trees — validated
    *past* the magic (chunk chains walked, xz header CRCs checked) because every
    decoder carries its format's magic as a constant. Certificates inside a
    Mach-O code signature are labeled as such, not reported as content.

  Each hit cites evidence and an offset; the playbook turns them into ordered
  next steps (unpack first, decompile managed code, recover Go names…). The
  signature table is stored XOR-masked so repX never matches itself.
- **Relationship graphs** (`repx graph`, `repx-core::graph`) — point it at
  files or whole folders (app bundles, firmware dumps, plugin dirs) and get a
  directed graph of how they connect: which file loads which library, which
  file's imports another file actually defines (Mach-O bindings decoded from
  two-level-namespace ordinals, verified against `nm -m`; ELF by name,
  preferring direct dependencies), and shared toolchain/crypto/library nodes
  that cluster files built the same way. Exports JSON (stable schema), DOT,
  and GraphML for Graphviz, Gephi, yEd, and Cytoscape. No call edges for
  native code yet (that needs a native disassembler); WebAssembly gets real
  ones, below. Contract and embedding guide: [`docs/GRAPH.md`](docs/GRAPH.md).
- **WebAssembly disassembly + call graphs** (`repx disasm`, `repx callgraph`,
  `repx-core::wasm`) — repX's first instruction decoder. WebAssembly is fully
  specified, so repX decodes *every* instruction: MVP, sign-extension,
  saturating truncation, bulk memory, reference types, multi-value, tail
  calls, exception handling (legacy `try` and `try_table`), threads/atomics,
  and SIMD immediates. Listings carry file offsets, block depth, and resolved
  call targets with names from the `name` section; the `producers` section
  says which toolchain built the module (rustc, clang, Emscripten,
  wasm-bindgen…), and imports reveal the ABI (WASI, Emscripten, wasm-bindgen,
  Go). Call graphs come from decoded `call`s; indirect calls are counted,
  never guessed. GC-proposal opcodes stop decoding of that function and say
  so. Checked on 58 real modules (rustc/wasm-bindgen, Emscripten, clang,
  QuickJS, tree-sitter, a 25 MB TTS engine with threads and SIMD):
  66,639 of 66,639 function bodies decode to their exact end, and imports and
  exports match V8's `WebAssembly.Module` exactly on all 58.
- **`repx hex`** — xxd-style dump at any offset (`--at 0x…`), labeled with the
  section or segment it falls in.
- **`repx` CLI** — static triage of a binary: container format, CPU architecture,
  word size, endianness, size, content hash, entropy, and magic bytes.
- **Structural parsing** (`repx-core::parse`) — ELF, Mach-O (thin + fat), PE,
  and WebAssembly are parsed into one normalized model: entry point, segments with RWX
  permissions, named sections, symbol tables (defined vs. imported, local vs.
  global), and linked libraries. `repx sections`/`symbols`/`strings` expose it,
  and `--json` emits it for other tools. Every parser is bounds-checked and
  fuzz-style tested so hostile or truncated input can't crash it. Not yet:
  relocations, PE exports/resources, Mach-O chained fixups (see ROADMAP).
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
- **Assistant** (`repx-assist`, `repx explain`) — two separable halves. First,
  deterministic rules that run fully offline and cite evidence: W^X memory,
  UPX markers, entry point outside code, capability-revealing imports (network,
  exec, dynamic loading, anti-debug, cross-process memory, crypto), and
  URL/IP/shell strings. Second, an optional **local** model (any
  OpenAI-compatible server: Ollama, LM Studio, llama.cpp, vLLM) that answers
  with *proposals* over those facts. Loopback-only unless you pass
  `--allow-remote`. Binary strings are fenced as untrusted data against prompt
  injection, and `--prompt` shows exactly what would be sent. It never patches
  or runs anything.
- **`designs-assets/`** — ASCII logo, spinner frames, and color palette consumed
  by an animated, `NO_COLOR`-aware terminal renderer (the "fun like Claude Code"
  layer).

The **native toolchain** (`repx-asm`/`repx-core`/`trnx-node`/`repx-assist`/`remx`/`repx-cli`)
has zero third-party dependencies — it compiles against `std` plus the Rust `global_asm!`
intrinsic and builds offline. The only crate that pulls dependencies is the
optional **`repx-wasm`** bridge (`wasm-bindgen`/`serde`), which is excluded from the
default workspace set so a bare `cargo build`/`cargo test` stays dependency-free.

- **WebAssembly bridge** (`repx-wasm`) — compiles `repx-core`, the
  `repx-assist` rule engine and remX to `wasm32` (~750 KB) and exposes
  `triage_json`, `inspect_json`/`inspect_slice_json` (same shape as
  `repx info --json`), `explain_json` (offline findings), `ident_json`
  (identification + playbook), `strings_json`, a `GraphBuilder` class
  (`add(name, bytes)` → `toJson`/`toDot`/`toGraphml`), and a `WasmModule`
  class (`infoJson`, `disasmJson`, `callgraphJson`, `xrefsJson`, `findFunc`)
  that decodes a module once and then disassembles on demand, and a
  `RemxEngine` class that runs a GGUF model in the page step by step.
  This powers a **live, in-browser triage demo** on rsaha.tech (the file
  never leaves your machine) and a Vercel Edge API. Built and published
  (`@saintbelow/repx-wasm`) by `.github/workflows/wasm.yml`; see
  [`docs/SERVERLESS_API.md`](docs/SERVERLESS_API.md).
- **Landing page** (`site/`) — a phosphor-terminal page (green/amber/cyan CRT
  themes, plus a green-bar line-printer theme for light mode) with a
  drag-and-drop inspector running the bridge above entirely client-side:
  identification and playbook with copyable commands, facts, findings,
  sections/segments/symbols, and a hex viewer you can jump into from any
  section or hit. Drop a `.wasm` and the CODE view opens: a filterable
  function table, listings with clickable call targets, back/forward,
  callers/callees, and the call graph around the current function. Drop
  several files or a folder and it becomes an interactive network (drag,
  zoom, search, filter, inspect any file, export); the renderer,
  `site/graph-view.js`, is standalone and embeddable. Every pane is a window
  (minimize, maximize, close, taskbar), there's an in-page `repx` shell on
  the same engine, and the CRT effects (scanlines, glow, refresh band,
  motion) each switch off. remX lives in the shell (`ask`, `model`,
  `remember`) and behind **[ ASK REMX ]**: under `repx serve` it uses the
  model from disk, on static hosting a model loaded into a Web Worker. No
  third-party requests; a strict Content-Security-Policy
  only allows its own origin. Binary-derived text is rendered with
  `textContent` only, tested with hostile ELFs whose symbol names and compiler
  banners are HTML payloads.
  `site/build.sh && python3 -m http.server -d site 8000`.

GitHub Actions builds & tests on Linux/macOS/Windows and ships cross-architecture
`repx` binaries (linux/macOS x86-64 + aarch64, windows x86-64) on every `v*` tag.

## Malware Atlas

Run `cargo run -p repx-cli -- serve --no-model` and open **Malware Atlas** on the home page, or go to `http://127.0.0.1:8000/atlas/`. The Atlas feeds also work with `python3 -B site/serve.py`. The collector uses the Python 3 standard library and fetches publisher data only when the Atlas is open. Static-only hosting needs a service for the same-origin `/api/atlas/` routes.

The globe and flat map adapt the projection and dotted land mask from IEEE-SB-Website’s enrollment globe. Country markers use approximate positions from [Google’s DSPL country table](https://github.com/google/dspl/blob/master/samples/google/canonical/countries.csv). The searchable list includes observations without map coordinates.

| Layer | What a country represents | Update cadence |
|---|---|---|
| Botnet sinkholes | IPs seen contacting sinkholes. Select a malware tag to query its country distribution for the same observation day. Tags may overlap. | [Shadowserver](https://dashboard.shadowserver.org/) publishes daily. repX checks hourly. |
| Botnet controllers | Hosting country of an endpoint reported for a tracked family. The last observation date stays visible for historical entries. | [Feodo Tracker](https://feodotracker.abuse.ch/blocklist/) checked hourly. |
| Ransomware claims | Victim country for a claim recorded under the publishing group’s name. | [Ransomware.live](https://www.ransomware.live/) recent feed checked every two minutes. |
| Live sensor | Country of the host observed by your sensor. | Local log polled every two seconds while the layer is open. |

To connect a sensor, start either server with `REPX_SENSOR_LOG` pointing to its newline-delimited JSON log. For Suricata EVE, repX reads alerts tagged with `alert.metadata.malware_family`, counts each event under its first family, and uses `src_geoip.country_iso_code` if your pipeline provides it. Alerts without that enrichment appear under Unspecified country. For a custom sensor, each observation has a stable string `id`, an ISO 8601 `observed_at` with a UTC offset, a `family`, and an optional two-letter `country`. Use the observed host’s country. For example, a sensor adapter could emit:

```json
{"id":"example-event-1","observed_at":"2026-12-14T12:00:00Z","family":"Example family","country":"IN"}
```

The live layer counts distinct events in the past 15 minutes from the newest 2 MiB of complete lines. The server sends aggregate counts and times to the browser. Each public feed retains its most recent successful response in the user's cache if a refresh fails. Locations describe the observed devices, hosting infrastructure or reported victims. An individual operator’s identity requires independent attribution evidence.

## Quick start

```bash
cargo build
cargo test                       # includes the asm-vs-reference hash check
cargo run -p repx-cli -- banner  # animated logo
cargo run -p repx-cli -- id    /bin/ls             # what is it + next steps
cargo run -p repx-cli -- hex   /bin/ls --at 0x4000 --len 64
cargo run -p repx-cli -- graph /Applications/Firefox.app/Contents/MacOS   # how files connect
cargo run -p repx-cli -- graph some/dir --format dot | dot -Tsvg -o graph.svg
cargo run -p repx-cli -- info  /bin/ls             # format + structure summary
cargo run -p repx-cli -- scan  /bin/ls             # adds entropy + magic
cargo run -p repx-cli -- info  /bin/ls --slice 0   # pick a fat-binary slice
cargo run -p repx-cli -- sections /bin/ls
cargo run -p repx-cli -- symbols  /bin/ls open     # name-substring filter
cargo run -p repx-cli -- strings  /bin/ls --min 8
cargo run -p repx-cli -- info  /bin/ls --json      # machine-readable
cargo run -p repx-cli -- explain /usr/bin/curl --offline   # rule-based findings
cargo run -p repx-cli -- explain /usr/bin/curl --prompt    # see the exact model prompt
cargo run -p repx-cli -- disasm   app.wasm                # functions, producers, decode health
cargo run -p repx-cli -- disasm   app.wasm --func main    # one function's listing
cargo run -p repx-cli -- callgraph app.wasm --func main --depth 2 --format dot
cargo run -p repx-cli -- models                    # GGUF models remX can run, by tier
cargo run -p repx-cli -- ask "what is this?" --file /bin/ls   # remX, offline
cargo run -p repx-cli -- chat                      # conversation with memory
cargo run -p repx-cli -- serve                     # web UI + remX on 127.0.0.1:8000
cargo run -p repx-cli -- nodes                     # trnX registry demo
```

With a local model server running (e.g. `ollama serve`), drop `--offline`:
`repx explain <file> [--model qwen3-coder:30b] [--ask "does it phone home?"]`.

## Workspace layout

```
repX/
├── crates/
│   ├── repx-asm/     ASM<->Rust native pipeline (hand-written primitives)
│   ├── repx-core/    detection, parsing, wasm disassembler, id, graphs, JSON, IR
│   ├── repx-assist/  rule findings, remX/HTTP model clients, memory, prompts
│   ├── remx/         remX: GGUF model engine (kernels, tokenizer, MoE)
│   ├── trnx-node/    trnX node-network skeleton
│   ├── repx-cli/     the `repx` mainframe entry point
│   └── repx-wasm/    repx-core → WebAssembly bridge (powers rsaha.tech)
├── designs-assets/   ASCII art, spinner frames, palette, renderer inputs
├── site/             landing page + in-browser inspector (build.sh → pkg/)
└── docs/             VISION.md · ARCHITECTURE.md · ROADMAP.md · GRAPH.md
```

## Reality check

The `/mars` brief for this project is deliberately huge. Being honest about
feasibility is the fastest path to actually shipping. Roughly:

| Vision item | Status / honest note |
|---|---|
| ASM ↔ Rust native pipeline | **Real & working** in `repx-asm` (small, will grow). |
| Multi-format loader (ELF/PE/Mach-O/APK/…) | **Working for ELF/Mach-O/PE**: segments, sections, symbols, libraries. Relocations, PE exports/resources, APK members are next. |
| High-density IR graph | **Skeleton exists**; needs a lifter to fill it. WebAssembly call graphs are real today. |
| Multi-architecture disassembly | **WebAssembly: working** (every instruction; checked against V8 on 58 real modules). **Native ISAs: planned** (v0.3), realistically on `capstone`/`iced`-style backends. |
| Dynamic analysis / own VM | **Research.** A real sandbox/emulator is a large, separate effort. |
| `trnX` distributed node network | **Skeleton**; transport, auth, discovery are TODO. |
| Local LLM assistant to explain/patch binaries | **Explain works**, on remX in-process (or any loopback OpenAI-compatible server): offline rules + model proposals. Model output is proposals, and it can still misread facts. Proposal *approval* and patching are not built yet. |
| Own model ("repx-slm") | **remX engine works** (runs Llama/Qwen/Qwen3-MoE GGUF natively and in the browser, verified against Ollama). It does **not** train models: weights come from open-weight releases under their licenses; repX's model grows through analyst-approved memory, exportable for fine-tuning. |
| Voice capture control | **Planned** (later; wraps a speech-to-text engine). |
| "SLM fully developed through assembly" | **Partly, honestly scoped.** remX's inference engine is repX's own Rust code with hand-written assembly in its hottest kernel (`sdot`); a whole model in assembly is still not practical, and training one is a separate, GPU-scale effort. |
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
