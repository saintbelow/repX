# Changelog

## 0.2.0

repX becomes a full reverse-engineering platform with its own reasoning engine.

### Added

- Disassembler for x86, x86-64 and AArch64: `funcs`, `disasm`, `cfg`, `xrefs`
  and native `callgraph`.
- Decompiler: `decompile`.
- Graphical workspace: `gui`. Terminal workspace: `tui`.
- Reasoning engine behind `explain`, `ask` and `chat`.
- `diff`, to compare two builds.
- Names, comments and reversible byte patches, saved per file.
- COFF objects, import stubs and Mach-O objects. PE exports, per-function
  imports, unwind data and TLS callbacks.
- `members` and `extract`, and `outer!inner` paths in every command.
- `Workbench` in the WebAssembly package.
- npm packages with prebuilt binaries, and static Linux builds.

### Removed

- remX and everything that ran or called a language model: `models`,
  `--model`, `--endpoint`, `--prompt` and `--allow-remote`.
- `RemxEngine`, `remx_system` and `file_prompt` from the WebAssembly package.
- Fine-tuning export.

### Changed

- `ask` takes the file first: `repx ask FILE "question"`.
- `remember` and `memory` are now `note` and `notes`. Notes saved by 0.1 are
  still read.
- `--offline` and `--no-model` are accepted and do nothing, because repX is
  always offline.

## 0.1.0

First release: format parsing, identification, relationship graphs, WebAssembly
disassembly, and the website.
