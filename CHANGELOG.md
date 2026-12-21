# Changelog

## 0.2.0

repX becomes a full reverse-engineering platform with its own reasoning engine.

### Added

- Disassembler for x86, x86-64 and AArch64: `funcs`, `disasm`, `cfg`, `xrefs`
  and native `callgraph`.
- Decompiler: `decompile`.
- Debugger: `debug`, and in both workspaces. It runs programs, emulates single
  functions, connects to gdbserver and QEMU, and steps backwards in the emulator.
- Graphical workspace: `gui`. Terminal workspace: `tui`.
- Three themes with eighteen palettes for every interface: `theme`. One icon set,
  liquid motion, right-click menus, hover previews and notices in the workspace,
  and a design page on the website.
- Reasoning engine behind `explain` and `ask`.
- repX's own small language model, trained from nothing on examples it writes
  itself. It runs the conversation in `chat` and in every workspace, and it runs
  agents: `agent`, and the Agents panel. Agents can start others, only read, and
  leave suggested names for you to approve.
- A larger model, Qwen3 4B fine-tuned on real reverse-engineering sessions, as a
  separate install: `brain`. It runs in repX's own code.
- Learning from its user while idle, on their computer: `train`.
- An offline library of Simple English Wikipedia and Stack Exchange answers, a
  written reference of 74 languages and 76 subjects, and your own documents:
  `learn` and `knowledge`.
- `diff`, to compare two builds.
- Names, comments and reversible byte patches, saved per file.
- COFF objects, import stubs and Mach-O objects. PE exports, per-function
  imports, unwind data and TLS callbacks.
- `members` and `extract`, and `outer!inner` paths in every command.
- `Workbench` in the WebAssembly package.
- npm packages with prebuilt binaries, and static Linux builds.
- Homebrew, Scoop, pip, Nix and container packages, `.deb`, `.rpm`, `.apk` and
  Arch packages, and one-line installers.

### Removed

- remX and everything that ran or called a language model: `models`,
  `--model`, `--endpoint`, `--prompt` and `--allow-remote`.
- `RemxEngine`, `remx_system` and `file_prompt` from the WebAssembly package.
- Fine-tuning export.

### Changed

- The website has a new design and runs the debugger's emulator in the page.
- `ask` takes the file first: `repx ask FILE "question"`.
- `remember` and `memory` are now `note` and `notes`. Notes saved by 0.1 are
  still read.
- Claude can be connected for stronger answers and agents (`repx claude`, or the
  switch in the GUI). It is off by default and uses your own Anthropic account;
  with it off, or with `--offline`, nothing leaves your computer. This is repX's
  only use of the network, made by the system's own `curl`.
- `--no-model` is accepted and does nothing; `--offline` now keeps a single run on
  this computer when Claude is on.

## 0.1.0

First release: format parsing, identification, relationship graphs, WebAssembly
disassembly, and the website.
