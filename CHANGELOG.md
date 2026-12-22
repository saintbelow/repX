# Changelog

## 0.2.0

repX becomes a full reverse-engineering platform.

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
- Findings in `scan`: capabilities, packers, entropy, embedded addresses and odd
  entry points, each with the evidence behind it.
- `diff`, to compare two builds function by function: by name, by identical code,
  then by likeness of instruction mix, calls and strings.
- A details panel for the function at hand in the graphical workspace.
- A menu bar in the graphical workspace, with File, Edit, Jump, Search, View,
  Debug, Options and Help, and a toolbar. Each theme gives it a body: frosted glass
  for Modern, an Amiga Workbench strip for CRT, an engraved panel for Analog. The
  Help menu searches every command, and the name is the application menu.
- A radial menu on code: right-click opens eight actions in a ring at the pointer,
  chosen by a flick in their direction.
- A calmer workspace: panes meet edge to edge, the toolbar is bare glyphs, and the
  accent colour marks only what is selected.
- Sounds, made by the browser from `design/sounds.json`: a voice for each theme,
  on in CRT and Analog, off in Modern, with a mute switch. The website's design
  page plays every one.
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
- `explain` and `ask`. Findings are in `scan`; questions are answered by the
  structural commands, such as `xrefs`, `callgraph` and `decompile`.
- `remember` and `memory`, and the notes API in `repx serve`. Names and comments
  are kept per file instead.

### Changed

- The website has a new design and runs the debugger's emulator in the page.
- `--offline` and `--no-model` are accepted for old scripts and do nothing.

## 0.1.0

First release: format parsing, identification, relationship graphs, WebAssembly
disassembly, and the website.
