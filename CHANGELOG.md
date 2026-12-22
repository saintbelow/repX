# Changelog

## Unreleased

### Added

- Docked panels in the GUI, as in IDA and Ghidra: drag, split, float, close,
  reopen and maximize, with a layout of its own for each view.
- A row of toolbars, and every command from one catalog
  (`design/features/commands.json`) that makes the menus, toolbars, right-click
  menus, keys and command palette.
- Keymaps: every command's key as in IDA, Ghidra or x64dbg, and keys of your own.
- Preferences: themes with a live preview, code size, keyboard, toolbars, sound.
- A project's home, on the opening screen while it has nothing open; adding several
  files at once; file properties with MD5, SHA-1, SHA-256 and CRC-32; an undo
  history; references from an instruction; searching the pseudo-C; exporting the
  call graph and flow graphs as DOT and GraphML; threads and modules while
  debugging.
- Help ▸ What repX can do, and docs/FEATURES.md: every feature, ready or planned,
  with what it matches in IDA, Ghidra and x64dbg. `tools/design.py --check` fails
  if a ready feature's test doesn't exist.
- `tools/gui_check.mjs`: the workspace driven in headless Chrome, in CI.
- repX ▸ Quit repX: stops `repx gui` from the page, after asking twice, with a
  choice not to ask again.
- `repx app`: the workspace in a window of its own. On macOS a native AppKit and
  WebKit window, with the Mac's menus, open and save panels and full screen; on
  Windows and Linux, Edge or Chrome in app mode. `repx app --install` adds repX to
  Applications or the app menu, and each release has `repX.app` for both kinds of
  Mac. The app's icon is new, drawn from the repX mark.
- Phase 1 begins. Constants shown as hex, decimal, signed, octal, binary,
  characters, an enum's member or a structure's field (Q, H, B, R, M, T); data
  defined as bytes to qwords, floats, doubles, pointers, strings, UTF-16 strings
  and arrays, or undefined (D, A, *, U), and marked in the bytes; the Structures
  and Enums panels edit types field by field; the Names and Defined data lists;
  Data and Operands toolbars. The feature plan now aims at 10,000.
- Every list item has a ⋯ menu, and right-click gives it too: open it in any view,
  go to where it's used, show its bytes, rename, comment, bookmark, type or copy.
  Preferences ▸ Workspace chooses what a plain click does.
- In a browser, Back is Backspace, Alt ← and the mouse's back button, because a
  browser keeps Escape to leave full screen; in full screen Chrome and Edge leave
  Escape to repX. The desktop app keeps Escape for Back.
- Phase 1 is done: the rest of IDA's, Ghidra's and x64dbg's analysis commands.
  - Comments of every kind: repeatable ones shown wherever their address is used,
    lines before and after, plate comments, function comments, and block comments
    in the pseudo-C. Instructions and functions take colours, functions take
    Ghidra's tags, and ranges of the listing can be hidden and shown again.
  - Functions: make code (C), delete a function, move its end, append a tail,
    mark it as never returning, change an instruction's stack pointer change
    (Alt K), the stack frame (Ctrl K in IDA's keys), rename a register (V).
  - Operands: offset (O), stack variable (K), negate (_), bitwise not (~),
    written by hand (Alt F1), and Ghidra's equates (E) with an Equates window.
  - Types: a structure made from a selection of bytes or from the accesses
    through a variable, Alt Q to apply one, bit-field enums, alignment
    directives and Pascal strings. Built-in type libraries for the C library,
    POSIX and Win32 give real prototypes to the functions a program calls.
  - Pseudo-C: split a variable, map one onto another (=), reset or convert a
    pointer type, references to a field, collapse and expand blocks, the
    matching brace (%), and a number shown another way. Structures on the stack
    are shown as their members, and floating-point results come back typed.
  - Windows: patched bytes (revert one, export and import IDA's DIF files),
    problems, the program and symbol trees, the stack frame, type libraries, a
    notepad, a second listing, and graphs: proximity, the call graph, references
    to and from, with an overview, a new layout, zoom to fit and save as PNG.
  - Lists: columns chosen per list and sorting by any column, string
    references and calls into other modules, and the Strings window's setup.
  - Search: regular expressions (a linear-time engine of repX's own), within a
    selection, all occurrences, scalars in a range, address tables, direct
    references, encoded strings, matching instructions, code outside functions,
    and suspicious and error operands. Jump to a function, a name, a file offset,
    the next problem, code, data, unexplored or explored bytes, void operand or
    immediate.
  - The listing can show opcode bytes, line prefixes, the stack pointer and
    IDA's auto comments, in AT&T syntax or capitals, with what is picked lit
    everywhere; views can stop following each other. The bytes view shows 8 to
    64 bytes a row, words, dwords, qwords or floats, text as ASCII, Latin-1,
    UTF-16 or EBCDIC, and can be typed over. Layouts are saved by name, the font
    for code is chosen in Preferences, every tool has a screen-reader label, and
    the program or one function can be analysed again.
  - Moved on: assembling an instruction (phase 2, with the CPUs that can encode),
    grouping graph nodes and analysis options (phase 4), the Signatures and
    Selectors windows (phase 5). The Relocations window stays in phase 1, for
    relocation parsing.

### Fixed

- Clicking a string, or anything else that isn't code, no longer switches the
  listing to the bytes: it asks what to do, as the analyst chose.

- Opening a project with no files showed an error instead of the project.

- C types. `types --import` reads structures, unions, enums, typedefs,
  prototypes and `extern` variables from a header; `signature`, `local` and `data`
  apply them to functions, variables and globals; `layout` lays a header out with
  no program. The decompiler reads memory through them as members, array elements
  and enum names, names parameters from prototypes, spreads types along
  assignments and calls, and counts typed pointer arithmetic in elements.
- `tools/types_check.py`: layouts compared with clang on nine targets and on the
  macOS SDK's headers, and typed pseudo-C compiled back and run.
- Projects: `repx project` and `gui --project`, and New, Open and Recent
  projects in the GUI. A project is a folder holding copies of its files and their
  names, comments, types and bookmarks.
- In the GUI: undo and redo for every edit; renaming and typing variables, with
  every use lit; function signatures; bookmarks; making a function; typing
  globals and reading their values; searching bytes with wildcards, text, numbers
  and instruction text; exports, sections, symbols, bookmarks and comments lists;
  Types, Calls, Found and Findings panels; forward as well as back; export to
  pseudo-C, a listing, an address map or JSON, and importing names and types.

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
