# Roadmap

Ordered by what helps most. Checked items are in the current code.

## Done

- [x] ELF, PE, Mach-O, COFF and WebAssembly; programs, libraries and objects
- [x] Archives: ar, ZIP, APK, JAR, gzip, tar
- [x] Decoders for x86, x86-64, AArch64 and WebAssembly
- [x] Functions, control flow, jump tables, references, call graphs
- [x] Decompiler, tested by recompiling its output
- [x] Findings with evidence: capabilities, packers, entropy, embedded addresses
- [x] Comparing two builds, function by function
- [x] Debugger: live on macOS and Linux, remote servers, and emulation with exact undo
- [x] GUI, TUI, and the same workspace in a web page, with shared themes
- [x] Names, comments and reversible patches
- [x] Identification of toolchains, packers, libraries, crypto and embedded files
- [x] Types: structures, unions, enums and prototypes from C headers, laid out for
  nine targets, read through by the decompiler
- [x] Searching for byte patterns, text, numbers and instructions
- [x] Projects of several files, kept in a folder that can be shared

## Phases

[FEATURES.md](FEATURES.md) lists every feature by phase, and counts what is ready
against a target of 10,000. A feature counts as ready only when a test proves it.

- [x] Phase 0: docked panels, toolbars, keymaps of IDA, Ghidra and x64dbg,
  Preferences, projects of several files, undo for every edit
- [x] Phase 1: the analysis interface: operand display in every form IDA
  and Ghidra have, equates, data of every kind, the Structures and Enums editors,
  comments of every kind, colours, hidden ranges, making code and editing
  functions, stack frames, built-in type libraries, the pseudo-C actions, patched
  bytes, problems, program and symbol trees, call and reference graphs, list
  columns and sorting, regular-expression and structural searches, listing and
  bytes view options, layouts, and the Relocations window
- [ ] Phase 2: the debugger as far as x64dbg goes, Windows included; more file
  formats; and many more CPUs, from Ghidra's SLEIGH processor specifications.
  Done: x64dbg's breakpoints, tracing, memory, process and register tools on
  macOS and Linux; Windows debugging through its own interface (counted once
  Windows CI has run it); every structure of PE, .NET, ELF, Mach-O, Java, DEX,
  firmware images and minidumps, and xz, 7z, bzip2 and Zstandard; 48 CPU
  variants from Ghidra's specifications, each checked against LLVM or its
  manual. Left: child processes, memory-execute breakpoints and protection
  changes (beyond what the GDB protocol allows), the RISC-V vector extension,
  more CPU variants, and lifting the new CPUs to pseudo-C
- [x] Phase 3: merged into phase 2
- [x] Phase 4: analyzers: demangling, RTTI, C++ and Windows exception data, DWARF
  and PDB, library signatures, calling conventions, known constants, Rust panic
  locations, stack strings, API hashing and text hidden by a key
- [x] Phase 5: scripting (`repx pipe`, a Python client, a script console), import
  and export with IDA, Ghidra, x64dbg and radare2, comparing builds, and tools:
  calculator, converter, checksums, entropy, snapshots
- [ ] Phase 6: Ghidra's engine, in Rust, then everything else Ghidra has. Each
  part is ported from the C++ and Java of Ghidra 12.0.3 (Apache-2.0) and checked
  against Ghidra itself: its own decompiler and SLEIGH, built from that release's
  source by `tools/ghidra_oracle.sh`, and its regression tests.
  - Wave 1, the engine: full p-code from SLEIGH for every language variant
    Ghidra has (182); a p-code emulator for every CPU; Ghidra's decompiler,
    which replaces repX's own once it matches Ghidra on Ghidra's regression
    tests and passes repX's compile-and-run checks; Ghidra's data-driven
    analysis (function-start patterns, compiler specifications, non-returning
    functions); and the file formats and file systems Ghidra reads that repX
    doesn't yet.
  - Later waves: Ghidra's other analyzers and constant propagation, PDB in
    full, Function ID and BSim, the SLEIGH assembler, version tracking, and
    every window and action of Ghidra's that repX lacks, in repX's own interface.
- [ ] Phase 7: what only repX does: value history, decrypting by emulation,
  solving for input

## Next

- [ ] Launching programs to debug on Windows, and live debugging on ARM64 Linux
- [ ] Conditional breakpoints, and stepping each thread separately
- [ ] Java class files and Android DEX: structure and bytecode
- [ ] .NET: metadata and IL
- [ ] PE resources, relocations and delay-loaded imports
- [ ] Mach-O chained fixups, Objective-C classes and methods
- [ ] Structures on the stack, and types for floating-point returns

## Later

- [ ] 32-bit ARM and Thumb, then RISC-V and MIPS
- [ ] AVX-512 and SVE
- [ ] A scripting interface

## Not planned

- Language models, chat or agents: repX shows evidence, people draw conclusions.
- Sending a file, or any part of one, anywhere.
- Patching without a person choosing each change.
- Running a file without being asked to.
