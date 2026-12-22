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
- [ ] Phase 1: the analysis interface. Done: operand display (hex, decimal, signed,
  octal, binary, character, enum member, structure field), data (byte to qword,
  float, double, pointer, string, UTF-16, array, undefine), the Structures and
  Enums editors, and the Names and Defined data windows. Next: make code, delete
  and edit functions, repeatable and block comments, stack variables, patched
  bytes window, colours, and the pseudo-C actions (split, map and retype
  variables)
- [ ] Phase 2: the debugger as far as x64dbg goes, Windows included; more file
  formats; and many more CPUs, from Ghidra's SLEIGH processor specifications
- [x] Phase 3: merged into phase 2
- [ ] Phase 4: analyzers: library signatures, RTTI, exception data, language
  metadata
- [ ] Phase 5: scripting, import and export, diffing
- [ ] Phase 6: what only repX does: value history, decrypting by emulation,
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
