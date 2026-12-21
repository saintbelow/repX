# Roadmap

Ordered by what helps most. Checked items are in the current code.

## Done

- [x] ELF, PE, Mach-O, COFF and WebAssembly; programs, libraries and objects
- [x] Archives: ar, ZIP, APK, JAR, gzip, tar
- [x] Decoders for x86, x86-64, AArch64 and WebAssembly
- [x] Functions, control flow, jump tables, references, call graphs
- [x] Decompiler, tested by recompiling its output
- [x] Reasoning engine, questions and name suggestions
- [x] repX's own language model: conversation, and agents that start others
- [x] Looking things up on the web, and remembering what was read
- [x] Comparing two builds
- [x] Debugger: live on macOS and Linux, remote servers, and emulation with exact undo
- [x] GUI, TUI, and the same workspace in a web page, with shared themes
- [x] Names, comments and reversible patches
- [x] Identification of toolchains, packers, libraries, crypto and embedded files

## Next

- [ ] Launching programs to debug on Windows, and live debugging on ARM64 Linux
- [ ] Conditional breakpoints, and stepping each thread separately
- [ ] Java class files and Android DEX: structure and bytecode
- [ ] .NET: metadata and IL
- [ ] PE resources, relocations and delay-loaded imports
- [ ] Mach-O chained fixups, Objective-C classes and methods
- [ ] Types: structures, arrays, and signatures you can edit
- [ ] Searching for byte patterns and instructions

- [ ] A larger model that follows longer conversations

## Later

- [ ] 32-bit ARM and Thumb, then RISC-V and MIPS
- [ ] AVX-512 and SVE
- [ ] A scripting interface
- [ ] Sharing a project between people

## Not planned

- Other people's language models, weights or datasets, and models that supply facts
  the analysis didn't find.
- Sending a file, or any part of one, anywhere.
- Patching without a person choosing each change.
- Running a file without being asked to.
