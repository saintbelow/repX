# repx

Reverse engineering for programs, libraries and object files: a disassembler, a
decompiler, a debugger that steps both ways, and graphical and terminal
workspaces, with cross-references, function diffing, patching, and findings that
show their evidence.

```bash
npm install -g @saintbelow/repx

repx gui ./program
repx scan ./program
repx id ./program
repx decompile ./program --func main
repx debug ./program
```

This package contains a native binary for your platform: macOS and Linux on x64
and ARM64, and Windows on x64. It has no install scripts and downloads nothing
when it runs. Files stay on your machine, and only `repx debug` runs them.

Reads ELF, PE, Mach-O, COFF and WebAssembly, for x86, x86-64 and ARM64 code.
Documentation and source: <https://github.com/saintbelow/repX>.

Analyze only what you own or have permission to examine. License: MIT + No Capture
(MITNC-1.1); see `LICENSE`.
