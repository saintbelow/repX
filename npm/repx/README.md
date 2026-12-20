# repx

Reverse engineering for programs, libraries and object files: a disassembler, a
decompiler, a graphical workspace and a terminal one, with an engine that
explains what code does and shows its evidence.

```bash
npm install -g @saintbelow/repx

repx gui ./program
repx explain ./program
repx ask ./program "who calls malloc?"
repx decompile ./program --func main
```

This package contains a native binary for your platform: macOS and Linux on x64
and ARM64, and Windows on x64. It has no install scripts and downloads nothing
when it runs. Files are read on your machine and never uploaded or executed.

Reads ELF, PE, Mach-O, COFF and WebAssembly, for x86, x86-64 and ARM64 code.
Documentation and source: <https://github.com/saintbelow/repX>.

Analyze only what you own or have permission to examine. MIT license.
