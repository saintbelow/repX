# repx

Reverse engineering for programs, libraries and object files: a disassembler, a
decompiler, a debugger that steps both ways, and graphical and terminal
workspaces, with an engine that explains what code does and shows its evidence, and
a small language model of its own that you can talk to and that runs agents.

```bash
npm install -g @saintbelow/repx

repx gui ./program
repx explain ./program
repx chat ./program
repx agent ./program
repx decompile ./program --func main
repx debug ./program
```

This package contains a native binary for your platform: macOS and Linux on x64
and ARM64, and Windows on x64. It has no install scripts. Files stay on your
machine, and only `repx debug` runs them. In a conversation, repX may look something
up on Wikipedia or Stack Exchange, sending only the words of your question;
`repx web off` stops that.

Reads ELF, PE, Mach-O, COFF and WebAssembly, for x86, x86-64 and ARM64 code.
Documentation and source: <https://github.com/saintbelow/repX>.

Analyze only what you own or have permission to examine. MIT license.
