# repX

repX is an open-source reverse-engineering platform. It reads programs,
libraries, drivers and object files for Windows, macOS and Linux, and gives you
a disassembler, a decompiler, a debugger that steps both ways, control-flow
graphs, patching, and a reasoning engine that explains what code does and shows
its evidence. You can talk to it, it can put agents to work, and it learns from your
corrections, all with language models that run inside it.

Your files never leave your machine. Reading a file never runs it; only
`repx debug` does, and only when you ask. The native tools are written in Rust
with no third-party dependencies.

## Install

| With | Command |
|---|---|
| npm | `npm install -g @saintbelow/repx` |
| Homebrew | `brew install saintbelow/tap/repx` |
| pip, pipx, uv | `pipx install repx-cli` |
| macOS and Linux | `curl -fsSL https://github.com/saintbelow/repX/releases/latest/download/install.sh \| sh` |
| Windows | `irm https://github.com/saintbelow/repX/releases/latest/download/install.ps1 \| iex` |
| Scoop | `scoop install https://github.com/saintbelow/repX/releases/latest/download/repx.json` |
| Containers | `docker run --rm -v "$PWD:/work:ro" ghcr.io/saintbelow/repx explain ./program` |
| Nix | `nix run github:saintbelow/repX` |
| Cargo | `cargo install --git https://github.com/saintbelow/repX repx-cli` |

The [releases page](https://github.com/saintbelow/repX/releases) also has plain
binaries and `.deb`, `.rpm`, `.apk` and Arch packages. Every installer delivers
the same binaries, checked by SHA-256; [packaging](packaging/README.md) says how
each is made. To build it yourself:

```bash
git clone https://github.com/saintbelow/repX && cd repX
cargo build --release        # ./target/release/repx
```

## Start here

```bash
repx gui /bin/ls             # the workspace, in your browser
repx tui /bin/ls             # the same, in a terminal
repx explain /bin/ls         # what it does, and how repX knows
repx chat /bin/ls            # talk about it, or about anything else
repx agent /bin/ls           # let a team of agents analyse it and report
repx decompile /bin/ls       # the entry function as pseudo-C
repx debug ./program         # run it, stopped at its entry point
```

A file can be inside another file, for any command:

```bash
repx members app.apk
repx decompile 'app.apk!lib/arm64-v8a/libfoo.so' --func JNI_OnLoad
```

`repx help` lists every command, and [docs/CLI.md](docs/CLI.md) explains them.

## What it reads

| Kind | Formats | Depth |
|---|---|---|
| Programs and libraries | ELF, PE, Mach-O (thin and universal) | code, imports, exports, symbols, unwind data |
| Drivers, firmware stages, loaders | the same formats: `.sys`, `.efi`, `.ko`, `dyld`, `ld.so` | same |
| Object files | ELF `.o`, COFF `.obj`, Mach-O `.o`, import stubs | same, with relocations applied |
| WebAssembly | modules | every instruction, call graph |
| Archives | `.a`, `.lib`, `.rlib`, ZIP, APK, JAR, gzip, tar | open anything inside |
| Raw code | shellcode, memory dumps | with `--arch` and `--base` |
| Java class, DEX | | identified only |

Native code is decoded for **x86, x86-64 and AArch64**.

## What it does

- **Finds functions** from symbols, unwind tables and control flow, so stripped
  files work too. Follows jump tables and names calls through import stubs.
- **Decompiles** to C-like code with recovered variables, arguments, strings,
  loops and `switch`.
- **Explains.** The reasoning engine combines what a function calls, with which
  arguments, and what its loops and constants look like. Each conclusion lists
  the addresses behind it.
- **Debugs** a running program, one function emulated inside repX, or whatever
  gdbserver and QEMU can reach. Copy a paused process into the emulator to run
  ahead and step backwards; the process itself doesn't move.
- **Talks.** Ask who calls `malloc`, how `main` reaches `connect`, how to spot a
  Go binary, or what a black hole is. It chooses what to look at, shows each step,
  and links every place it mentions. An offline library of Wikipedia and Stack
  Exchange pages answers questions about the world. You can connect Claude for
  far stronger answers (`repx claude`, off by default, your own account); without
  it everything stays on your computer.
- **Works by itself.** Agents look into networking, cryptography, unsafe calls and
  more, start other agents, and report with evidence. They only read; names they
  suggest wait for you.
- **Learns.** With the larger model installed, it fine-tunes itself on names you
  give, answers you rate and documents you add, while your computer is idle.
  Nothing leaves it, and `repx train forget` undoes it.
- **Compares builds** with `repx diff`, function by function.
- **Keeps your work.** Names and comments are saved per file and shared by the
  GUI, the TUI and the command line.
- **Patches safely.** Byte edits, removed instructions and flipped jumps can be
  undone, and are only ever written to a new file.
- **Identifies** compilers, packers, libraries, crypto tables and embedded files.

### Debugger speed

Medians of five rounds on one Apple silicon Mac, with repX and LLDB both using
Apple's debugserver on the same program:

| Operation | repX | LLDB |
|---|---|---|
| Step one instruction | 12 µs | 2,879 µs |
| Continue to a breakpoint | 1.8 ms | 4.4 ms |
| Start a program | 63 ms | 90 ms |

repX is faster at stepping because it works most steps out itself, then writes
the result to the process before it next runs. The CPU takes any step repX can't
compute exactly. Repeat the measurement with
[`tools/debug_bench.py`](tools/debug_bench.py). IDA, Ghidra and x64dbg were not
measured.

### Themes

The GUI, the terminal interface and the website share three themes, Modern, CRT
and Analog, with eighteen palettes. Choose one in the GUI or with
`repx theme amber`. [docs/DESIGN.md](docs/DESIGN.md) shows how to add your own.

### About its intelligence

It has two parts.

**The reasoning engine** supplies every fact about a file. It is rules you can read
and change in [`mind.rs`](crates/repx-assist/src/mind.rs). It recognizes the
behaviours written into it, says so when nothing matches, and its percentages rank
evidence rather than measure probability.

**The models** decide what to look at and how to say it. A small one is built in,
trained from nothing on examples repX writes itself; it can't invent a function or an
address, because it can only point at what the engine found. A larger one, Qwen3 4B
fine-tuned on real reverse-engineering sessions, is a separate install. It reads code
and explains it in its own words, and can be wrong.
[docs/MODEL.md](docs/MODEL.md) says how they work, what they were made from and how
they scored.

## How it is checked

| Part | Compared with | Result |
|---|---|---|
| AArch64 decoder | LLVM, on 853,000 instructions from real programs | every length agrees |
| x86-64 decoder | LLVM, on 727,000 instructions from real programs | 99.99% of lengths agree; the rest are stray prefixes in data |
| Decompiler | the original C source: output is compiled, run and compared | 534 of 534 comparable functions, on 8 targets and 3 optimization levels |
| Emulator | the real CPU, on 145,080 calls across 24 builds | every result agrees |
| Computed debugger steps | the real CPU, on 96,168 steps of a varied program | registers, flags and memory agree |
| WebAssembly decoder | V8, on 58 modules | all 66,639 functions |
| Archive readers | Python and LLVM | byte for byte |
| Built-in model | 102 hand-written requests it had never seen | 98 understood exactly |

Eighteen more functions compile to vector code, which the decompiler shows as
intrinsics; those can't be compiled back, so they are not counted. Run the checks
yourself with [`decompile_check.py`](tools/decompile_check.py),
[`emulate_check.py`](tools/emulate_check.py) and the examples in
[`repx-core`](crates/repx-core/examples) and
[`repx-debug`](crates/repx-debug/examples).

## What it doesn't do

- **Debug everywhere yet.** Live debugging is tested on macOS, on x86-64 Linux with
  gdbserver, and with QEMU. Windows can emulate and connect, not launch. macOS
  doesn't allow debugging its own programs.
- **Decode** AVX-512, SVE, 32-bit ARM, MIPS, RISC-V or PowerPC instructions.
- **Decompile** Java, Android or .NET bytecode.
- **Unpack** packed programs. It tells you which packer was used.
- **Think like a large assistant.** Even its larger model is about a hundredth of
  their size.

Pseudo-C is for reading, not for recompiling a whole program. The
[roadmap](docs/ROADMAP.md) has the order of work.

## Documentation

- [Commands](docs/CLI.md)
- [The models](docs/MODEL.md)
- [Architecture](docs/ARCHITECTURE.md)
- [Design system](docs/DESIGN.md)
- [Packaging](packaging/README.md)
- [Graph format](docs/GRAPH.md)
- [WebAssembly and web API](docs/SERVERLESS_API.md)
- [Malware Atlas](docs/ATLAS.md)
- [Roadmap](docs/ROADMAP.md) and [vision](docs/VISION.md)
- [Changelog](CHANGELOG.md)

## Responsible use

repX is for authorized reverse engineering: your own software, malware research,
security audits, interoperability and CTFs. Analyze only what you own or have
permission to examine. See [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE). Written by Rishi Saha. Contributions are welcome; see
[CONTRIBUTING.md](CONTRIBUTING.md).
