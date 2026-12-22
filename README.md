# repX

repX is an open-source reverse-engineering platform. It reads programs,
libraries, drivers and object files for Windows, macOS and Linux, and gives you
a disassembler, a decompiler, a debugger that steps both ways, control-flow
graphs, cross-references, function diffing, patching, and findings that show
their evidence.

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
| Containers | `docker run --rm -v "$PWD:/work:ro" ghcr.io/saintbelow/repx scan ./program` |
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
repx app /bin/ls             # the same, in a window of its own (repx app --install adds it to your apps)
repx project new case-17 ./a ./b.so   # a project: several files and their work
repx tui /bin/ls             # the same, in a terminal
repx scan /bin/ls            # layout, entropy, and what stands out
repx id /bin/ls              # compiler, packer, libraries, crypto tables
repx decompile /bin/ls       # the entry function as pseudo-C
repx xrefs /bin/ls malloc    # everything that calls malloc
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
| Archives | `.a`, `.lib`, `.rlib`, ZIP, APK, JAR, gzip, tar, xz, `.lzma`, 7z, bzip2, zstd | open anything inside |
| Apple | universal binaries, the dyld shared cache | extract any image |
| Raw code | shellcode, memory dumps | with `--arch` and `--base` |
| .NET, Java class, DEX, APK manifest | | structure, IL, bytecode and Dalvik disassembled |
| Firmware | Intel HEX, S-records, U-Boot, UEFI volumes and TE images, Android boot images | structure, regions and parts |
| Crash dumps | ELF core dumps, Windows minidumps | threads, registers, modules |

`repx structure` shows every header and table of these as a tree with file
offsets: a PE's Rich header, resources (icons as pictures), Authenticode signers;
an ELF's symbol versions, relocations and unwind rules; a Mach-O's fixups, code
signature and Objective-C and Swift metadata. See [docs/CLI.md](docs/CLI.md).

Native code is decoded for **x86, x86-64 and AArch64** by repX's own decoders,
and through Ghidra's SLEIGH specifications for **32-bit ARM and Thumb-2, MIPS,
RISC-V, PowerPC, SPARC, AVR, MSP430, Hexagon, Xtensa, SuperH, 68000 and
ColdFire, 8051, Z80, 6502, eBPF and LoongArch** (`repx cpus` lists all 51
with their `--arch` names). Each is checked against LLVM or its processor
manual; only x86, x86-64 and AArch64 decompile and emulate.

## What it does

- **Finds functions** from symbols, unwind tables and control flow, so stripped
  files work too. Follows jump tables and names calls through import stubs.
- **Decompiles** to C-like code with recovered variables, arguments, strings,
  loops and `switch`.
- **Flags what stands out.** `repx scan` reports network, process and file
  capabilities, packers, high entropy, embedded addresses and odd entry points.
  Each finding lists the evidence behind it.
- **Debugs** a running program, one function emulated inside repX, or whatever
  gdbserver and QEMU can reach. On Windows it uses the system's own debugging
  interface, for 64-bit and 32-bit programs, with the memory map, handles, the
  SEH chain and hiding from the program. Copy a paused process into the emulator
  to run ahead and step backwards; the process itself doesn't move.
- **Compares builds** with `repx diff`: functions are paired by name, by
  identical code, then by likeness of instruction mix, calls and strings.
- **Reads through your types.** Import a C header and pseudo-C shows
  `conn->hdr.len` and `items[i].tag` instead of offsets, with parameter names from
  prototypes and enum names for constants. Layouts follow each target's compiler.
- **Keeps your work.** Names, comments and types are saved per file and shared
  by the GUI, the TUI and the command line. A project keeps several files and their
  work in one folder you can copy.
- **Works the way you already do.** Docked panels you can drag, split and float, a
  row of toolbars, and keymaps that give every command its IDA, Ghidra or x64dbg
  key. [FEATURES.md](docs/FEATURES.md) lists every feature, each proven by a test,
  and what is planned.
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
and Analog, with eighteen palettes. In the GUI each theme also has its own menu bar
and its own sounds: glass and soft ticks for Modern, an Amiga Workbench strip and
PC-speaker beeps for CRT, an engraved panel and relay clicks for Analog. Choose one
in the GUI or with `repx theme amber`. [docs/DESIGN.md](docs/DESIGN.md) shows how to
add your own.

## How it is checked

| Part | Compared with | Result |
|---|---|---|
| AArch64 decoder | LLVM, on 853,000 instructions from real programs | every length agrees |
| x86-64 decoder | LLVM, on 727,000 instructions from real programs | 99.99% of lengths agree; the rest are stray prefixes in data |
| Decompiler | the original C source: output is compiled, run and compared | 534 of 534 comparable functions, on 8 targets and 3 optimization levels |
| Pseudo-C read through types | the same, with a header's structures, enums and prototypes declared | 348 of 348 comparable functions, on 8 targets and 3 optimization levels |
| Type layouts | clang, on 9 targets and 69 headers of the macOS SDK | every size, alignment, member offset and bit-field of 1,393 structures |
| The graphical workspace | headless Chrome, driving every command through its menus and keys | 35 scenarios; no error in the page's console |
| Emulator | the real CPU, on 145,080 calls across 24 builds | every result agrees |
| Computed debugger steps | the real CPU, on 96,168 steps of a varied program | registers, flags and memory agree |
| WebAssembly decoder | V8, on 58 modules | all 66,639 functions |
| Archive readers | Python and LLVM | byte for byte |

Eighteen more functions compile to vector code, which the decompiler shows as
intrinsics; those can't be compiled back, so they are not counted. With types, 42
are vector code, and 18 on 32-bit x86 still read some memory by offset, which only
a 32-bit computer can run. Run the checks
yourself with [`decompile_check.py`](tools/decompile_check.py),
[`types_check.py`](tools/types_check.py),
[`gui_check.mjs`](tools/gui_check.mjs),
[`emulate_check.py`](tools/emulate_check.py) and the examples in
[`repx-core`](crates/repx-core/examples) and
[`repx-debug`](crates/repx-debug/examples).

## What it doesn't do

- **Debug everywhere yet.** Live debugging is tested on macOS, on x86-64 Linux with
  gdbserver, with QEMU, and on x86-64 Windows, whose tests run only in CI. ARM64
  Windows can emulate and connect, not launch. macOS doesn't allow debugging its
  own programs.
- **Decode** AVX-512, SVE, 32-bit ARM, MIPS, RISC-V or PowerPC instructions.
- **Decompile** Java, Android or .NET bytecode.
- **Unpack** packed programs. It tells you which packer was used.
- **Guess.** It has no language model and draws no conclusions it can't point
  to in the bytes. Naming and understanding stay with you.

Pseudo-C is for reading, not for recompiling a whole program. The
[roadmap](docs/ROADMAP.md) has the order of work.

## Documentation

- [Commands](docs/CLI.md)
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

The processor specifications in [`third_party/ghidra/`](third_party/ghidra/README.md)
(Ghidra's `*.slaspec`, `*.sinc`, `*.ldefs`, `*.pspec` and `*.cspec` files) come
from Ghidra and are under the Apache License 2.0; see [NOTICE](NOTICE).
