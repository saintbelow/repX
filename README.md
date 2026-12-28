<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/media/banner-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="docs/media/banner-light.svg">
  <img alt="repX: reverse engineering, end to end, on your own machine"
       src="docs/media/banner-dark.svg">
</picture>

**A disassembler, a decompiler, a debugger that steps both ways, and every structure of the
files you open, in one Rust binary with no third-party dependencies.**
The workspace docks, toolbars and keys work the way IDA, Ghidra and x64dbg do.

[![CI](https://github.com/saintbelow/repX/actions/workflows/ci.yml/badge.svg)](https://github.com/saintbelow/repX/actions/workflows/ci.yml)
[![License: MITNC-1.1](https://img.shields.io/badge/license-MITNC--1.1-7d9dff)](LICENSE)
[![Dependencies: none](https://img.shields.io/badge/dependencies-none-3ddc97)](Cargo.toml)
[![Features](https://img.shields.io/badge/features-1%2C001%20ready%2C%20each%20tested-7d9dff)](docs/FEATURES.md)
[![CPUs](https://img.shields.io/badge/CPUs-51-3ddc97)](#what-it-reads)
[![Platforms](https://img.shields.io/badge/runs%20on-macOS%20%C2%B7%20Linux%20%C2%B7%20Windows-555)](#install)

[See it work](#see-it-work) · [Install](#install) · [Start here](#start-here) ·
[The workspace](#the-workspace) · [What it reads](#what-it-reads) ·
[What it does](#what-it-does) · [How it is checked](#how-it-is-checked) ·
[Docs](#documentation)

</div>

## See it work

![A tour of repX: a program opened from a project, a call followed, the graph, the command palette, a string's menu, a structure, the bytes, four themes, then the program debugged live](docs/media/tour.webp)

<sub>Recorded by [`tools/tour.mjs`](tools/tour.mjs) from repX itself: headless Chrome drives
the workspace on [`beacon`](tools/beacon.c), a small program in this repository,
then debugs it on the real CPU. Nothing is staged. [Full size, as MP4](docs/media/tour.mp4).</sub>

Your files never leave your machine. Reading a file never runs it; only the debugger does,
and only when you ask.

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
binaries, `.deb`, `.rpm`, `.apk` and Arch packages, and `repX.app` for both kinds of Mac.
Every installer delivers the same binaries, checked by SHA-256;
[packaging](packaging/README.md) says how each is made. To build it yourself:

```bash
git clone https://github.com/saintbelow/repX && cd repX
cargo build --release        # ./target/release/repx
```

## Start here

```bash
repx gui /bin/ls             # the workspace, in your browser
repx app /bin/ls             # the same, in a window of its own
repx app --install           # add repX to your Applications or app menu
repx project new case-17 ./a ./b.so   # a project: several files and their work
repx tui /bin/ls             # the workspace in a terminal
repx scan /bin/ls            # layout, entropy, and what stands out
repx id /bin/ls              # compiler, packer, libraries, crypto tables
repx decompile /bin/ls       # the entry function as pseudo-C
repx xrefs /bin/ls malloc    # everything that calls malloc
repx structure app.dll       # every header and table, with file offsets
repx debug ./program         # run it, stopped at its entry point
```

A file can be inside another file, for any command:

```bash
repx members app.apk
repx decompile 'app.apk!lib/arm64-v8a/libfoo.so' --func JNI_OnLoad
```

`repx help` lists every command, and [docs/CLI.md](docs/CLI.md) explains them.

## The workspace

Every view is a docked panel: drag a tab to split or float it, double-click to fill the
window. Read, Graph, Bytes and Debug each keep their own layout. Every picture here was
taken by [`tools/tour.mjs`](tools/tour.mjs); click one to see it full size.

| Read: listing, pseudo-C and details, linked | Graph: the control-flow graph |
|---|---|
| [![The listing, pseudo-C and details of dispatch](docs/media/read.webp)](docs/media/read.webp) | [![The control-flow graph of main](docs/media/graph.webp)](docs/media/graph.webp) |
| **Debug: beacon running for real, stopped in `dispatch`** | **The memory map of the live process** |
| [![Live debugging with registers, stack, memory and call stack](docs/media/debug.webp)](docs/media/debug.webp) | [![The memory map, registers and stack](docs/media/memory-map.webp)](docs/media/memory-map.webp) |
| **Structures, laid out per target, read by the pseudo-C** | **Every structure of a file, icons included** |
| [![A structure's fields and the pseudo-C reading through them](docs/media/structures.webp)](docs/media/structures.webp) | [![The File structure panel on a DLL](docs/media/structure.webp)](docs/media/structure.webp) |

<details>
<summary><b>More of the workspace</b>: bytes, menus, the palette, Preferences, call graphs,
breakpoints, the catalog, 51 CPUs and the start screen</summary>
<br>

| Bytes: an array defined in place, and what reads it | A menu on every item |
|---|---|
| [![The bytes view with an array defined](docs/media/bytes.webp)](docs/media/bytes.webp) | [![The menu of a string](docs/media/item-menu.webp)](docs/media/item-menu.webp) |
| **Go to anything, or run any command** | **Preferences: themes, keys, toolbars** |
| [![The command palette](docs/media/palette.webp)](docs/media/palette.webp) | [![Preferences](docs/media/preferences.webp)](docs/media/preferences.webp) |
| **Callers and callees around a function** | **Breakpoints with conditions, logs and counts** |
| [![The proximity graph](docs/media/proximity.webp)](docs/media/proximity.webp) | [![The breakpoints window](docs/media/breakpoints.webp)](docs/media/breakpoints.webp) |
| **RISC-V, decoded from Ghidra's specification** | **What repX can do: every feature, and its test** |
| [![RISC-V code](docs/media/riscv.webp)](docs/media/riscv.webp) | [![The feature catalog](docs/media/catalog.webp)](docs/media/catalog.webp) |
| **The start: open a file, or a recent project** | |
| [![The start screen](docs/media/welcome.webp)](docs/media/welcome.webp) | |

</details>

### Four looks, twenty-one palettes

| Modern | CRT | Analog |
|---|---|---|
| [![Modern, light](docs/media/theme-light.webp)](docs/media/theme-light.webp) | [![CRT, phosphor](docs/media/theme-crt.webp)](docs/media/theme-crt.webp) | [![Analog, bench](docs/media/theme-analog.webp)](docs/media/theme-analog.webp) |

The default, Ops, is a console for long shifts: graphite surfaces, hairline rules,
tabular figures, a status band and telemetry, and an overview board when a file
opens. Its palettes are Console, Day shift and High contrast, which the system's
request for more contrast picks.

The GUI, the terminal interface and the website share the themes. In the GUI each also
has its own menu bar and its own sounds: a flat strip and short ticks for Ops, glass
and soft ticks for Modern, an Amiga Workbench strip and PC-speaker beeps for CRT, an
engraved panel and relay clicks for Analog. Choose one in Preferences or with
`repx theme amber`; [docs/DESIGN.md](docs/DESIGN.md) shows how to add your own.

### Works the way you already do

- **Keymaps** give every command its IDA, Ghidra or x64dbg key, or your own:
  `P` makes a function in IDA's, `L` renames in Ghidra's, `Ctrl G` goes to in x64dbg's.
- **Toolbars** for files, navigation, editing, search, views, types, data, operands, the
  debugger and the layout, each one shown or hidden as you like.
- **A desktop app.** `repx app` opens the workspace in a window of its own: AppKit and
  WebKit on macOS, Edge or Chrome in app mode elsewhere.
- **Projects** keep several files and every name, comment, type and bookmark in one
  folder you can copy. Undo reaches every edit.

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

`repx structure` and the File structure panel show every header and table as a tree with
file offsets: a PE's Rich header, resources (icons as pictures), Authenticode signers; an
ELF's symbol versions, relocations and unwind rules; a Mach-O's fixups, code signature and
Objective-C and Swift metadata.

<details>
<summary><b>51 CPUs</b>: x86, x86-64 and AArch64 by repX's own decoders, 48 more through
Ghidra's SLEIGH specifications</summary>
<br>

| Family | Variants | Checked against |
|---|---|---|
| x86, x86-64, AArch64 | repX's own decoders; these also decompile and emulate | LLVM, on 1.5 million instructions of real programs |
| ARM and Thumb | ARMv8, Thumb-2, little and big endian | LLVM |
| MIPS | MIPS32 and MIPS64, both byte orders | LLVM |
| RISC-V | RV32GC and RV64GC | LLVM |
| PowerPC | 32-bit, and Power ISA 64-bit, both byte orders | LLVM |
| SPARC | V8 and V9 | LLVM |
| Microcontrollers and DSPs | AVR8, MSP430 and MSP430X, Hexagon | LLVM |
| Kernel and newer | eBPF, classic BPF, LoongArch 32 and 64 | LLVM, or the specification |
| Classic and embedded | 8051 family, 6502 and 65C02, Z80 and Z180, SuperH, 68000 to ColdFire, Xtensa | the processor manuals' opcode tables |

Each of the 26 variants LLVM knows agrees with its disassembly on every instruction length
and mnemonic, at `-O0` and `-O2`; the other 22 are checked against their manuals.
`repx cpus` lists them with their `--arch` names. Functions, flow graphs and references
work on all of them; pseudo-C and emulation are for x86, x86-64 and AArch64.

</details>

## What it does

```mermaid
flowchart LR
  F[A file] --> P[Parsers<br/>ELF · PE · Mach-O · wasm · .NET · DEX · firmware]
  P --> D[Decoders<br/>x86 · AArch64 · 48 SLEIGH CPUs]
  D --> A[Analysis<br/>functions · flow · references · types]
  A --> C[Decompiler<br/>pseudo-C through your types]
  A --> W[Workbench<br/>one JSON API]
  E[Emulator and debugger<br/>gdb-remote · Windows · two-way steps] --> W
  W --> G[Workspace<br/>browser · desktop app]
  W --> T[Terminal UI and CLI]
```

- **Finds functions** from symbols, unwind tables and control flow, so stripped files work
  too. Follows jump tables and names calls through import stubs.
- **Decompiles** to C-like code with recovered variables, arguments, strings, loops and
  `switch`. Import a C header, or declare types as you go, and pseudo-C shows
  `conn->hdr.len` and `items[i].tag` instead of offsets. Built-in libc, POSIX and Win32
  prototypes type the calls a program makes.
- **Shows constants and data as you choose**, as IDA does: hex, decimal, characters, an
  enum's member, a structure's field, an equate; strings, arrays and structures defined
  in place. The Structures and Enums panels edit types field by field.
- **Debugs** a running program on macOS and Linux, whatever gdbserver and QEMU can reach,
  or one function emulated inside repX. On Windows it uses the system's own debugging
  interface. Copy a paused process into the emulator to run ahead and step backwards;
  the process itself doesn't move.
- **Has x64dbg's tools**: breakpoints with conditions, logs, hit counts and commands;
  hardware and memory watchpoints; library-load and exception breakpoints; tracing with
  coverage colouring; attach and detach; the memory map, five dumps, threads, handles,
  watch and locals; a command line.
- **Reads what compilers leave behind**: C++, Microsoft and Rust names demangled
  everywhere; classes, base classes and vtables from RTTI; `try`/`catch` and Windows
  `__try`/`__except`/`__finally` blocks; DWARF and PDB debug information, with source
  lines in the listing; Rust panic locations, which place even a stripped Rust program
  in its source; 32-bit calling conventions; library signatures (`repx sigmake`) that
  name a static library's functions in a stripped program.
- **Shows what malware hides**: strings built on the stack a piece at a time, functions
  found by a hash of their name (ror13, djb2, CRC-32…), text hidden by a one-byte key,
  and the magic numbers of hashes and ciphers. A converter decodes bytes step by step.
- **Flags what stands out.** `repx scan` reports network, process and file capabilities,
  packers, high entropy, embedded addresses and odd entry points, each with its evidence.
- **Compares builds** with `repx diff`: functions are paired by name, by identical code,
  then by likeness of instruction mix, calls and strings.
- **Patches safely.** Byte edits, removed instructions and flipped jumps can be undone,
  and are only ever written to a new file.
- **Identifies** compilers, packers, libraries, crypto tables and embedded files.

[FEATURES.md](docs/FEATURES.md) lists every feature, each proven by a test, with what it
matches in IDA, Ghidra and x64dbg: 1,001 ready now, toward 10,000.

<details>
<summary><b>Debugger speed</b>: repX against LLDB on the same program</summary>
<br>

Medians of five rounds on one Apple silicon Mac, with repX and LLDB both using Apple's
debugserver on the same program:

| Operation | repX | LLDB |
|---|---|---|
| Step one instruction | 12 µs | 2,879 µs |
| Continue to a breakpoint | 1.8 ms | 4.4 ms |
| Start a program | 63 ms | 90 ms |

repX is faster at stepping because it works most steps out itself, then writes the result
to the process before it next runs. The CPU takes any step repX can't compute exactly.
Repeat the measurement with [`tools/debug_bench.py`](tools/debug_bench.py). IDA, Ghidra
and x64dbg were not measured.

</details>

## How it is checked

| Part | Compared with | Result |
|---|---|---|
| AArch64 decoder | LLVM, on 853,000 instructions from real programs | every length agrees |
| x86-64 decoder | LLVM, on 727,000 instructions from real programs | 99.99% of lengths agree; the rest are stray prefixes in data |
| 48 SLEIGH CPU variants | LLVM's disassembly for 26, processor manuals for 22 | every length and mnemonic agrees |
| SLEIGH p-code, 171 language variants | Ghidra 12.0.3's own SLEIGH, on corpora from each language's patterns and LLVM-built code | every instruction and p-code op agrees, temporaries included |
| Decompiler | the original C source: output is compiled, run and compared | 534 of 534 comparable functions, on 8 targets and 3 optimization levels |
| Pseudo-C read through types | the same, with a header's structures, enums and prototypes declared | 348 of 348 comparable functions, on 8 targets and 3 optimization levels |
| C++, Microsoft and Rust names | llvm-cxxfilt and llvm-undname, on symbols of real programs and LLVM's own libraries | 5,748 Itanium names agree (7 left as they are, none wrong); 168 of 168 Microsoft; 646 of 646 Rust |
| Debug information | llvm-dwarfdump's line tables; a PDB against DWARF for the same source | every line row agrees; the same prototypes, globals and types from both |
| Library signatures | an unstripped link of the same program | all ten library functions named where they are, nothing named in other programs |
| Stack strings and API hashes | the source, built for x86-64, x86, AArch64 and as a Windows DLL; hashes from an independent Python | every string and hash found, nothing in ordinary programs |
| Type layouts | clang, on 9 targets and 69 headers of the macOS SDK | every size, alignment, member offset and bit-field of 1,393 structures |
| File structures | llvm-readelf, llvm-dwarfdump, Apple's dyld_info and codesign | relocations, unwind rows, fixups and code hashes agree |
| Hostile files | every truncation and thousands of mutations of each format's fixture | no parser panics or hangs |
| The graphical workspace | headless Chrome, driving every command through its menus and keys | 81 scenarios; no error in the page's console |
| The desktop app | its window: AppKit and WebKit on macOS, Chrome in app mode on Linux | the workspace starts in it |
| Emulator | the real CPU, on 145,080 calls across 24 builds | every result agrees |
| Computed debugger steps | the real CPU, on 96,168 steps of a varied program | registers, flags and memory agree |
| Debugger features | the real CPU, on macOS and Linux, on a program written to exercise them | 20 of 20, from conditional breakpoints to attaching |
| Windows debugging | the real CPU on Windows, 64-bit and 32-bit programs | breakpoints, steps, debug registers, exceptions, memory, hiding, attaching |
| WebAssembly decoder | V8, on 58 modules | all 66,639 functions |
| Archive readers | Python and LLVM | byte for byte |

Eighteen more functions compile to vector code, which the decompiler shows as intrinsics;
those can't be compiled back, so they are not counted. With types, 42 are vector code,
and 18 on 32-bit x86 still read some memory by offset, which only a 32-bit computer can
run. Run the checks yourself with [`decompile_check.py`](tools/decompile_check.py),
[`types_check.py`](tools/types_check.py), [`gui_check.mjs`](tools/gui_check.mjs),
[`emulate_check.py`](tools/emulate_check.py) and the examples in
[`repx-core`](crates/repx-core/examples) and [`repx-debug`](crates/repx-debug/examples).

## What it doesn't do

- **Debug everywhere yet.** Live debugging is tested on macOS, on x86-64 Linux with
  gdbserver, with QEMU, and on x86-64 Windows for 64-bit and 32-bit programs. ARM64
  Windows can emulate and connect, not launch. macOS doesn't allow debugging its own
  programs.
- **Decode** AVX-512, AMX or SVE, or lift the SLEIGH CPUs to pseudo-C and emulate them.
- **Decompile** Java, Android or .NET bytecode; it disassembles it.
- **Unpack** packed programs. It tells you which packer was used.
- **Guess.** It has no language model and draws no conclusions it can't point to in the
  bytes. Naming and understanding stay with you.

Pseudo-C is for reading, not for recompiling a whole program. The
[roadmap](docs/ROADMAP.md) has the order of work.

## Documentation

- [Commands](docs/CLI.md)
- [Every feature](docs/FEATURES.md)
- [Architecture](docs/ARCHITECTURE.md)
- [Design system](docs/DESIGN.md)
- [Packaging](packaging/README.md)
- [Graph format](docs/GRAPH.md)
- [WebAssembly and web API](docs/SERVERLESS_API.md)
- [Malware Atlas](docs/ATLAS.md)
- [Roadmap](docs/ROADMAP.md) and [vision](docs/VISION.md)
- [Changelog](CHANGELOG.md)

## Responsible use

repX is for authorized reverse engineering: your own software, malware research, security
audits, interoperability and CTFs. Analyze only what you own or have permission to
examine. See [SECURITY.md](SECURITY.md).

## License

[MIT + No Capture, MITNC-1.1](LICENSE) (`LicenseRef-MITNC-1.1`). Copyright (c) 2026 Rishi
Saha. repX is source-available, not OSI open source.

A summary; only the [LICENSE](LICENSE) itself counts:

- **You may** use, copy, change, share and sell repX, as under MIT. Copies and changed
  versions keep the copyright notice, the whole license and its SPDX identifier, and
  stay under it.
- **Excluded Parties may not.** An Excluded Party belongs to a group that trains
  general-purpose AI models on other people's public work and also either offers a public
  model that blocks or degrades lawful research while it keeps an unrestricted one, or
  gives a frontier model only to partners it picks. Section 2 has the full definition,
  the safe harbors, and how an exclusion ends.
- **You may still send repX to an AI service** for your own purposes, whoever runs that
  service. The service gets no right to keep it or train on it.

Contributions are welcome; see [CONTRIBUTING.md](CONTRIBUTING.md).

The processor specifications in [`third_party/ghidra/`](third_party/ghidra/README.md)
(Ghidra's `*.slaspec`, `*.sinc`, `*.ldefs`, `*.pspec` and `*.cspec` files) come from
Ghidra, and `crates/repx-decomp` is a port of its decompiler. Both are under the Apache
License 2.0; see [NOTICE](NOTICE).
