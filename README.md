# repX

repX is an open-source reverse-engineering platform. It reads programs,
libraries, drivers and object files for Windows, macOS and Linux, and gives you
a disassembler, a decompiler, control-flow graphs, cross-references, patching
and a reasoning engine that explains what code does and shows its evidence.

It runs on your machine, never executes the file it is reading, and never
uploads anything. The native tools are written in Rust with no third-party
dependencies.

## Install

With npm (macOS, Linux and Windows):

```bash
npm install -g @saintbelow/repx
```

Or download a binary from the
[releases page](https://github.com/saintbelow/repX/releases), or build it:

```bash
git clone https://github.com/saintbelow/repX && cd repX
cargo build --release        # ./target/release/repx
```

## Start here

```bash
repx gui /bin/ls             # the workspace, in your browser
repx tui /bin/ls             # the same, in a terminal
repx explain /bin/ls         # what it does, and how repX knows
repx ask /bin/ls "what does this program do?"
repx decompile /bin/ls       # the entry function as pseudo-C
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
- **Answers questions** such as `who calls malloc?`, `how does main reach
  connect?` or `where is "password" used?`, by running them as queries on the
  code.
- **Compares builds** with `repx diff`, function by function.
- **Keeps your work.** Names and comments are saved per file and shared by the
  GUI, the TUI and the command line.
- **Patches safely.** Byte edits, removed instructions and flipped jumps can be
  undone, and are only ever written to a new file.
- **Identifies** compilers, packers, libraries, crypto tables and embedded files.

### About the reasoning engine

It is repX's own. There is no language model, no trained weights, no dataset and
no network access: the rules are in
[`mind.rs`](crates/repx-assist/src/mind.rs), where you can read and change them.
That also sets its limits. It recognizes the behaviours written into it, says so
when nothing matches, and its percentages rank evidence rather than measure
probability.

## How it is checked

| Part | Compared with | Result |
|---|---|---|
| AArch64 decoder | LLVM, on 853,000 instructions from real programs | every length agrees |
| x86-64 decoder | LLVM, on 727,000 instructions from real programs | 99.99% of lengths agree; the rest are stray prefixes in data |
| Decompiler | the original C source: output is compiled, run and compared | 534 of 534 comparable functions, on 8 targets and 3 optimization levels |
| WebAssembly decoder | V8, on 58 modules | all 66,639 functions |
| Archive readers | Python and LLVM | byte for byte |

Eighteen more functions compile to vector code, which the decompiler shows as
intrinsics; those can't be compiled back, so they are not counted. Run the checks
yourself with [`tools/decompile_check.py`](tools/decompile_check.py) and the
examples in [`crates/repx-core/examples`](crates/repx-core/examples).

## What it doesn't do

- **Debug.** repX never runs the target, so there are no breakpoints or stepping.
- **Decode** AVX-512, SVE, 32-bit ARM, MIPS, RISC-V or PowerPC instructions.
- **Decompile** Java, Android or .NET bytecode.
- **Unpack** packed programs. It tells you which packer was used.

Pseudo-C is for reading, not for recompiling a whole program. The
[roadmap](docs/ROADMAP.md) has the order of work.

## Documentation

- [Commands](docs/CLI.md)
- [Architecture](docs/ARCHITECTURE.md)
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
