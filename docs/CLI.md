# Commands

```text
repx <command> <file> [options]
```

Most commands accept `--json`. A file can be inside another, as in
`libc.a!printf.o` or `outer.tar!inner.apk!lib/x86/libx.so`.

## Workspaces

| Command | What it does |
|---|---|
| `gui [file]` | Opens the workspace in your browser. `--port N`, `--no-open`. |
| `gui --project NAME` | Opens a project, at the file that was open last. |
| `app [file]`, `app --project NAME` | The same workspace in a window of its own. |
| `app --install` | Adds repX to Applications (macOS) or the app menu (Linux). |
| `app --bundle DIR` | Makes `DIR/repX.app` (macOS). |
| `tui <file>` | The same in a terminal. Press `F1` for the keys. |
| `project new NAME [FILE...]` | Makes a project, and adds files to it. |
| `project list`, `show NAME` | Lists projects, or one project's files. |
| `project add NAME FILE...`, `remove NAME HASH` | Adds or removes files. |

A **project** is a folder with copies of its files and everything worked out
about them: names, comments, types, signatures and bookmarks. Copy the folder to
share it. New ones go in `~/.repx/workspaces/`; `--project` also takes a folder.
In the GUI, File has New project, Open project and Recent projects, and a file
opened while a project is open is added to it.

Both show functions, strings and imports beside a linked listing and pseudo-C.
These keys work in both:

| Key | Action |
|---|---|
| `Enter` | follow a call, jump or reference |
| `Esc` | go back (in a browser: `Backspace`, `Alt ←` or the mouse's back button) |
| `g` | go to a name or address |
| `x` | show references |
| `n` | rename |
| `;` | comment |
| `/` | filter the list |

The GUI adds these, as IDA, Ghidra and x64dbg have them:

| Key | Action |
|---|---|
| `Ctrl Z`, `Ctrl Shift Z` | undo, redo: names, comments, types, bookmarks and patches |
| `y` | the type of the picked variable, or the function's signature |
| `n` on a variable | rename it; click one in the pseudo-C to light up every use |
| `Alt M`, `Ctrl M`, `Ctrl Shift M` | bookmark here, next bookmark, previous |
| `Alt B`, `Alt T`, `Alt I`, `Alt S` | search bytes (`48 8b ?? 05`), text, a number, instruction text |
| `F3`, `Shift F3` | next and previous result |
| `Ctrl Enter` | forward, after going back |
| `Shift P` | make a function start here |
| `Shift F1` | declare types |

The GUI is laid out the way IDA and Ghidra are: every view is a docked panel.
Drag a tab to another group, or to a side of one to split it, or out of the layout
to float it; double-click a tab to maximize its panel; close panels and reopen them
from **View ▸ Panels**. Each of the four views (Read, Graph, Bytes, Debug) keeps its
own arrangement, and **View ▸ Layout ▸ Reset this layout** puts it back. The panels:
lists, listing, pseudo-C, graph, bytes, details, types, calls, search results,
findings, undo history, the project, and for debugging the debugger, registers, call
stack, memory, stack, output, threads and modules.

A row of toolbars (file, navigation, edit, search, views, types, debugger, layout)
holds the commands used most; tools that don't fit go into a » menu, and **View ▸
Layout ▸ Toolbars** chooses which show. **repX ▸ Preferences** (`Ctrl ,`) has the
theme with a live preview, the code size, the keyboard, toolbars and sound.

Every item in a list has a **⋯** button, and right-click gives the same menu:
open it in the listing, pseudo-C, graph or bytes; go to where a string or global is
used; references, rename, comment, bookmark, type, copy. A plain click opens code,
and for strings, data and imports it asks with that menu; **Preferences ▸
Workspace** can make it go straight to where they're used, or to their bytes.

A browser keeps Escape to leave full screen, so in a browser **Back** is
`Backspace` (and `Alt ←`, and the mouse's back button). In full screen, Chrome and
Edge leave Escape to repX, and holding it leaves full screen.

**repX ▸ Quit repX** stops `repx gui` from the page. It asks twice, and warns if
patches haven't been saved to a file; the second question can stop it asking again,
and **Preferences ▸ Workspace** turns the questions back on.

**repX ▸ Keyboard map** gives every command the keys it has in IDA, Ghidra or
x64dbg instead of repX's own (`P` makes a function in IDA's map, `L` renames in
Ghidra's, `Ctrl G` goes to an address in x64dbg's), and Preferences lets any
command's key be changed. **Help ▸ What repX can do** lists every feature, ready or
planned, with what it matches in those tools; [FEATURES.md](FEATURES.md) is the same
list.

Constants and data are shown and defined as IDA does, with the same keys in repX's
keymap and IDA's:

| Key | Action |
|---|---|
| `Q`, `H`, `B`, `R` | show the picked instruction's constant in hex, decimal, binary or as characters (**Edit ▸ Operand** also has signed and octal) |
| `M`, `T` | show it as an enum's member, or a displacement as a structure's field (`[rdi + conn.next]`) |
| `D` | define data at the picked byte: byte, then word, dword, qword |
| `A`, `*`, `U` | a C string to its end, an array, undefine |

Pick a byte in the Bytes view (or go to data from a list), then define it; typed data
is marked in the bytes with its declaration. **View ▸ Lists ▸ Names** (`Shift F4`)
lists everything named and **Defined data** everything typed. **View ▸ Panels ▸
Structures** and **Enums** edit types field by field: add, rename, change type,
move or remove a field, add or renumber a member, or make a new one. Each edit is
declared again as C, refused if it wouldn't compile, and undone like any other.

The workspace also has a control-flow graph, a map of the whole file, and patches:
edit bytes, remove an instruction, or flip a conditional jump. **Save patched
copy** writes a new file. `Ctrl K` finds functions, addresses and commands.
**File ▸ Properties** shows the file's MD5, SHA-1, SHA-256 and CRC-32. **File ▸
Export** writes the whole program as pseudo-C, a listing, an address map, its names,
comments and types as JSON, or its call graph and a function's flow graph as DOT or
GraphML; **Take names and types from a file** reads the JSON back into another copy.

### The desktop app

`repx app` opens the same workspace in a window of its own, served from the same
process. On macOS it is a native window (AppKit, with WebKit drawing the page): it
has the Mac's menus, open and save panels, and its own full screen, and Escape is
repX's again. Closing it quits repX, asking first as **Quit repX** does. On Windows
and Linux the window is Edge, Chrome, Chromium or Brave in app mode, with a profile
of its own; without one of those, the workspace opens in your browser.

`repx app --install` puts `repX.app` in `~/Applications` on macOS, or a menu entry
and icon in `~/.local/share` on Linux, so repX opens from Launchpad, Spotlight, the
Dock or the app menu. Run it again after updating repx. Each release also has
`repX-VERSION-macos-arm64.app.zip` and `-x86_64.app.zip`; they are signed ad hoc,
not by a developer ID, so macOS asks before the first open (Control-click ▸ Open).
`repx app --check` opens the window, waits for the workspace to start in it and
closes it again; CI runs it on macOS and Linux.

`theme` lists the palettes and `theme NAME` chooses one for the GUI, the terminal
interface and command output. `theme auto` goes back to following your system.

## Debugger

| Command | What it does |
|---|---|
| `debug <file> [-- ARGS]` | Starts the program, stopped at its entry point. |
| `debug <file> --emulate FUNC [NUMBER]...` | Runs one function inside repX. Nothing executes for real. |
| `debug <file> --connect HOST:PORT` | Uses gdbserver, QEMU or another server that is already running. |

At the prompt, `help` lists every command. Commands can also come from a file:
`repx debug ./program < script`.

| Action | `repx debug` | GUI | TUI |
|---|---|---|---|
| start | | Debug view | `d` |
| set or clear a breakpoint | `b PLACE` | `F2`, or click the margin | `b` |
| continue, pause | `c`, `Ctrl C` | `F9`, `p` | `c`, `p` |
| step into, over, out | `s`, `n`, `o` | `F7`, `F8`, `Ctrl F9` | `s`, `o`, `u` |
| run to here | `t PLACE` | `F4` | `t` |
| step back, rewind | `bk`, `rw` | `Shift F7`, `Shift F9` | `B`, `R` |
| fork, rejoin | `fork`, `join` | buttons | `f` |
| stop when memory is written | `watch ADDR` | | |

**Going back** works while emulating. To go back in a live program, fork it
first: repX copies its state into the emulator as it is needed, the process stays
paused, and rejoining returns to it untouched.

**Library calls** in an emulated function are modelled for common C functions such
as `strlen` and `malloc`. At any other, repX stops and asks what it should return.
A forked process runs the real library code instead.

**Steps of a live program** are worked out by repX where the result is certain and
written back before the program runs again. System calls, vector instructions,
signed pointers and, on x86, instructions that set flags go to the CPU.

On macOS this needs Apple's command-line tools (`xcode-select --install`). On Linux
it needs `gdbserver`. `REPX_DEBUGSERVER` names a different server program, and
`REPX_TRACE=1` prints the conversation with it.

## First look

| Command | What it does |
|---|---|
| `id <file>` | Compiler, packer, libraries, crypto tables, embedded files, next steps. |
| `info <file>` | Format, architecture, layout, entry point, library list. |
| `scan <file>` | `info` plus entropy, leading bytes, and findings: capabilities, packers, embedded addresses and other things worth a look, each with its evidence. |

## Code

| Command | What it does |
|---|---|
| `funcs <file> [filter]` | Lists functions with size, blocks, calls and references. |
| `disasm <file> --func F` | One function's instructions. |
| `decompile <file> --func F` | One function as pseudo-C. |
| `cfg <file> --func F` | Its control flow, as DOT or `--format text`. |
| `callgraph <file>` | Who calls whom. `--func F --depth N` for a neighbourhood. |
| `xrefs <file> <name>` | Everything that refers to a function, import or `0x` address. |
| `search <file> bytes\|text\|value\|insn QUERY` | Finds a byte pattern (`'48 8b ?? 05'`, `4?` leaves half a byte open), ASCII or UTF-16 text, a number where code uses it or data holds it, or instruction text. `--len N` for more. |
| `diff <old> <new>` | Functions that changed, were added or were removed, paired by name, identical code, then likeness. |

`F` is a name or an address inside the function. Without `--func`, repX uses the
entry point.

| Option | Use |
|---|---|
| `--arch x64\|x86\|arm64` | Treat the file as raw code. |
| `--base ADDRESS` | Where raw code is loaded. |
| `--slice N` | Choose from a universal Mach-O. |
| `--len N` | List more lines. |

WebAssembly modules work with `disasm` and `callgraph`.

## Data

| Command | What it does |
|---|---|
| `sections <file>` | Sections with address, size and permissions. |
| `symbols <file> [filter]` | Symbol table. |
| `strings <file> --min N` | ASCII and UTF-16 text with offsets. |
| `hex <file> --at OFFSET --len N` | Hex dump. |
| `structure <file> [PATH]` | Every header and table of the file as a tree, each with its file offset and size. `PATH` picks a part by names joined with `/`, such as `'Resources/VERSION'`; `--depth N` stops at a depth; `--json` prints the tree; `--out DIR` writes its pictures as PNG files. |
| `graph <file or folder>...` | How files link and resolve each other. See [GRAPH.md](GRAPH.md). |

### What `structure` shows

The GUI shows the same tree in View ▸ Panels ▸ File structure, with icons and
bitmaps as pictures. Anything marked `(!)` is wrong: a checksum that doesn't
match, a table that runs past the end of the file.

| Format | What it shows |
|---|---|
| PE | DOS stub and Rich header (checksum checked), COFF and optional headers, sections with entropy, imports by name and ordinal, delay-load and bound imports, exports and forwarders, base relocations, TLS callbacks, load configuration with Control Flow Guard tables, x64 unwind codes (ARM64 unwind headers), debug directory with the CodeView PDB path and GUID, Authenticode certificates and signers (the signed image digest recomputed and compared), overlay, and the PE checksum. |
| PE resources | The type, name and language tree; version information, manifests, string tables, dialogs, menus, accelerators and message tables decoded; icons, cursors and bitmaps as PNG. |
| .NET | CLR header, metadata streams, every metadata table with names and signatures, and each method body's header, locals, exception clauses and IL disassembled. |
| ELF | Headers, segments and sections, the dynamic section, symbol versions, symbols, GNU and System V hash tables (every lookup checked), notes (build ID, ABI tag, GNU properties), relocations named for x86-64, AArch64, i386, ARM, MIPS and RISC-V, init and fini arrays, `.eh_frame` with CFA rules per address and `.eh_frame_hdr` checked, ARM `.ARM.exidx`. |
| ELF core dumps | Each thread's registers, the process and command line, the auxiliary vector, mapped files and saved memory. |
| Linux kernel modules | `.modinfo`, the `__versions` CRCs and the module name. |
| Mach-O | Load commands, chained fixups or dyld info opcodes (rebase, bind, lazy, weak), the export trie, function starts, data in code, symbols, the code signature (CDHash, every page hash checked, entitlements, requirements, CMS), Objective-C classes, methods, ivars, properties, protocols, categories and selectors, Swift types with fields and cases. Universal files show each slice. |
| dyld shared cache | Header, mappings and images. `members` lists the images and `extract` rebuilds one as a Mach-O of its own. |
| Java class | Constant pool, fields, methods, attributes, and bytecode disassembled. |
| Android | DEX (checksum and signature checked, every table, Dalvik bytecode disassembled), the binary XML of an APK's manifest as XML, boot images of header versions 0 to 4. |
| Firmware | Intel HEX and S-records (checksums, regions, start address), U-Boot images (CRCs, parts), UEFI firmware volumes (FFS files and sections, nested volumes, LZMA sections unpacked), TE images. |
| Windows minidumps | System, threads with registers, modules with versions and PDB records, memory ranges, the exception. |
| Archives | xz streams with their blocks and checks, 7z folders and methods, and every member. |

## Types

C types make pseudo-C read like the source: `*(i32 *)(a1 + 0x18)` becomes
`conn->fd`. They are kept with the file's names and comments, so the GUI, the
terminal interface and every command see them.

| Command | What it does |
|---|---|
| `types <file> --import HEADER` | Declares a header's structures, unions, enums, typedefs, prototypes and `extern` variables. |
| `types <file>` | Lists what is declared. `--show NAME` lays one out with offsets and padding; `--c` prints everything as C; `--remove NAME` takes one away. |
| `signature <file> FUNC ['PROTOTYPE']` | Shows or sets a function's prototype, such as `'int parse(struct conn *c, size_t n)'`. `--remove` clears it. |
| `local <file> --func F VAR` | Names (`--name`) or types (`--type 'struct conn *'`) a variable; `VAR` is its name in the pseudo-C. `--remove` restores it. |
| `data <file> NAME\|0xADDR ['TYPE']` | Types a global and prints its value as a C initializer. |
| `layout <header.h> [NAME...]` | Lays out a header's structures with no program: `--target` picks one of `x86_64-linux`, `x86_64-macos`, `x86_64-windows`, `aarch64-linux`, `aarch64-macos`, `aarch64-windows`, `i386-linux`, `i386-macos`, `i386-windows`. |

`--types HEADER` adds a header for one run of `decompile` or any other command,
without saving it.

What declaring types does to pseudo-C:

- A function whose name a prototype declares, or that was given one, gets its
  parameter names and types, and its callers pass arguments by it.
- Memory read through a typed pointer becomes a member, array element or
  dereference; stores and addresses (`&c->hdr`) too. Typed globals become
  `g_config.port`.
- Types spread: to variables assigned from typed values, and to variables passed
  where a prototype wants a pointer.
- Arithmetic on typed pointers counts elements, as C does. Offsets that aren't
  whole elements are written in bytes, through `char *`.
- Constants compared with or stored into an enum read as its names.

The preprocessor understands object-like `#define`, `#if`, `#ifdef` and
`#pragma pack`, and defines what a compiler for the program's target defines
(`__LP64__`, `_WIN32`, `__aarch64__` and the rest). It doesn't follow `#include`
or expand macros with arguments: for a system header, import the output of
`cc -E`. Declarations it can't read are skipped and listed.

## Archives

| Command | What it does |
|---|---|
| `members <file> [filter]` | Lists what is inside and what each part is. |
| `extract <file>!<member> [-o OUT]` | Unpacks one member. Never overwrites a file. |

These read ar (`.a`, `.lib`, `.deb`), ZIP (APK, JAR), gzip, tar, xz, `.lzma`, 7z,
bzip2 and Zstandard, a dyld shared cache's images, the memory regions of an
Intel HEX or S-record file, and the parts of a U-Boot image. The decompressors
are repX's own: xz's checks, 7z's and bzip2's CRCs and zstd's checksum are
verified. Encrypted 7z archives, 7z's BCJ2 and zstd dictionaries aren't read.

## Where things are kept

| Path | Contents | Change it with |
|---|---|---|
| `~/.repx/projects/` | names, comments and types, one file per program | `REPX_PROJECTS` |
| `~/.repx/workspaces/` | projects: files and their work, one folder each | `REPX_WORKSPACES` |
| `~/.repx/settings.json` | the theme and other choices | `REPX_SETTINGS` |

`NO_COLOR` turns off color. `REPX_THEME` picks a theme for one run.
