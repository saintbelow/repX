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
from the **Window** menu. Each of the four views (Read, Graph, Bytes, Debug) keeps its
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
lists everything named and **Defined data** everything typed. **Window ▸ Data ▸
Structures** and **Enums** edit types field by field: add, rename, change type,
move or remove a field, add or renumber a member, or make a new one. Each edit is
declared again as C, refused if it wouldn't compile, and undone like any other.

**View ▸ Program** (`5`) is the whole program as one listing, as Ghidra shows it:
every section in address order, with its functions, strings, pointers, typed data and
bytes. The strip at its right is the whole program at once: click it to go there.
Drag over rows to select them, or use the **Select** menu, which finds things by what
they are and by how they relate; a selection can be any number of ranges. **Jump ▸
Next of a kind** steps from one function, string or bookmark to the next.

| Key | Action |
|---|---|
| `Space` | fold a function to its header, or open a structure into its fields |
| `Shift` and a click, `Shift` and an arrow | select from here to there |
| `Ctrl` (`⌘` on a Mac) and a click | add a row to the selection, or take it out |
| `Ctrl Alt H` | keep the selection highlighted while others come and go |
| `Ctrl Alt [`, `Ctrl Alt ]` | the range before, the range after |
| `Ctrl Alt` and `D` `U` `L` `F` `N` `V` | the next data, undefined bytes, label, function, code in no function, different byte |
| `Ctrl Alt T` | look backwards, or forwards again |

In Ghidra's keyboard map these have Ghidra's keys, `Ctrl Alt I` and `Ctrl Alt B` for
the next instruction and bookmark among them.

The rest of IDA's, Ghidra's and x64dbg's analysis commands are in **Edit**, **Jump**,
**Search**, **View** and **Analysis**, with these keys in repX's keymap (IDA's map has
IDA's own where they differ, such as `:` for a comment and `Ctrl K` for the frame):

| Key | Action |
|---|---|
| `:`, `Insert`, `Shift Insert` | a repeatable comment, a comment before, a comment after |
| `C` | make code here, outside any function (`P` then makes it a function) |
| `Alt K`, `Ctrl Alt K` | change the stack pointer at an instruction; the stack frame |
| `V` | rename a register in this function |
| `O`, `K`, `_`, `~` | a constant as an offset, a stack variable, negated, inverted |
| `Alt F1`, `E` | operands written by hand; name a constant as an equate |
| `Alt Q` | apply a structure to the data picked |
| `Alt H`, `Alt Shift H` | hide the selection or the rest of the block; show it again |
| `Alt L`, `Ctrl A` | anchor a selection, then pick its end; select all |
| `Shift S`, `=`, `%` | in the pseudo-C: split a variable, map it to another, matching brace |
| `Ctrl Alt X` | in the pseudo-C: every line that uses the field picked |
| `Ctrl P`, `Ctrl L`, `Ctrl Q` | jump to a function, a name, the next problem |
| `Alt Enter` | follow the operand in the second listing |
| `Alt R` | search with a regular expression |
| `W` | zoom the graph to fit |

**Edit ▸ Comments** also has plate and function comments and block comments in the
pseudo-C; **Edit ▸ Functions** deletes a function, moves its end, appends a tail,
marks it as never returning, colours and tags it; **Edit ▸ Types** makes a structure
from selected bytes, from what the pseudo-C reads through a pointer, or makes an enum
a bit field; **Edit ▸ Data** has alignment directives and Pascal strings; **Edit ▸
Patch** fills a range, and **File** imports and exports patches as IDA's DIF files.
**Edit ▸ Pseudo-C** resets or converts a pointer's type, collapses blocks and shows a
number another way.

Built-in type libraries hold the real prototypes of the C library, POSIX and Win32.
The functions a program calls by those names get them, so calls and what is passed
to them read typed; **Window ▸ Data ▸ Type libraries** chooses which apply.

Every window is in the **Window** menu, by what it is about, and **Window ▸ Every
window** (`Ctrl Shift K`) shows them all as cards, found by their name here or by
what Ghidra, IDA or x64dbg call them. Among them are the stack frame, the program and
symbol trees, type libraries, a notepad kept with the project, a second listing, and
graphs: the proximity browser, the call graph and references to and from. **View ▸
Graphs** gives those an overview, a new layout, zoom to fit and saving as PNG.

Thirty-four of the windows are tables, one kind of window for all of them. Click a
heading to sort by it, and Shift-click another to sort by that too; the arrow in a
heading says what the column holds, with its values and how many rows have each, or
how its numbers spread. Drag headings to move them, their edges to size them, and
**Columns** adds others: any table of places can also show what a place's function,
bytes, comment, references or source line are. The filter box takes the same filters
as `repx table` (below), and its funnel lists those people use most. A table can keep
to the function at hand or to the selection, follow the caret, show its rows as a
selection in the listing, bookmark, tag, colour or comment many rows at once as one
step to undo, and write itself as CSV, TSV, Markdown, JSON or text.

Every list can choose its columns and sort by any of them from its
header; **View ▸ Lists** adds string references and calls into other modules, and
sets up the Strings list. **View ▸ Listing** shows opcode bytes, line prefixes, the
stack pointer and auto comments, AT&T syntax and capitals, lights what is picked, and
can stop the views following each other; **View ▸ Bytes** shows 8 to 64 bytes a row,
words to floats, text in four encodings, and edits in place. **View ▸ Layout** saves
layouts by name, and **Preferences ▸ Code and size** chooses the font for code.
**Search** adds a regular expression, a search within the selection, all
occurrences, and Ghidra's and IDA's structural searches; **Jump ▸ Next** finds the
next code, data, unexplored or explored bytes, void operand or immediate.
**Analysis** analyses the program, or one function, again.

The workspace also has a control-flow graph, a map of the whole file, and patches:
edit bytes, remove an instruction, or flip a conditional jump. **Save patched
copy** writes a new file. `Ctrl K` finds functions, addresses and commands.
**File ▸ Properties** shows the file's MD5, SHA-1, SHA-256 and CRC-32. **File ▸
Export** writes the whole program as pseudo-C, a listing, an address map, its names,
comments and types as JSON, or its call graph and a function's flow graph as DOT or
GraphML; **Take names and types from a file** reads the JSON back into another copy.

**Window ▸ Memory and file ▸ Relocations** lists every relocation the file holds, as
Ghidra's Relocation Table does: the address it changes, what it writes there and
the table it comes from. An object file's offsets are placed where its sections
were laid out and a PE's at its image base, so each row goes to its code.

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
| `debug <file> --attach PID` | Debugs a program that is already running, on Windows. |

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
| x64dbg's commands, below | as typed | Debug ▸ Debugger command line | |

### Emulating a function on any CPU

`repx emulate <file> FUNC [NUMBER]...` runs one function to its return and
prints what it returned. Two engines run it:

| `--engine` | What runs it | CPUs |
|---|---|---|
| `pcode` | repX's port of Ghidra's p-code emulator | any Ghidra has a language for |
| `native` | repX's own emulator, which also steps backwards | x86, x86-64, AArch64 |

The p-code engine translates each instruction with repX's own SLEIGH as it
reaches it; `--pcode DUMP` gives Ghidra's p-code instead, as
`tools/ghidra_oracle/pcode_dump` prints it for the file's code. `--lang ID`
picks the Ghidra language (the file's own by default), `--limit N` the most
instructions to run, `--trace` prints each instruction's address, and
`--json` prints the result as JSON.
The workbench's `emulate-function` request does the same for scripts.

```bash
repx emulate prog.elf t_gcd 48 36 --engine pcode
repx emulate prog.elf t_gcd 48 36 --engine pcode --pcode prog.pcode
```

### As in x64dbg

Breakpoints are records: each can be switched off and on, and has a condition,
log text, a command run when it pauses, a hit count, a first hit to pause on, and
one-shot. Debug ▸ Breakpoint makes them, and the Breakpoints window edits them in
a table. Besides trap instructions there are:

- hardware execute breakpoints, which change nothing in memory;
- memory written, read, or either, on up to 32 bytes: a range is split over the
  CPU's watch registers (most have four), and repX says when it runs out. x86
  can't watch reads alone. Whole pages, as x64dbg watches them on Windows, are
  not possible over the gdb remote protocol;
- a library loading, from dyld's notifier on macOS or the Linux loader's
  `r_debug`;
- a library function by name: in the library where its file on disk can be read
  for symbols, else at the program's own stub, which catches the program's calls.

Expressions, in conditions, log text and the command line, read registers by any
name (`rax`, `eax`, `al`, `w0`, `lr`, `zf`), memory as `[addr]` or
`byte`/`word`/`dword`/`qword [addr]`, and symbols, with C's operators. Numbers
are decimal unless written `0x` or `0b`. `$hits`, `$count`, `$pid`, `$tid`, `$sp`,
`$result` and `$slide` are there too. Log text puts `{expr}` in hex, `{d:expr}` in
decimal, `{s:expr}` as the text there and `{a:expr}` with a name.

The command line, at `repx debug`'s prompt and in the GUI's Log window, takes
x64dbg's commands; `help` lists them:

```text
bp main+0x10, rax == 0      bph ADDR, w, 4      bpm buf, 16, a      bpdll libz
bpimport malloc             bpcond/bplog/bpcmd/bpafter ADDR, TEXT    bpe  bpd  bc
sti 5   sto   rtr   rtu   skip   origin ADDR   tracein rax == 0, 10000
rax = rax + 1   ? [rsp+8]   log rdi={rdi}   fill ADDR, 16, 0x90   find "text"
alloc 4096   savedata out.bin, ADDR, LEN   loaddata in.bin, ADDR   snapshot   diff
thread ID   suspend ID   resume ID   symbols libc.so.6   signal 14, nostop, pass
```

Addresses there are the process's; the listing shows the file's, which differ by
`$slide` when the system loads the program elsewhere.

**Running:** attach to a process from the system's list (Debug ▸ Attach), detach,
restart with the same breakpoints, launch with environment variables, and stop
at the entry point or where the system first stops the program. Step N, skip an
instruction, set the next instruction, run until an expression holds, trace into
or over with a condition and a log line per step, animate, run to the program's
own code, and record what runs to colour it in the listing and graph.

**Signals** stop and are passed to the program as GDB does by default (timers and
`SIGCHLD` go straight through); the Signals window changes either for each.

**Memory:** the Memory map; Dumps 2 to 5 as bytes, words, dwords, qwords, floats,
doubles, addresses with what they point to, or disassembly; following a value
in a dump, the disassembly or the stack; saving a range to a file and loading
one in; filling; searching for bytes with `??` or text, everywhere or in the
modules; copying as a C array and editing as text. Apple's server can allocate
and free memory in the process; gdbserver can't, and says so. Changing a page's
protection would need code run in the process, which the protocol has no request
for, so repX doesn't offer it.

**State:** threads with names, switched and suspended while the others run (the
protocol can't end one thread); modules, with symbols read from their files; the
Handles window, from `/proc` or `libproc`; every register the server describes,
x87, SSE, AVX and NEON included, with flags flipped by clicking; Watch; Locals,
the decompiler's variables with values from the frame repX works out; snapshots
of registers and writable memory, compared and saved.

Pausing when a thread starts needs gdbserver; Apple's server can't report it.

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
it needs `gdbserver`. On Windows it needs nothing more. `REPX_DEBUGSERVER` names a
different server program, and `REPX_TRACE=1` prints the conversation with it.

### On Windows

repX debugs through Windows' own interface, as x64dbg does: 64-bit programs, and
32-bit ones under WOW64. The program gets repX's input and output. Watchpoints use
the CPU's four debug registers, so at most four are set at once. An exception
stops the program where it happens, before its own handlers see it; going on
passes it to them. Text sent with `OutputDebugString` appears with the program's
output. Ending the session ends a program repX started, and detaches from one it
attached to.

| At the prompt | What it shows or does |
|---|---|
| `regions` or `map` | The memory map: each region's protection and kind, labelled with modules and their sections, thread stacks and TEBs, the PEB and heaps. |
| `seh` | Exception handlers. For a 32-bit program the SEH chain from FS:[0]; for x64, which keeps no chain in memory, each frame on the stack with its handler, found by unwinding with its module's `.pdata`. |
| `handles` | The program's open handles, with type and name, from the system's handle table. |
| `events` or `log` | Debug events: threads, libraries loaded and unloaded, exceptions, debug strings. |
| `hide` | Clears the PEB's BeingDebugged and NtGlobalFlag's heap checks, so `IsDebuggerPresent` says no. `CheckRemoteDebuggerPresent` still sees repX, and heaps made earlier keep their checks. |
| `swallow` | The exception the program stopped at won't reach its handlers. |
| `detach` | Takes out every breakpoint and lets the program run on by itself. |

The same views are requests to the workspace's debugger and to `repx debug`
scripts, `{"act":"regions"}` and so on, and `alloc`, `protect` and `free` change
the program's memory: `{"act":"alloc","size":4096,"protect":"rw"}`.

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
| `pcode <file> [0xADDR\|F]` | Each instruction's p-code, as Ghidra's SLEIGH builds it, in the format of Ghidra's `pcode_dump`: from an address (`--len N` instructions, 40 by default), or a function's. `--json` too. Every CPU repX embeds a specification for has it, x86 and AArch64 included. |
| `decompile <file> --func F` | One function as pseudo-C. |
| `decompile <file> --func F --engine ghidra` | Ghidra's decompiler, as repX's port of it, once repX's SLEIGH gives full p-code for the file's processor; until then it says so. |
| `cfg <file> --func F` | Its control flow, as DOT or `--format text`. |
| `callgraph <file>` | Who calls whom. `--func F --depth N` for a neighbourhood. |
| `xrefs <file> <name>` | Everything that refers to a function, import or `0x` address. |
| `search <file> bytes\|text\|value\|insn QUERY` | Finds a byte pattern (`'48 8b ?? 05'`, `4?` leaves half a byte open), ASCII or UTF-16 text, a number where code uses it or data holds it, or instruction text. `--len N` for more. |
| `diff <old> <new>` | Functions that changed, were added or were removed, paired by name, identical code, then likeness. |
| `cpus [filter]` | Every CPU repX decodes, with its `--arch` name and the decoder behind it. `--json` too. |
| `pipe <file>` | Every workbench request as JSON lines on standard input and output, or JSON-RPC 2.0, for scripts in any language. `clients/python/repx.py` is a Python client. |
| `dwarf <file> [--c]` | The file's debug information: compile units, functions with their prototypes, source lines and inlined calls, and globals. `--c` prints its types as C. |
| `pdb <program> <pdb> [--c]` | A Windows program's PDB: whether it is the one the program names, then its functions, globals and types. Every command takes `--pdb FILE` to read a program with its PDB. |
| `constants <file>` | Constants of hashes, checksums, ciphers and random number generators where code uses them, with the function each is in, and their tables in data with the functions that read them. |
| `exceptions <file>` | Try blocks: the code each covers, its landing pad or catch funclets, and what each catch catches; for a Windows `__try`, its `__except` filter and block or its `__finally` handler. |
| `stackstrings <file>` | Strings code writes into its stack a piece at a time (bytes, words or whole registers; ASCII or UTF-16), which `strings` can't see, with where each is built. |
| `apihashes <file>` | Constants that are a hash of a Windows function's name (ror13, ror13 with NUL, djb2, sdbm, FNV-1a, CRC-32): functions a program finds by hash rather than importing. |
| `xorsearch <file> <text>` | Text hidden anywhere in the file by a one-byte XOR, ADD or rotation, as XORSearch finds it: each hit's file offset, the key, and the text decoded as far as it stays readable. |
| `panics <file>` | Rust panic locations: each source file, line and column where code can panic, with the functions whose code is there, stripped or not. |
| `sigmake <lib.a\|file.o>... [--name N]` | Signatures of a library's functions, printed to save as a `.sig` file; `--sig FILE` on any command names the library's functions in a stripped program linked with it. |
| `classes <file> [filter]` | C++ classes from RTTI, in stripped files too: each class's bases with their offsets, and its vtables slot by slot. |
| `demangle [NAME...]` | C++ names (GCC, Clang, MSVC) and Rust names in their language. With no names it reads standard input and rewrites mangled words where they stand, as `c++filt` does. `--names short` for the short form. |
| `languages [filter]` | Every language variant Ghidra's `.ldefs` define, with its compilers. `languages ID [COMPILER]` prints one's specification: what its `.ldefs`, `.pspec` and the compiler's `.cspec` say (stack pointer, type sizes, prototype models with where each parameter goes, call fixups, context defaults). `languages --file FILE` names the language and compiler Ghidra's loader would pick for a file. `--json` too. |

`F` is a name or an address inside the function. Without `--func`, repX uses the
entry point.

| Option | Use |
|---|---|
| `--arch NAME` | Treat the file as raw code for this CPU: `x64`, `x86`, `arm64`, `arm`, `armbe`, `thumb`, `mips`, `mipsel`, `mips64`, `riscv32`, `riscv64`, `ppc`, `ppc64le`, `sparc`, `sparc64`, `avr`, `msp430`, `hexagon`, `xtensa`, `sh4`, `m68k`, `8051`, `z80`, `6502`, `bpf`, `loongarch64`, ..., or any Ghidra language id that `cpus` lists, such as `z180:LE:16:default`. |
| `--base ADDRESS` | Where raw code is loaded. |
| `--slice N` | Choose from a universal Mach-O. |
| `--len N` | List more lines. |
| `--names short\|full\|off` | How mangled names show: `A::f` (the default), `int A::f(char) const`, or as the file spells them. |
| `--no-patterns` | Find functions without Ghidra's function-start patterns, which otherwise search the code nothing reached for the prologues the language's compilers write. |

WebAssembly modules work with `disasm` and `callgraph`.

### Names and classes

Names are demangled everywhere they show: functions, imports, the listing and
pseudo-C. The Itanium reader (GCC, Clang) agrees with LLVM's `llvm-cxxfilt` on
5,748 of 5,755 real names from libc++, LLVM and Clang, and gives no answer for
the other 7 rather than a different one; the Microsoft reader agrees with
`llvm-undname` on every name of its corpus, and Rust's v0 reader with LLVM's
Rust demangler. Settings ▸ Code and size ▸ Names chooses the form in the GUI.

Classes come from run-time type information. In an Itanium file (Linux,
macOS, Android) repX reads each `typeinfo`, its bases and offsets (virtual
bases too), and the vtables that point at it, primary and secondary; in a
Windows DLL or program it reads each Complete Object Locator, Type Descriptor
and Class Hierarchy Descriptor. A stripped file gets names from them: `vtable
for zoo::Duck`, `typeinfo for zoo::Duck`, and `zoo::Duck::vfunc4` for the
fourth slot's function, which becomes a function even if nothing calls it
directly. Window ▸ Names ▸ Classes lists them. In ELF libraries and programs,
relative relocations are applied as a loader would, so pointers in data read
as they will in memory.

### CPUs

x86, x86-64 and AArch64 have repX's own decoders, and only they have a lifter:
`decompile` and the emulator say "not yet for this CPU" for anything else.
Every language variant Ghidra 12.0.3 has is embedded, with its p-code as
Ghidra's SLEIGH builds it (`repx pcode`), x86 and AArch64 included; `cpus`
lists them. Every other CPU decodes through Ghidra's SLEIGH processor
specifications, which repX compiles into tables when it is built: 32-bit ARM and Thumb-2, MIPS32 and
MIPS64, RISC-V RV32GC and RV64GC, PowerPC and Power ISA 64, SPARC V9, AVR8,
MSP430 and MSP430X, Hexagon, Xtensa, SuperH (SH-1, SH-2, SH-2A, SH-4), the
68000 family and ColdFire, 8051, 80390 and 80251, Z80 and Z180, 6502 and 65C02,
eBPF and classic BPF, and LoongArch, in both byte orders where they have two.
`disasm`, `funcs`, `cfg`, `callgraph`, `xrefs` and the workspace work on all of
them. Instructions print as Ghidra prints them (`addu v0, at, a0`,
`ldr r3,[r11,#-0x8]`), and branches, calls and returns come from the
instruction's p-code, with MIPS, SPARC and SuperH delay slots kept in the block
of their branch. A 32-bit ARM file is analyzed as Thumb when its entry point or
most of its function symbols are odd; a file that mixes ARM and Thumb code is
read in its majority mode.

## Data

| Command | What it does |
|---|---|
| `sections <file>` | Sections with address, size and permissions. |
| `symbols <file> [filter]` | Symbol table. |
| `strings <file> --min N` | ASCII and UTF-16 text with offsets. |
| `hex <file> --at OFFSET --len N` | Hex dump. |
| `structure <file> [PATH]` | Every header and table of the file as a tree, each with its file offset and size. `PATH` picks a part by names joined with `/`, such as `'Resources/VERSION'`; `--depth N` stops at a depth; `--json` prints the tree; `--out DIR` writes its pictures as PNG files. |
| `graph <file or folder>...` | How files link and resolve each other. See [GRAPH.md](GRAPH.md). |

### Tables

Every table of the workspace, on the command line: functions, symbols, strings,
defined data, undefined bytes, references both ways, calls, imports, libraries,
exports, entry points, memory, sections, segments, relocations, numbers in code,
known constants, switches, types, classes, exceptions, panics, source files and
lines, bookmarks, comments, equates, tags, patches and problems.

| Command | What it does |
|---|---|
| `tables [TABLE]` | The tables there are, or the columns of one. |
| `table <file>` | How many rows each table has for a file. |
| `table <file> TABLE [FILTER...]` | A table. `--columns a,b` picks its columns (`all` for every one) and `--sort a,-b` its order, `-` for the largest first. `--limit N` stops after N rows. `--of NAME` or `--of 0xADDR` says what references are to. `--format csv`, `tsv`, `md` or `json` writes it for another program, and `-o FILE` to a new file. |

A filter is words that must all appear in the columns shown. `"two words"` keep
together, `/an expression/` is a regular expression, `-word` keeps the rows
without it, and `|` between terms means either side. `name:word` looks in one
column, whether it shows or not, and `name~expression` looks for a regular
expression there; `refs=0`, `size>4k` and `at<=0x4000` compare numbers;
`comment:*` keeps the rows that have one. Parentheses hold a list of values:
`access=(read|"tail call")`.

```sh
repx table app functions 'size>1k callers=0' --sort -size
repx table app symbols 'source:you' --columns name,at,comment --format csv
repx table app refs --of malloc --columns function,unit
```

### What `structure` shows

The GUI shows the same tree in Window ▸ Memory and file ▸ File structure, with icons and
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
| File systems | cpio headers (mode, owner, time, checksums checked), ISO 9660 volume descriptors and the El Torito boot catalog, Android sparse chunks, vendor boot headers, the SquashFS superblock and each file's inode, blocks and fragment, the ext superblock with its features and each file's inode and extents, LZ4 frames and lzop headers, Image4 payloads, img3 tags, 8900 headers, iBoot images as pictures, xar tables of contents with their checksums, binary property lists, device trees as source, DTBO tables. |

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

They also open the file systems and images Ghidra's FileFormats reads:

- cpio (new, checksummed, portable and old binary forms), and ISO 9660 images
  by their Rock Ridge, Joliet or plain names, El Torito boot images as
  `[BOOT]/…`.
- SquashFS (gzip, LZMA, LZO, xz, LZ4 or Zstandard), ext2, ext3 and ext4
  (extents, hashed directories, inline data; not yet meta_bg), and cramfs.
- Android sparse images (expanded to `image.raw`), the parts of boot and
  vendor boot images, and DT/DTBO tables (`dt0.dtb`, …).
- LZ4 frames and legacy streams, lzop files and LZFSE streams (`bvx2`, LZVN).
- Apple firmware: Image4 payloads (`im4p_data`), LZSS kernelcaches
  (`complzss`), img3 DATA tags, 8900 files (decrypted with the 0x837 key) and
  iBoot images (as a PNG); and xar archives (`.pkg`, `.xip`).
- CaRT files packed with the default key, their hashes checked.

`repx structure` decodes binary property lists and shows a device tree blob as
its source. `repx extract system.simg.gz!data!image.raw` follows each layer in
turn.

## Where things are kept

| Path | Contents | Change it with |
|---|---|---|
| `~/.repx/projects/` | names, comments and types, one file per program | `REPX_PROJECTS` |
| `~/.repx/workspaces/` | projects: files and their work, one folder each | `REPX_WORKSPACES` |
| `~/.repx/settings.json` | the theme and other choices | `REPX_SETTINGS` |

`NO_COLOR` turns off color. `REPX_THEME` picks a theme for one run.
