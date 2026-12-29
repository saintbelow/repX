# Changelog

## Unreleased

### Added

- The workspace's new look, Ops, now the default theme: graphite surfaces in
  layers, hairline rules, squared corners, tabular figures, and colour kept for
  signals. Its palettes are Console, Day shift and High contrast; asking the
  system for more contrast picks High contrast. Modern, CRT and Analog stay in
  Settings.
  - A file opens on one desk: the program tree, symbol tree and types at the
    left, the listing beside the pseudo-C, and tables along the bottom. View ▸
    Layout ▸ Layouts has arrangements like Ghidra's, IDA's and x64dbg's.
  - One status bar: the analysis state with its progress, format and
    processor, functions, references, coverage, warnings, the debugger's state
    and the place at the caret.
  - The overview board, a window beside the listing: facts and hashes, key
    readings, entropy across the file, a section map, imports by capability,
    findings by severity, hidden strings and API hashes, constants,
    exceptions, signatures matched and the largest functions. Every card opens
    the window it summarizes.
  - The toolbar shows the groups that apply to the view, a tool that can't be
    used says why, and a right-click chooses the groups.
  - A pane with nothing to show says what it will show, how to fill it, and
    the places visited lately.
- The radial menu on code is a solid ring with a second ring behind most of its
  actions: rest on Comment for line end, repeatable, before, after, plate and
  function. Its hub names what is pointed at and its shortcut.
  - `{"do":"info"}` counts every cross-reference.
- **View ▸ Program** (`5`): the whole program as one listing, as Ghidra's
  Listing shows it. Every section in address order, with its functions under
  their headers, strings, pointers, typed data, padding and plain bytes; each
  byte is on exactly one row. A label says who refers to it. Jumps run in lanes
  beside the code. `Space` folds a function to its header or opens a structure
  into its fields, and **View ▸ Listing** does the same for all of them. The
  strip at the right is the whole program, and scrolls it. repX itself, 1.7
  million rows, scrolls like a small file.
- The **Select** menu, as Ghidra's: everything, a function, a block, a loop,
  the flow from or to a place, what refers here and what this refers to,
  strings, pointers, undefined bytes, dead code, what you changed, a colour or a
  tag. A selection is any number of ranges, made with the mouse, the keyboard or
  the menu, added to or turned round. A highlight stays while selections come and
  go. Any selection can become a table, and searches can keep to it.
- **Jump ▸ Next of a kind** and its toolbar: the next instruction, data,
  function, label, string, pointer, bookmark, note, colour or section, backwards
  or for what isn't one, as Ghidra's arrows.
- Details describe the place at the caret: what an instruction uses and sets
  (from its p-code) and where it leads; what data is, and how its bytes read as
  numbers.
- Tables: 34 windows of one kind, for what Ghidra has a table window for and
  more. Functions, symbols, strings, data, undefined bytes, references both
  ways, calls, imports, libraries, exports, entry points, memory, sections,
  segments, relocations, numbers in code, known constants, switches, types,
  classes, exceptions, panics, source files and lines, bookmarks, comments,
  equates, tags, patches, selected ranges and problems.
  - A filter takes words, phrases, regular expressions, columns (`size>4k`,
    `name~^std::`, `access=(read|write)`), either side of `|`, and `-` for not.
    Its funnel offers those people use most.
  - Any table of places can show 26 more columns about each place: its
    function, bytes, comment, tags, references, source line and so on. Columns
    move, size and sort by several at once, and a heading says what its column
    holds: each value and how often, or how its numbers spread.
  - Rows can be bookmarked, tagged, coloured, commented or typed many at once, as
    one step to undo, made a selection of the program, or written as CSV, TSV,
    Markdown, JSON or text.
  - They stay quick on large programs: every number in repX's own code, 930,000
    rows, opens in about a tenth of a second and filters in half of one.
- `repx tables` and `repx table`: the same tables, filters and columns on the
  command line.
- The **Window** menu, and **Window ▸ Every window** (`Ctrl Shift K`), which shows
  them all as cards and finds one by its name here, in Ghidra, IDA or x64dbg.
- Pointers in data are references, as Ghidra counts them. A virtual function or a
  callback says which tables hold it, where before nothing seemed to refer to it.
- Rust and Go strings read at their own length. Those compilers write literals end
  to end with no zero between them, so before each string ran on into the next.
- COFF objects and import stubs show their structure: headers, sections with the
  linker's directives, relocations by name, and symbols with their auxiliary
  records. Their relocations are in the Relocations table too.
- Mach-O chained fixups and dyld's rebase and bind opcodes are applied, as a loader
  would, and listed as relocations.
- Entry points include TLS callbacks and what a loader runs by itself: constructors
  and destructors, in stripped position-independent programs too.
- 115 new icons, and a seventh icon set, Colour, now the default: each icon in
  the hue of what it stands for, taken from the theme's palette. Most commands
  have an icon of their own.
- Phase 6 begins: Ghidra's engine, in Rust.
  - The p-code emulator runs on repX's own SLEIGH: each instruction is
    translated as the machine reaches it, with no Ghidra p-code at hand. On
    twelve programs for x86-64, x86, AArch64, ARM, Thumb, MIPS, MIPS64,
    RISC-V 64, PowerPC and PowerPC64, all 51,200 calls return what the real
    CPU does (AArch64's `t_bits`, which Ghidra's specification gets wrong,
    still differs as it should). `setISAMode` is handled in both Ghidra
    12.0.3's form and 12.2's, for ARM and Thumb and for MIPS16.
  - `repx_core::pcode`: the p-code model repX's ports share, with Ghidra's
    opcode numbers and names, printed exactly as Ghidra's own SLEIGH prints it.
  - `tools/ghidra_oracle.sh` builds reference tools from the C++ in a Ghidra
    release, without changing it: Ghidra's test runner (all 597 of its datatest
    checks pass), its console decompiler, and `pcode_dump`, which prints each
    instruction's p-code as Ghidra translates it.
  - `repx_core::xml`: a small, bounds-checked XML reader for Ghidra's language
    files and tests; it reads all 359 such files in Ghidra 12.0.3.
  - File systems and images that Ghidra's FileFormats opens, for `repx
    members`, `repx extract`, `outer!inner` paths and the File structure
    panel: cpio in every form, ISO 9660 (Rock Ridge, Joliet, El Torito),
    Android sparse, boot and vendor boot images, SquashFS with all six of
    its compressors, ext2, ext3 and ext4, cramfs, LZ4 (frames and the legacy
    format) and lzop, Apple's Image4 payloads, img3, 8900 (decrypted with
    the 0x837 key), iBoot images (as PNG) and LZSS-packed kernelcaches,
    xar archives, binary property lists, device tree blobs (shown as the
    source dtc writes back), Android DTBO tables and CaRT files.
    LZ4, LZO1X, LZSS and LZFSE (with LZVN) are new decompressors of
    repX's own. Each is
    checked against files made by the tools that make them
    (`tools/make_fs_fixtures.sh`, `tools/make_apple_fixtures.py`); where
    no Mac tool makes a format (cramfs, img3, 8900, iBootIm), a script
    lays it out from its public description, checked by 7-Zip for cramfs.
  - `repx_core::spec`: Ghidra's language specifications, vendored from Ghidra
    12.0.3 where repX lacked them and bundled into the binary: all 188
    language variants of the `.ldefs` read as Ghidra's own C++ reads them, and
    for every one of the 223 language and compiler pairs Ghidra builds, the
    `.pspec` and `.cspec` agree with it on the stack pointer, return address,
    type sizes, every prototype model's parameter entries and effects, call
    fixups and context defaults. `repx languages` lists them and shows one;
    the workbench's `languages` and `language` requests do the same.
  - The `.opinion` files pick a file's language and compiler as Ghidra's
    loaders do: the same as Ghidra's for all 110 ELF, PE, Mach-O and COFF test
    files.
  - Ghidra's function-start patterns, on by default where Ghidra has them
    (`--no-patterns` turns them off): in stripped programs whose functions
    nothing calls, repX now finds all 12 of 12 on x86-64, MIPS and PowerPC and
    11 on x86 and AArch64, where it found one, and every function Ghidra's
    patterns find; on Thumb only the patterns that need nothing before them.
  - Ghidra's lists of functions that never return, by name for each kind of
    file and compiler: on ELF and PE fixtures repX now agrees with Ghidra on
    every call.
  - The decompiler's argument and preserved registers for x86-64, x86 and
    AArch64 come from the target's `.cspec`, and 32-bit x86's fastcall and
    thiscall registers from its models (the results are unchanged).
  - `repx-decomp`: Ghidra's decompiler, being ported file by file. So far its
    flow following, basic blocks, call sites and prototype models, heritage
    (SSA), vector registers split into lanes, integer p-code semantics, and
    the C declarations and data types its tests declare. After Ghidra's
    firstpass group, 64 of Ghidra's 78 regression tests give p-code identical
    to Ghidra's. Ghidra's datatests run as Ghidra's runner runs them (all 597
    of its checks pass on Ghidra's own output), with p-code and language
    details made by `tools/decomp_fixtures.py`. `repx decompile --engine
    ghidra` chooses it once repX's SLEIGH gives full p-code.
  - `repx-decomp` goes on into Ghidra's main loop: its data types and
    symbol database, dead code and control-flow clean-up, parameter and
    return recovery (parameter lists and trials, the model rules of
    modelrules.cc, declared prototypes reaching each function and its
    callers), direct writes, and 83 of the rules in Ghidra's pools. All 64
    tests that agree after firstpass still agree after the main loop's first
    parameter recovery, and 28 after its first pass of rules;
    `tools/ghidra_oracle/decomp_stage.cc` breaks Ghidra's action tree off at
    any point to compare. Structuring, merging, type propagation and C
    printing are still to come, so 8 of the 597 datatest checks pass on the
    port's own output so far.
  - `repx_core::pemu`: Ghidra's p-code emulator, ported, for every CPU. Every
    p-code operation computes exactly what Ghidra's does, at every size: all
    108,499 checks of its C++ `OpBehavior` and 109,187 of its Java emulator's
    arithmetic (values wider than 8 bytes; half, x87 extended and quad
    floats) agree. Functions compiled for x86-64, x86, AArch64, ARM, Thumb,
    MIPS32, MIPS64, RISC-V 64, PowerPC and PowerPC64 run through Ghidra's
    p-code for them and return what the real CPU computes, and exactly what
    Ghidra's own emulator returns. `repx emulate FILE FUNC [NUMBER]...`
    runs a function on either engine (`--engine pcode|native`), as does the
    workbench's `emulate-function` request.
  - SLEIGH p-code for every language variant Ghidra has: all 181 of Ghidra
    12.0.3 are embedded (x86, AArch64, PIC, Dalvik, JVM, TriCore, PA-RISC,
    V850 and the other families repX lacked, vendored from 12.0.3), and 7 more
    from 12.2. repX's SLEIGH compiler builds Ghidra's p-code templates as
    Ghidra's compiler does, temporaries included, and `repx_core::sleigh`
    builds each instruction's raw p-code from them (delay slots, crossbuild,
    labels, context flowing between instructions). For 171 variants every
    instruction and p-code op agrees with Ghidra 12.0.3's own SLEIGH on corpora
    made from each language's patterns and LLVM-built code; the 17
    word-addressed ones (AVR8, PIC, CP1600) wait for a reference.
    `repx pcode FILE [ADDR]`, the workbench's `pcode` request, and View ▸
    Listing ▸ P-code show it. The release binary grows from 7.4 MB to 10.1 MB.
- Phase 5 begins: scripting, and other tools' files.
  - `repx pipe FILE`: every workbench request as JSON lines or JSON-RPC 2.0 on
    standard input and output, with edits kept with the file.
    `clients/python/repx.py` is a client with no dependencies.
  - File ▸ Script command and Script file, and View ▸ Panels ▸ Script: JavaScript
    with a `repx` object, run in a sandboxed frame of its own origin that can
    reach the workspace only by asking it; scripts' edits undo as the analyst's.
  - Exports for IDA (IDC), Ghidra (a Python script), x64dbg (a database),
    radare2, CSV, an HTML report and SARIF; and File ▸ Take names and comments
    from IDA, x64dbg or radare2, and from symbol maps.
  - DWARF 4 and 5, read from linked ELF files on x86-64 and AArch64: functions
    with their prototypes, locals and inlined calls, types as C laid out as the
    compiler did, globals, and the line table, row for row as llvm-dwarfdump
    reads it. Pseudo-C takes the prototypes (the analyst's own still win), the
    listing shows each statement's source line, and `repx dwarf` prints it all.
  - PDB files (MSF 7.0), read into the same shape: functions with prototypes and
    parameter names, types laid out as MSVC does, typedefs and globals, checked
    against the program's GUID and age. File ▸ Load a PDB file, `repx pdb`, and
    `--pdb` for every command; the prototypes agree with DWARF's for the same
    source.
  - A Tools menu: a calculator that reads names and numbers at every width, as
    floats, bytes and text; checksums of a range (CRC-32, Adler-32, MD5, SHA-1,
    SHA-256, sums); the entropy graph over the file's sections; and Compare with
    another file, which pairs functions by name, identical code and likeness and
    can take the other build's names, so a stripped file gets its symbols back.
  - Snapshots of the work (File ▸ Take a snapshot, View ▸ Panels ▸ Snapshots),
    restored as an edit to undo; and Search ▸ Search every file of the project.

- Phase 4 begins: names demangled everywhere, and classes from RTTI.
  - Demanglers for Itanium C++ (GCC, Clang), Microsoft C++ and Rust (v0 and
    legacy), written for repX and checked name by name against LLVM's: 5,748 of
    5,755 real Itanium names agree with `llvm-cxxfilt` and none differ; every
    Microsoft name agrees with `llvm-undname`, every Rust v0 name with LLVM.
  - Names show short (as IDA's short names), in full, or as the file spells them
    (Settings ▸ Code and size, `--names`); `repx demangle` reads names or filters
    text as `c++filt` does; Go to accepts a mangled name.
  - Classes from Itanium and Microsoft RTTI, in stripped files too: bases,
    offsets, virtual bases, vtables (construction vtables told apart), and names
    for typeinfo, vtables and virtual functions, which become functions even when
    nothing calls them. `repx classes` and View ▸ Panels ▸ Classes.
  - ELF libraries and programs have their relative relocations (RELA, REL, RELR)
    applied, so pointers in data read as they will in memory.
  - C++ exception data: try blocks from Itanium LSDAs and Microsoft x64 FuncInfo,
    with the code each covers, its landing pad or catch funclets, and what each
    catch catches, named from RTTI. Landing pads are explored as part of their
    function and named for what they catch; catch funclets become functions.
    `repx exceptions` and View ▸ Panels ▸ Exceptions.
  - Functions are found from `.eh_frame` entries even without `.eh_frame_hdr`.
  - Library signatures, as IDA's FLIRT and Ghidra's Function ID: `repx sigmake
    lib.a > lib.sig` signs a library's functions, leaving open the bytes a
    linker fills in, and `--sig`, File ▸ Load a signature file and View ▸ Panels
    ▸ Signatures name them in a stripped program linked with it — every one of
    libsig's ten, and nothing in unrelated programs.
  - Calling conventions of 32-bit x86 functions, from their code: cdecl,
    stdcall, fastcall and thiscall, by what each function pops and which of
    ECX and EDX it reads first. Every function of conv_x86.obj agrees with the
    convention its decorated name says. Details shows it.
  - Known constants, as IDA's FindCrypt: the magic numbers of hashes,
    checksums, ciphers and random number generators where code uses them
    (AArch64's mov/movk pieces put back together), and their tables in data
    with the code that reads them. `repx constants` and View ▸ Panels ▸
    Constants.
  - Windows structured exception handling (x64): each `__try`'s code, its
    `__except` filter (a funclet, or a constant such as 1) and block, or its
    `__finally` handler, from the scope tables `__C_specific_handler` reads.
    Filters and handlers are found and named (`f::__except filter`,
    `f::__finally`), and `__except` blocks explored as part of their
    function; checked against what seh_x64.pdb calls clang's funclets.
    Shown by `repx exceptions` and the Exceptions window.
  - Rust panic locations: the file, line and column Rust keeps for every
    place code can panic, so even a stripped Rust program says where each
    function is in the source. `repx panics`, View ▸ Panels ▸ Panic
    locations, a Source line in Details, and source lines in the listing
    when there is no debug information.
  - What malware hides, as FLARE's FLOSS and shellcode_hashes find it:
    stack strings (text written into a stack buffer a byte, a word or a
    whole register at a time, in ASCII or UTF-16, also through a register
    pointing into the stack) on x86-64, x86 and AArch64; and API hashing,
    constants that hash a Windows function's name by ror13, ror13 with NUL,
    djb2, sdbm, FNV-1a or CRC-32, checked against an independent Python
    implementation. `repx stackstrings`, `repx apihashes`, and View ▸
    Panels ▸ Hidden strings and APIs.
  - Text hidden by a one-byte key, as Didier Stevens' XORSearch finds it:
    a string looked for under every XOR, ADD and rotation, each hit decoded
    as far as it stays readable. `repx xorsearch` and Search ▸ Text hidden
    by a key.
  - A converter, as x64dbg's calculator and CyberChef (Tools ▸ Converter):
    bytes from hex, text, C escapes, Base64 or the file itself, changed step
    by step (XOR with a key of any length, add, subtract, rotate, NOT,
    reverse, byte swaps) and written as text, hex, UTF-16, Base64, a C
    array and Python bytes.
  - The workspace stays inside the window whatever a pane holds: long hex,
    encoded text and names wrap or scroll within their pane instead of
    pushing the right-hand column off screen. The converter shows its byte
    count only for bytes from the file, and found text is quoted as it is.
  - repX no longer finds a Base64 alphabet in its own release build: the
    script console's Base64 digits are worked out, not kept as a table.
  - Control flow, checked on one C file built for x86-64, x86 and AArch64 with
    clang and for Windows with clang-cl: switch tables of each compiler and CPU,
    functions that never return found through tail jumps and import stubs, tail
    calls, PLT stubs named after their imports on AArch64 too, and functions that
    only a table of pointers in data reaches (GOT entries excluded).

- Settings, rebuilt: pages of cards under Look, Work and repX, a search that finds
  any setting on any page, settings saved to a file and read back, a reset that
  asks twice, feature progress for each area, and an About page with the author
  chip, the licence and Ghidra's credit.
- Six icon sets: Outline, Solid, Duotone, Tiles, Pixel and Hairline, chosen in
  Settings ▸ Icons or repX ▸ Icon set, or following the theme. Pixel is every icon
  redrawn on a 16-pixel grid by tools/pixel_icons.mjs.

- A new README: an animated banner for light and dark, a video of the workspace
  and the debugger at work, and pictures of every part of it. tools/tour.mjs makes
  all of them from repX itself, on tools/beacon.c, so they can be made again.

- Phase 1 is finished: the Relocations window lists every relocation at the
  program's own addresses, filtered as you type, each going to its code.

- `repx structure FILE`, the `{"do":"structure"}` request, and View ▸ Panels ▸ File
  structure: every header and table of a file as a tree with file offsets and sizes.
  PE (Rich header, every data directory, Authenticode with the image digest
  checked, resources with icons as pictures), .NET metadata and IL, ELF (dynamic
  section, symbol versions, hash tables, notes, relocations for six CPUs, unwind
  rules, core dumps, kernel modules), Mach-O (fixups, export trie, code signature
  with page hashes checked, Objective-C and Swift metadata), the dyld shared
  cache, Java classes, DEX, APK manifests, Android boot images, Intel HEX,
  S-records, U-Boot, UEFI volumes and TE images, and Windows minidumps.
- xz, `.lzma`, 7z, bzip2 and Zstandard in `repx members` and `extract`, with
  decompressors written for repX; and the images of a dyld shared cache, the
  regions of a HEX or S-record file and the parts of a U-Boot image as members.
- Docked panels in the GUI, as in IDA and Ghidra: drag, split, float, close,
  reopen and maximize, with a layout of its own for each view.
- A row of toolbars, and every command from one catalog
  (`design/features/commands.json`) that makes the menus, toolbars, right-click
  menus, keys and command palette.
- Keymaps: every command's key as in IDA, Ghidra or x64dbg, and keys of your own.
- Preferences: themes with a live preview, code size, keyboard, toolbars, sound.
- A project's home, on the opening screen while it has nothing open; adding several
  files at once; file properties with MD5, SHA-1, SHA-256 and CRC-32; an undo
  history; references from an instruction; searching the pseudo-C; exporting the
  call graph and flow graphs as DOT and GraphML; threads and modules while
  debugging.
- Help ▸ What repX can do, and docs/FEATURES.md: every feature, ready or planned,
  with what it matches in IDA, Ghidra and x64dbg. `tools/design.py --check` fails
  if a ready feature's test doesn't exist.
- `tools/gui_check.mjs`: the workspace driven in headless Chrome, in CI.
- repX ▸ Quit repX: stops `repx gui` from the page, after asking twice, with a
  choice not to ask again.
- `repx app`: the workspace in a window of its own. On macOS a native AppKit and
  WebKit window, with the Mac's menus, open and save panels and full screen; on
  Windows and Linux, Edge or Chrome in app mode. `repx app --install` adds repX to
  Applications or the app menu, and each release has `repX.app` for both kinds of
  Mac. The app's icon is new, drawn from the repX mark.
- Phase 1 begins. Constants shown as hex, decimal, signed, octal, binary,
  characters, an enum's member or a structure's field (Q, H, B, R, M, T); data
  defined as bytes to qwords, floats, doubles, pointers, strings, UTF-16 strings
  and arrays, or undefined (D, A, *, U), and marked in the bytes; the Structures
  and Enums panels edit types field by field; the Names and Defined data lists;
  Data and Operands toolbars. The feature plan now aims at 10,000.
- Every list item has a ⋯ menu, and right-click gives it too: open it in any view,
  go to where it's used, show its bytes, rename, comment, bookmark, type or copy.
  Preferences ▸ Workspace chooses what a plain click does.
- In a browser, Back is Backspace, Alt ← and the mouse's back button, because a
  browser keeps Escape to leave full screen; in full screen Chrome and Edge leave
  Escape to repX. The desktop app keeps Escape for Back.
- Debugging on Windows, through the system's own interface: `repx debug prog.exe`
  starts a 64-bit or 32-bit program stopped at its entry point, and
  `--attach PID` debugs one that is running, with nothing to install. Breakpoints
  are int3 bytes, hidden from reads; steps use the trap flag; watchpoints and
  hardware breakpoints use DR0 to DR3. Exceptions stop the program first-chance,
  then go to its own handlers or are swallowed. New views: the memory map,
  labelled with sections, stacks, TEBs, the PEB and heaps; handles with their
  types and names; the SEH chain, from FS:[0] on x86 and from each frame's
  unwind data on x64; the debug event log; and `hide`, which clears what
  IsDebuggerPresent reads. Memory can be allocated, protected and freed, and
  detaching leaves no breakpoint behind. CI runs it on windows-latest.
- The debugger's session works through one interface, `repx_debug::Target`, that
  the gdb remote client and the Windows debugger both implement.

- The debugger at x64dbg's level, on macOS and Linux. Breakpoints with
  conditions, log text, commands, hit counts and one-shot; hardware, memory,
  library-load and library-function breakpoints; a Breakpoints window that edits
  them in a table. Attach from a process list, detach, restart, environment
  variables; step N, skip, set the next instruction, run until an expression,
  trace into and over with a log, animate, run to user code, and coverage from
  what ran, coloured in the listing and graph. Signals stop and pass as GDB does,
  each changeable. The Memory map, Dumps 2 to 5 in eight formats, saving, loading,
  filling and searching memory, allocating where Apple's server can; threads
  switched and suspended, module symbols, Handles, every register the server
  describes, Watch, Locals, snapshots, and a Log window with x64dbg's commands,
  which `repx debug` takes too. `audit PROGRAM features` checks it against the real
  CPU in CI on Linux and macOS.

- More CPUs, from Ghidra's SLEIGH processor specifications (vendored under
  `third_party/ghidra/`, Apache-2.0). A SLEIGH compiler written for repX runs at
  build time and embeds compact tables; a decoder follows Ghidra's matching,
  printing and control flow. 48 language variants: ARM and Thumb-2, MIPS32/64,
  RISC-V 32/64, PowerPC and Power ISA 64, SPARC V9, AVR8, MSP430/MSP430X,
  Hexagon, Xtensa, SuperH, 68000/68020/68030/68040/CPU32/ColdFire, 8051/80390/
  80251, Z80/Z180, 6502/65C02, eBPF and classic BPF, LoongArch, in both byte
  orders. Every variant LLVM supports agrees with llvm-objdump on 100% of
  instruction lengths and, after a short alias table, mnemonics, on clang-built
  fixtures; the rest are checked against their manuals' opcode tables.
  `disasm`, `funcs`, `cfg`, `xrefs` and the workspace work on all of them; ELF
  machine numbers map to them, and `--arch` takes their names or any Ghidra
  language id.
- `repx cpus`: every CPU, its `--arch` name and its decoder.
- repx-core's `sleigh` feature, on by default, carries the tables (about 1.3 MB);
  the in-browser build turns it off.
- Delay slots (MIPS, SPARC, SuperH) stay in the block of their branch.
- Phase 1 is done: the rest of IDA's, Ghidra's and x64dbg's analysis commands.
  - Comments of every kind: repeatable ones shown wherever their address is used,
    lines before and after, plate comments, function comments, and block comments
    in the pseudo-C. Instructions and functions take colours, functions take
    Ghidra's tags, and ranges of the listing can be hidden and shown again.
  - Functions: make code (C), delete a function, move its end, append a tail,
    mark it as never returning, change an instruction's stack pointer change
    (Alt K), the stack frame (Ctrl K in IDA's keys), rename a register (V).
  - Operands: offset (O), stack variable (K), negate (_), bitwise not (~),
    written by hand (Alt F1), and Ghidra's equates (E) with an Equates window.
  - Types: a structure made from a selection of bytes or from the accesses
    through a variable, Alt Q to apply one, bit-field enums, alignment
    directives and Pascal strings. Built-in type libraries for the C library,
    POSIX and Win32 give real prototypes to the functions a program calls.
  - Pseudo-C: split a variable, map one onto another (=), reset or convert a
    pointer type, references to a field, collapse and expand blocks, the
    matching brace (%), and a number shown another way. Structures on the stack
    are shown as their members, and floating-point results come back typed.
  - Windows: patched bytes (revert one, export and import IDA's DIF files),
    problems, the program and symbol trees, the stack frame, type libraries, a
    notepad, a second listing, and graphs: proximity, the call graph, references
    to and from, with an overview, a new layout, zoom to fit and save as PNG.
  - Lists: columns chosen per list and sorting by any column, string
    references and calls into other modules, and the Strings window's setup.
  - Search: regular expressions (a linear-time engine of repX's own), within a
    selection, all occurrences, scalars in a range, address tables, direct
    references, encoded strings, matching instructions, code outside functions,
    and suspicious and error operands. Jump to a function, a name, a file offset,
    the next problem, code, data, unexplored or explored bytes, void operand or
    immediate.
  - The listing can show opcode bytes, line prefixes, the stack pointer and
    IDA's auto comments, in AT&T syntax or capitals, with what is picked lit
    everywhere; views can stop following each other. The bytes view shows 8 to
    64 bytes a row, words, dwords, qwords or floats, text as ASCII, Latin-1,
    UTF-16 or EBCDIC, and can be typed over. Layouts are saved by name, the font
    for code is chosen in Preferences, every tool has a screen-reader label, and
    the program or one function can be analysed again.
  - Moved on: assembling an instruction (phase 2, with the CPUs that can encode),
    grouping graph nodes and analysis options (phase 4), the Signatures and
    Selectors windows (phase 5). The Relocations window stays in phase 1, for
    relocation parsing.

### Fixed

- An ELF library's own exports were listed among its imports when it called them
  through its global offset table. Such a call now leads to the function.
- Words the loader fills in always read as pointers, never as text or loose bytes.
- A DLL without an entry point had one made up at its image base.
- Exports kept their old name in lists after a rename.
- Undoing several patches, or applying a DIF file, analysed the program again for
  each patch. It now does so once.
- An ELF object's relocations in debug sections, which aren't loaded, were listed at
  addresses of code.
- The emulators give the NaN of the CPU they emulate, whatever repX runs on.
  Before, an invalid operation gave the host's: emulated x86 on an ARM Mac had
  the wrong sign, and so did AArch64 on an x86 machine. `fneg` and `fabs` no
  longer quiet a signalling NaN, and `minsd` and `maxsd` pass theirs through
  untouched. All 10,320 results recorded from both CPUs (`tools/nan_table.c`)
  agree.
- Windows: a hardware breakpoint's stop was passed to the program, which died of
  it, because registers read for an earlier debug event were reused.
- With gdbserver, a signal the server passes itself now shows in the log.

- A list item's menu opened in the window's corner: the ⋯ was measured after the
  list had drawn its rows again. It now opens beside the item.
- The start screen could show New project and the recent projects twice.
- A panel made full size let the panels behind it show through.

- Continuing after a signal now hands it to the program, as a debugger should;
  before, it was dropped, so a program that faulted faulted again.
- Errors from the debugger while a session runs are shown; before, they were
  silent.
- Clicking a string, or anything else that isn't code, no longer switches the
  listing to the bytes: it asks what to do, as the analyst chose.

- Opening a project with no files showed an error instead of the project.

- C types. `types --import` reads structures, unions, enums, typedefs,
  prototypes and `extern` variables from a header; `signature`, `local` and `data`
  apply them to functions, variables and globals; `layout` lays a header out with
  no program. The decompiler reads memory through them as members, array elements
  and enum names, names parameters from prototypes, spreads types along
  assignments and calls, and counts typed pointer arithmetic in elements.
- `tools/types_check.py`: layouts compared with clang on nine targets and on the
  macOS SDK's headers, and typed pseudo-C compiled back and run.
- Projects: `repx project` and `gui --project`, and New, Open and Recent
  projects in the GUI. A project is a folder holding copies of its files and their
  names, comments, types and bookmarks.
- In the GUI: undo and redo for every edit; renaming and typing variables, with
  every use lit; function signatures; bookmarks; making a function; typing
  globals and reading their values; searching bytes with wildcards, text, numbers
  and instruction text; exports, sections, symbols, bookmarks and comments lists;
  Types, Calls, Found and Findings panels; forward as well as back; export to
  pseudo-C, a listing, an address map or JSON, and importing names and types.

## 0.2.0

repX becomes a full reverse-engineering platform.

### Added

- Disassembler for x86, x86-64 and AArch64: `funcs`, `disasm`, `cfg`, `xrefs`
  and native `callgraph`.
- Decompiler: `decompile`.
- Debugger: `debug`, and in both workspaces. It runs programs, emulates single
  functions, connects to gdbserver and QEMU, and steps backwards in the emulator.
- Graphical workspace: `gui`. Terminal workspace: `tui`.
- Three themes with eighteen palettes for every interface: `theme`. One icon set,
  liquid motion, right-click menus, hover previews and notices in the workspace,
  and a design page on the website.
- Findings in `scan`: capabilities, packers, entropy, embedded addresses and odd
  entry points, each with the evidence behind it.
- `diff`, to compare two builds function by function: by name, by identical code,
  then by likeness of instruction mix, calls and strings.
- A details panel for the function at hand in the graphical workspace.
- A menu bar in the graphical workspace, with File, Edit, Jump, Search, View,
  Debug, Options and Help, and a toolbar. Each theme gives it a body: frosted glass
  for Modern, an Amiga Workbench strip for CRT, an engraved panel for Analog. The
  Help menu searches every command, and the name is the application menu.
- A radial menu on code: right-click opens eight actions in a ring at the pointer,
  chosen by a flick in their direction.
- A calmer workspace: panes meet edge to edge, the toolbar is bare glyphs, and the
  accent colour marks only what is selected.
- Sounds, made by the browser from `design/sounds.json`: a voice for each theme,
  on in CRT and Analog, off in Modern, with a mute switch. The website's design
  page plays every one.
- Names, comments and reversible byte patches, saved per file.
- COFF objects, import stubs and Mach-O objects. PE exports, per-function
  imports, unwind data and TLS callbacks.
- `members` and `extract`, and `outer!inner` paths in every command.
- `Workbench` in the WebAssembly package.
- npm packages with prebuilt binaries, and static Linux builds.
- Homebrew, Scoop, pip, Nix and container packages, `.deb`, `.rpm`, `.apk` and
  Arch packages, and one-line installers.

### Removed

- remX and everything that ran or called a language model: `models`,
  `--model`, `--endpoint`, `--prompt` and `--allow-remote`.
- `RemxEngine`, `remx_system` and `file_prompt` from the WebAssembly package.
- Fine-tuning export.
- `explain` and `ask`. Findings are in `scan`; questions are answered by the
  structural commands, such as `xrefs`, `callgraph` and `decompile`.
- `remember` and `memory`, and the notes API in `repx serve`. Names and comments
  are kept per file instead.

### Changed

- The website has a new design and runs the debugger's emulator in the page.
- `--offline` and `--no-model` are accepted for old scripts and do nothing.

## 0.1.0

First release: format parsing, identification, relationship graphs, WebAssembly
disassembly, and the website.
