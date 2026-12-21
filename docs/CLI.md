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
| `tui <file>` | The same in a terminal. Press `F1` for the keys. |

Both show functions, strings and imports beside a linked listing and pseudo-C.
These keys work in both:

| Key | Action |
|---|---|
| `Enter` | follow a call, jump or reference |
| `Esc` | go back |
| `g` | go to a name or address |
| `x` | show references |
| `n` | rename; suggests a name from what the function does |
| `;` | comment |
| `/` | filter the list |
| `?` | chat |
| `A` | agents, in the terminal |

In the GUI, the **Chat** and **Agents** tabs are on the right. The GUI also has a
control-flow graph, a map of the whole file, and patches: edit
bytes, remove an instruction, or flip a conditional jump. **Save patched copy**
writes a new file. `Ctrl K` finds functions, addresses and commands.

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
| `explain <file>` | Findings about the file and behaviour found in its code. |
| `ask <file> <question>` | One question, from a fixed set. Exits with an error if it isn't understood, so it suits scripts. |
| `id <file>` | Compiler, packer, libraries, crypto tables, embedded files, next steps. |
| `info <file>` | Format, architecture, layout, entry point, library list. |
| `scan <file>` | `info` plus entropy and leading bytes. |

Questions `ask` understands:

```text
what does this program do?           where should I start?
what does NAME do?                   what does it call?
who calls NAME?                      how does NAME reach NAME?
does it use the network?             any encryption? does it detect debuggers?
where is "TEXT" used?                what is at 0xADDRESS?
which functions are most complex?    which are recursive? never called?
functions similar to NAME            what would you name things?
```

Every answer starts with how the question was read.

## Conversation and agents

| Command | What it does |
|---|---|
| `chat [file]` | A conversation that can act. Works without a file too. |
| `agent <file> [goal]` | Works on the file unattended, then reports. Without a goal, a lead analyses everything with a team. `--role ROLE` names the kind of agent. |
| `learn <subject>` | A researcher reads around a subject in the library and reports. |
| `learn <file>...` | Takes in your own notes, manuals or source code. |
| `knowledge` | Lists what your documents hold. `forget NAME` or `forget --all` removes it. |
| `brain` | The larger model: `install FILE`, `on`, `off`, `remove`. |
| `train` | Learns from your corrections now, not when idle. `train forget` undoes it. |

In `chat`, "it", "the second one" and "tell me more" refer to what was just said. Say
`approve` or `reject` to settle names an agent suggested, and `exit` to leave.

Roles: `lead`, `network`, `crypto`, `files`, `naming`, `strings`, `packing`,
`threats`, `bugs`, `explain`, `trace`, `emulate`, `research`.

Agents only read. They can't run the program, change it or rename anything.
[MODEL.md](MODEL.md) describes the models and what they learn from.

## Code

| Command | What it does |
|---|---|
| `funcs <file> [filter]` | Lists functions with size, blocks, calls and references. |
| `disasm <file> --func F` | One function's instructions. |
| `decompile <file> --func F` | One function as pseudo-C. |
| `cfg <file> --func F` | Its control flow, as DOT or `--format text`. |
| `callgraph <file>` | Who calls whom. `--func F --depth N` for a neighbourhood. |
| `xrefs <file> <name>` | Everything that refers to a function, import or `0x` address. |
| `diff <old> <new>` | Functions that changed, were added or were removed. |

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
| `graph <file or folder>...` | How files link and resolve each other. See [GRAPH.md](GRAPH.md). |

## Archives

| Command | What it does |
|---|---|
| `members <file> [filter]` | Lists what is inside and what each part is. |
| `extract <file>!<member> [-o OUT]` | Unpacks one member. Never overwrites a file. |

## Notes

| Command | What it does |
|---|---|
| `note <text> [--file F]` | Saves a note. |
| `notes [query]` | Lists or searches notes. `--forget N` deletes one. |

## Where things are kept

| Path | Contents | Change it with |
|---|---|---|
| `~/.repx/projects/` | names and comments, one file per program | `REPX_PROJECTS` |
| `~/.repx/notes.jsonl` | notes | `REPX_NOTES` |
| `~/.repx/knowledge.jsonl` | your documents | `REPX_KNOWLEDGE` |
| `~/.repx/brain.bin` | the larger model | `REPX_BRAIN` |
| `~/.repx/lessons.jsonl`, `learned.bin` | what it learns from, and what it learned | beside `REPX_BRAIN` |
| `~/.repx/settings.json` | the theme and other choices | `REPX_SETTINGS` |

`NO_COLOR` turns off color. `REPX_THEME` picks a theme for one run.
