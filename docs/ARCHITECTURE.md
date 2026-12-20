# Architecture

## Crates

| Crate | Role |
|---|---|
| `repx-asm` | Hash kernel in AArch64 and x86-64 assembly, with a Rust reference |
| `repx-core` | Formats, decoding, analysis, decompiler, identification, graphs |
| `repx-assist` | Findings, reasoning, questions, notes, projects, the workbench |
| `repx-cli` | The `repx` command, GUI server and terminal interface |
| `repx-wasm` | The same engine for browsers |
| `trnx-node` | In-memory node registry; a prototype, not used by the tools |

Every native crate builds offline from the standard library alone. Only
`repx-wasm` has dependencies (`wasm-bindgen`, `serde`).

## From bytes to pseudo-C

```text
bytes ─ format ─ parse ─▶ Program ─ image ─▶ Image ─ analysis ─▶ Analysis
                                                       │
                          disasm ◀── decodes ──────────┤
                                                       ▼
                                    lift ─▶ decompile ─▶ lines of C
```

- **`format`, `parse`** turn a file into a `Program`: segments, sections,
  symbols, libraries, import slots and recorded function starts. Each format
  keeps its own conventions here.
- **`image`** settles those differences into one virtual address space. Object
  files are laid out, relocated and given addresses for undefined symbols, so
  everything above works on them unchanged.
- **`disasm`** decodes one instruction into a structure: mnemonic, typed
  operands and how control leaves it. Text is only a rendering of that.
- **`analysis`** finds functions by recursive descent from known starts, splits
  them into blocks, resolves jump tables and records references. Instructions
  are decoded again when needed, not stored, so large files stay cheap.
- **`lift`** turns instructions from any CPU into one small expression language.
  An instruction it has no model for keeps its name and inputs; nothing is
  dropped.
- **`decompile`** tracks the stack and constants, recovers arguments, removes
  dead writes by bit, splits registers into variables, folds expressions and
  structures control flow by dominance. Edges that fit no structure become
  `goto`.

`container` reads archives, and `wasm` has its own parser and decoder because
WebAssembly is structured code already.

## Reasoning

`repx-assist::mind` works in three steps.

1. **Observe.** For each function, record its API calls, strings, constants, the
   lookup tables it uses and what its tightest loop does.
2. **Infer.** Rules add weighted evidence to a claim. Independent evidence
   combines as `1 - Π(1 - w)`, so several weak signs can outweigh a strong one and
   nothing reaches certainty.
3. **Explain.** Every claim carries its evidence and addresses.

Rules see argument values from the decompiler, which is how `mprotect(p, n, 7)`
differs from `mprotect(p, n, 3)`.

`ask` parses a question into a `Query`, resolves the names in it against the
file, and runs it. A question it can't parse gets a list of what can be asked.

## Interfaces

`Workbench` is one open file that answers JSON requests. `repx gui` puts it behind
a loopback server and `repx-wasm` calls it in the page, so both run the same code.

The terminal interface keeps its state in `App`, which takes keys and draws into a
grid of cells. A small platform layer handles raw mode and input. Tests drive
`App` directly.

Projects store names and comments by the file's content hash.

## Rules the code follows

- **Files are data.** repX never runs a target.
- **Headers can lie.** Reads return `Option`; sizes are checked before use.
- **Say what is missing.** Undecodable bytes, unresolved jumps and overlapping
  stack accesses are reported where they occur.
- **Stay local.** No analysis leaves the machine. Only the Malware Atlas fetches
  anything, and only while it is open.
