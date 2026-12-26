# WebAssembly package and web API

`@saintbelow/repx-wasm` is repX's engine compiled to WebAssembly. Analysis runs
where the module runs: in the page, or in an edge function.

```text
repx-core + repx-assist ─ wasm-pack ─▶ @saintbelow/repx-wasm ─┬─▶ a web page
                                                              └─▶ an edge function
```

## Use it in a page

```js
import init, { Workbench, triage_json } from "@saintbelow/repx-wasm";
await init();

const bytes = new Uint8Array(await file.arrayBuffer());
const report = JSON.parse(triage_json(bytes));

const w = new Workbench(file.name, bytes); // throws if there is no native code
const info = JSON.parse(w.call('{"do":"info"}'));
const main = JSON.parse(w.call(JSON.stringify({ do: "function", addr: info.start })));
w.free();
```

If the page sets a Content-Security-Policy, it needs
`script-src 'self' 'wasm-unsafe-eval'`.

## Exports

| Export | Returns |
|---|---|
| `triage_json(data)` | format, architecture, entropy and hash; schema below |
| `inspect_json(data)`, `inspect_slice_json(data, slice)` | the structure `repx info --json` prints |
| `explain_json(data, slice)` | findings |
| `ident_json(data, slice)` | toolchain, packers, libraries, crypto, next steps |
| `strings_json(data, min, max)` | strings with offsets |
| `content_hash(data)` | the hash projects and notes are filed under |
| `GraphBuilder` | relationship graphs; see [GRAPH.md](GRAPH.md) |
| `WasmModule` | WebAssembly disassembly and call graphs |
| `Workbench` | everything the GUI does, for native code |
| `version()` | the repX version |

## Workbench requests

`call` takes one JSON object and returns one. A failure is `{"error": "..."}`.

| Request | Fields | Reply |
|---|---|---|
| `info` | | format, counts, regions, starting function |
| `list` | `what`: `functions`, `strings` or `imports`; `filter` | `rows`, `total` |
| `function` | `addr` | blocks, instructions, pseudo-C, beliefs |
| `locate` | `q`: a name or address | `addr`, `kind` |
| `hex` | `addr`, `len` | bytes and region |
| `xrefs` | `addr` | references |
| `ask` | `q`, optional `focus` | answer lines and places |
| `behaviour` | | claims and where to start |
| `rename` | `addr`, `name` | the new name |
| `comment` | `addr`, `text` | |
| `patch` | `addr` and `bytes`, `nop` or `invert` | patch list |
| `undo`, `patches` | | patch list |
| `pcode` | `addr`, `count` | `language`, and per instruction its `addr`, `len`, `text`, `ops` as Ghidra's `pcode_dump` prints them, `named` with registers named, and `fail` where Ghidra translates none. Native builds (`repx pipe`, the app) only: the in-browser build carries no SLEIGH tables. |

`project()` returns names and comments to store, `attach(text)` restores them,
and `exported()` returns the file with patches applied.

## Triage schema

```json
{
  "size": 154624,
  "format": "Mach-O universal (fat)",
  "arch": "x86-64",
  "wordSize": "64-bit",
  "endianness": "little",
  "slices": ["x86-64", "aarch64"],
  "entropy": 3.138,
  "entropyLabel": "low (text/tables/padding?)",
  "contentHash": "0x4a7ce9d5124245e6",
  "hashBackend": "portable Rust reference",
  "magic": "ca fe ba be 00 00 00 02",
  "notes": ["2 sub-architecture slice(s)"]
}
```

The hash is FNV-1a-64 as text, because JavaScript numbers can't hold 64 bits. It
is identical to the native assembly version.

## The rsaha.tech API

`POST https://api.rsaha.tech/repx/triage` runs `triage_json` in an edge function:

```bash
curl --data-binary @/bin/ls https://api.rsaha.tech/repx/triage
```

- The body is the raw file, up to about 4.5 MB. The reply is JSON.
- Nothing is stored or logged.
- Unlike the page, this does send the file to a server. Use the page or the
  command line for anything private.

## Build it

```bash
wasm-pack build crates/repx-wasm --target web --release --scope saintbelow
```

Releases publish it from `.github/workflows/release.yml`.
