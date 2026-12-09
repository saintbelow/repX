# repX relationship graphs

`repx graph` turns a set of files — an app bundle, a firmware dump, a plugin
folder, a pile of `.o` files — into a directed graph of how they connect, built
only from facts repX extracts statically. This page is the contract for tools
that consume it.

## What's in the graph

| node `kind` | id | meaning |
|---|---|---|
| `binary` | `bin:<path>` (`#2`, `#3`… on duplicate names) | an input file |
| `library` | `lib:<lowercased basename>` | a library an input loads that is **not** among the inputs |
| `ident` | `id:<category>:<name>` | a toolchain, runtime, packer, installer, library version, or crypto table (shared — every file it identifies points at the same node) |
| `embedded` | `emb:<binary id>@0x<offset>` | a carved embedded object (max 16 per file) |
| `section` | `sec:<binary id>:<name>` | a section — only with `--detail` |
| `function` | `fn:<index>` | a WebAssembly function with a body (`repx callgraph` only) |
| `import` | `fn:<index>` | a WebAssembly imported function: code outside the module (`repx callgraph` only) |

| edge `kind` | from → to | meaning |
|---|---|---|
| `links` | binary → binary / library | loads it (`DT_NEEDED`, `LC_LOAD_DYLIB`/weak/re-export/lazy/upward, PE import DLL). Matched to an input file by **basename** (case-insensitive), otherwise to a `library` node |
| `resolves` | binary → binary | the source's undefined symbols are defined by the target. `weight` = distinct symbols; `label` = up to four names, then `+N` |
| `identifies` | binary → ident | repX identified this in the file; `label` = version if known |
| `contains` | binary → embedded / section | it's inside the file |
| `calls` | function → function / import | a decoded direct `call` / `return_call` (`repx callgraph` only) |

How `resolves` decides the target:

- **Mach-O** imports carry their binding (two-level namespace library ordinal),
  so an import resolves **only** against the library it is bound to — or
  nowhere, if that library isn't an input. repX's decoded bindings were checked
  against Apple's `nm -m` (161/161 and 238/238 imports on Firefox binaries).
- **ELF** binds by name. repX prefers exporters the importer links directly
  (`DT_NEEDED`), like the dynamic linker searching its own dependencies first,
  and falls back to any input that exports the name (relocatable objects).
- **PE** per-function imports aren't parsed yet, so PE files get `links` edges
  (DLL level) but no `resolves` edges.

**Call graphs** are a separate graph with the same schema: `repx callgraph
<file.wasm>` (or `WasmModule.callgraphJson` in the browser) emits `function`
and `import` nodes joined by `calls` edges decoded from the instructions.
Node `attrs` carry `index`, `type` (signature), `offset`/`size` of the body,
`exports`, and `indirect_calls` — indirect calls are counted, never drawn,
because their targets come from a table at run time. `--func`/`--depth` keep
the neighborhood of one function; above `--len` nodes (default 400) the
most-connected are kept. Native code has no call edges yet: that needs a
native disassembler (v0.3), and the graph doesn't guess.

## JSON schema (`repx_graph: 1`)

```json
{
  "repx_graph": 1,
  "stats": {
    "nodes": 3, "edges": 3,
    "by_kind": { "binary": 2, "library": 0, "ident": 1, "embedded": 0, "section": 0 },
    "by_edge_kind": { "links": 0, "resolves": 1, "identifies": 2, "contains": 0 }
  },
  "nodes": [
    { "id": "bin:main.o", "kind": "binary", "label": "main.o",
      "attrs": { "path": "main.o", "format": "ELF", "arch": "x86-64", "size": "1408", "imports": "3", "exports": "1" } },
    { "id": "id:toolchain:Apple clang", "kind": "ident", "label": "Apple clang",
      "attrs": { "category": "toolchain" } }
  ],
  "edges": [
    { "source": "bin:main.o", "target": "bin:liba.o", "kind": "resolves",
      "weight": 2, "label": "helper_add, helper_scale" }
  ]
}
```

- Node `attrs` values are strings. Binary: `path format arch size imports
  exports`; library: `path`; ident: `category`; embedded: `offset` (`0x…`),
  `size` when known; section: `perms offset size`.
- Edges with the same `(source, target, kind)` are merged: weights add, labels
  join with ` · `.
- `source`/`target` keys are what d3, Cytoscape.js, and sigma.js expect.
- Additive changes keep the version; anything breaking bumps `repx_graph`.

## Using it

**CLI** — files and/or directories (walked recursively, symlinks not
followed, unrecognized files and files over 256 MiB skipped, 4096-file cap):

```bash
repx graph app/ --format json    > graph.json
repx graph app/ --format dot     | dot -Tsvg -o graph.svg   # Graphviz
repx graph app/ --format graphml > graph.graphml            # Gephi, yEd, Cytoscape
repx graph a.out libfoo.so --detail                         # text summary + sections
```

**JavaScript (WASM)** — the `GraphBuilder` class keeps a summary per file, not
the bytes:

```js
import init, { GraphBuilder } from "./pkg/repx_wasm.js"; // site/build.sh
await init();
const g = new GraphBuilder();
for (const f of files) g.add(f.webkitRelativePath || f.name, new Uint8Array(await f.arrayBuffer()));
const graph = JSON.parse(g.toJson(false)); // or g.toDot(false), g.toGraphml(false)
g.free();
```

A page loading the module needs `script-src 'self' 'wasm-unsafe-eval'` if it
sets a Content-Security-Policy.

**The interactive view** — `site/graph-view.js` is standalone (no
dependencies) and renders any `{nodes, edges}` with `id`/`source`/`target`:

```js
import { mountGraph } from "./graph-view.js";
const view = mountGraph(document.querySelector("canvas"), graph, {
  onSelect: (node) => console.log(node), // {id, kind, label, attrs, degree, edges}
  onOpen: (node) => {},                  // double-click / Enter
});
view.search("libssl");                // highlight; returns matching ids
view.setHidden(new Set(["section"])); // filter kinds
view.select("bin:main.o");            // select + center
view.fit(); view.unpinAll();
const png = await view.toPNG();
```

Give the canvas a CSS size. Colors come from CSS custom properties on the
canvas (`--bright`, `--fg`, `--dim`, `--faint`, `--bg`); call `view.redraw()`
after changing them. Interaction: drag nodes (they stay pinned), drag the
background to pan, wheel or pinch to zoom, arrow keys / `+` `-` `0` / `Esc` /
`Enter` on the focused canvas. Labels are drawn with `fillText`, never as HTML,
so names from untrusted binaries can't inject markup. `settle(n)` runs `n`
layout ticks synchronously — for static rendering and tests.

**Other tools** — d3: pass `nodes`/`edges` straight to `forceSimulation` /
`forceLink(edges).id(d => d.id)`. Cytoscape.js:
`elements: [...nodes.map(n => ({ data: n })), ...edges.map(e => ({ data: e }))]`.
