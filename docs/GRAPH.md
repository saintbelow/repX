# Graph format

`repx graph` shows how a set of files connects: an app bundle, a firmware dump, a
plugin folder or a pile of object files. `repx callgraph` shows how functions in
one file call each other. Both use the schema on this page and only facts repX
extracts from the files.

## Nodes and edges

| Node `kind` | `id` | Meaning |
|---|---|---|
| `binary` | `bin:<path>` (`#2`, `#3`… on duplicate names) | an input file |
| `library` | `lib:<lowercased basename>` | a library an input loads that is **not** among the inputs |
| `ident` | `id:<category>:<name>` | a toolchain, runtime, packer, installer, library version, or crypto table (shared — every file it identifies points at the same node) |
| `embedded` | `emb:<binary id>@0x<offset>` | a carved embedded object (max 16 per file) |
| `section` | `sec:<binary id>:<name>` | a section — only with `--detail` |
| `function` | `fn:<index>` or `fn:0x<address>` | a function with code here: index in WebAssembly, address in native code (`callgraph` only) |
| `import` | same | a function whose code is elsewhere (`callgraph` only) |

| Edge `kind` | From → to | Meaning |
|---|---|---|
| `links` | binary → binary / library | loads it (`DT_NEEDED`, `LC_LOAD_DYLIB`/weak/re-export/lazy/upward, PE import DLL). Matched to an input file by **basename** (case-insensitive), otherwise to a `library` node |
| `resolves` | binary → binary | the source's undefined symbols are defined by the target. `weight` = distinct symbols; `label` = up to four names, then `+N` |
| `identifies` | binary → ident | repX identified this in the file; `label` = version if known |
| `contains` | binary → embedded / section | it's inside the file |
| `calls` | function → function / import | a decoded direct call or tail call (`callgraph` only) |

How `resolves` decides the target:

- **Mach-O** imports carry their binding (two-level namespace library ordinal),
  so an import resolves **only** against the library it is bound to — or
  nowhere, if that library isn't an input. repX's decoded bindings were checked
  against Apple's `nm -m` (161/161 and 238/238 imports on Firefox binaries).
- **ELF** binds by name. repX prefers exporters the importer links directly
  (`DT_NEEDED`), like the dynamic linker searching its own dependencies first,
  and falls back to any input that exports the name (relocatable objects).
- **PE** binds by DLL and name. Imports resolve against inputs that export the
  name, preferring a DLL the importer lists.

## Call graphs

`repx callgraph <file>` emits `function` and `import` nodes joined by `calls`
edges decoded from the instructions. In a page, use `WasmModule.callgraphJson`
for WebAssembly.

- Native nodes have `address` and `size`. WebAssembly nodes have `index`, `type`,
  `offset`, `size` and `exports`.
- `indirect_calls` counts calls through pointers or tables. They are never drawn,
  because their targets are only known at run time.
- `--func` and `--depth` keep the neighbourhood of one function. Above `--len`
  nodes (400 by default) the best connected are kept.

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

## Use it

### Command line

Give it files or folders. Folders are walked without following symlinks, skipping
unrecognized files and anything over 256 MiB, up to 4096 files.

```bash
repx graph app/ --format json    > graph.json
repx graph app/ --format dot     | dot -Tsvg -o graph.svg   # Graphviz
repx graph app/ --format graphml > graph.graphml            # Gephi, yEd, Cytoscape
repx graph a.out libfoo.so --detail                         # text summary + sections
```

### JavaScript

`GraphBuilder` keeps a summary of each file, not its bytes.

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

### Interactive view

`site/graph-view.js` has no dependencies and draws any `{nodes, edges}` that use
`id`, `source` and `target`.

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

### Other tools

d3: pass `nodes`/`edges` straight to `forceSimulation` /
`forceLink(edges).id(d => d.id)`. Cytoscape.js:
`elements: [...nodes.map(n => ({ data: n })), ...edges.map(e => ({ data: e }))]`.
