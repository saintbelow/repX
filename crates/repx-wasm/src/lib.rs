//! repX → WebAssembly bridge.
//!
//! Compiles repx-core to `wasm32` and exposes it to JavaScript: triage,
//! structural parsing, identification, findings, strings, relationship graphs
//! ([`WasmGraphBuilder`]), and WebAssembly disassembly and call graphs
//! ([`WasmModuleHandle`]). Everything runs **entirely in the browser**; the file
//! never leaves the user's machine.
//!
//! On `wasm32` there is no hand-written assembly kernel, so the content hash is
//! produced by `repx-asm`'s portable Rust reference — the result is identical to
//! the native backends, which the workspace's cross-check tests guarantee.

use repx_core::{triage, Triage};
use serde::Serialize;
use wasm_bindgen::prelude::*;

/// Flat, display-friendly view of a [`Triage`], shaped for clean JSON.
///
/// We serialize the human-readable `Display` forms (and the hash as a hex
/// string, since a `u64` can exceed JS's safe integer range) rather than the
/// raw Rust enums — so the frontend gets `"arch": "x86-64"`, not `{"X86_64":null}`.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct TriageJson {
    size: usize,
    format: String,
    arch: String,
    word_size: String,
    endianness: String,
    /// Per-slice architectures for fat/universal binaries; empty otherwise.
    slices: Vec<String>,
    entropy: f64,
    entropy_label: String,
    /// Content fingerprint as `0x…` hex (FNV-1a-64).
    content_hash: String,
    hash_backend: String,
    /// Space-separated leading magic bytes.
    magic: String,
    notes: Vec<String>,
}

impl From<&Triage> for TriageJson {
    fn from(t: &Triage) -> Self {
        let d = &t.detection;
        TriageJson {
            size: t.size,
            format: d.format.to_string(),
            arch: d.arch.to_string(),
            word_size: d.word_size.to_string(),
            endianness: d.endianness.to_string(),
            slices: d.slices.iter().map(|a| a.to_string()).collect(),
            entropy: t.entropy,
            entropy_label: t.entropy_label.to_string(),
            content_hash: format!("0x{:016x}", t.content_hash),
            hash_backend: t.hash_backend.to_string(),
            magic: t.magic.clone(),
            notes: d.notes.clone(),
        }
    }
}

/// Run repX first-pass triage over `data` and return the report as JSON.
///
/// Never panics: on the (practically impossible) serialization failure it
/// returns `"{}"` so the caller always gets valid JSON.
#[wasm_bindgen]
pub fn triage_json(data: &[u8]) -> String {
    let report = triage(data);
    serde_json::to_string(&TriageJson::from(&report)).unwrap_or_else(|_| "{}".to_string())
}

/// Run triage **plus structural parsing** (segments, sections, symbols,
/// libraries) and return `{"triage": …, "program": … | null}` as JSON.
///
/// This uses repx-core's own dependency-free serializer, so the shape is
/// byte-for-byte what `repx info --json` prints natively (snake_case keys,
/// addresses as `0x…` strings). `program` is `null` for formats repX does not
/// structurally parse yet.
#[wasm_bindgen]
pub fn inspect_json(data: &[u8]) -> String {
    repx_core::inspect(data).to_json().to_string()
}

/// Inspection with an explicit fat/universal Mach-O slice (`slice >= 0`);
/// a negative `slice` keeps the default choice. On wasm32 there is no host
/// architecture to prefer, so the default is slice 0.
fn inspect_with_slice(data: &[u8], slice: i32) -> repx_core::Inspection {
    let mut ins = repx_core::inspect(data);
    if slice >= 0 && ins.triage.detection.format == repx_core::Format::MachOFat {
        ins.program = repx_core::parse::macho::parse_fat_slice(data, slice as usize);
    }
    ins
}

/// [`inspect_json`] for a chosen fat-binary slice (`program` is `null` if the
/// slice does not exist).
#[wasm_bindgen]
pub fn inspect_slice_json(data: &[u8], slice: i32) -> String {
    inspect_with_slice(data, slice).to_json().to_string()
}

/// repX's deterministic, offline findings (`repx explain`) as
/// `{"findings":[{"severity","id","title","evidence"}…]}`. This
/// runs entirely in the page.
#[wasm_bindgen]
pub fn explain_json(data: &[u8], slice: i32) -> String {
    let ins = inspect_with_slice(data, slice);
    let strings = repx_core::strings::extract(data, 5);
    let findings = repx_assist::analyze(&ins, &strings);
    repx_core::Json::Object(vec![(
        "findings".into(),
        repx_core::Json::Array(findings.iter().map(|f| f.to_json()).collect()),
    )])
    .to_string()
}

/// `repx id` in the browser: toolchain, packers, libraries, crypto tables,
/// embedded files, and the step-by-step playbook, as `{"hits":[…],"playbook":[…]}`.
#[wasm_bindgen]
pub fn ident_json(data: &[u8], slice: i32) -> String {
    let ins = inspect_with_slice(data, slice);
    repx_core::ident::identify(data, &ins).to_json().to_string()
}

/// Relationship graphs across many files, for any web project:
///
/// ```js
/// const g = new GraphBuilder();
/// for (const f of files) g.add(f.name, new Uint8Array(await f.arrayBuffer()));
/// const graph = JSON.parse(g.toJson(false)); // {repx_graph, stats, nodes, edges}
/// const dot = g.toDot(false), graphml = g.toGraphml(false);
/// ```
///
/// Only a summary of each file is kept (not its bytes), so it scales to
/// large folders. Schema: docs/GRAPH.md.
#[wasm_bindgen(js_name = GraphBuilder)]
pub struct WasmGraphBuilder {
    inner: repx_core::graph::GraphBuilder,
}

impl Default for WasmGraphBuilder {
    fn default() -> Self {
        Self::new()
    }
}

#[wasm_bindgen(js_class = GraphBuilder)]
impl WasmGraphBuilder {
    #[wasm_bindgen(constructor)]
    pub fn new() -> Self {
        WasmGraphBuilder {
            inner: repx_core::graph::GraphBuilder::new(),
        }
    }

    /// Inspect `data` and add it under `name` (a path like `lib/libfoo.so`
    /// keeps library references matching by basename).
    pub fn add(&mut self, name: &str, data: &[u8]) {
        self.inner.add(name, data);
    }

    /// Number of files added.
    #[wasm_bindgen(getter)]
    pub fn length(&self) -> usize {
        self.inner.len()
    }

    /// The graph as JSON; `detail` adds section nodes and code-signature certs.
    #[wasm_bindgen(js_name = toJson)]
    pub fn to_json(&self, detail: bool) -> String {
        self.build(detail).to_json().to_string()
    }

    /// Graphviz DOT.
    #[wasm_bindgen(js_name = toDot)]
    pub fn to_dot(&self, detail: bool) -> String {
        self.build(detail).to_dot()
    }

    /// GraphML (Gephi, yEd, Cytoscape).
    #[wasm_bindgen(js_name = toGraphml)]
    pub fn to_graphml(&self, detail: bool) -> String {
        self.build(detail).to_graphml()
    }
}

impl WasmGraphBuilder {
    fn build(&self, detail: bool) -> repx_core::graph::Graph {
        self.inner.build(repx_core::graph::Options { detail })
    }
}

/// WebAssembly reverse engineering in the page: parse once, then list,
/// disassemble, and walk calls without re-decoding.
///
/// ```js
/// const mod = new WasmModule(bytes);                 // throws if not a module
/// const info = JSON.parse(mod.infoJson());            // sections, imports, exports, functions
/// const fn = JSON.parse(mod.disasmJson(12, 4000));    // {header, locals, lines:[{o,d,t,c?}]}
/// const g = JSON.parse(mod.callgraphJson(12, 2, 150)); // repX graph schema (docs/GRAPH.md)
/// const x = JSON.parse(mod.xrefsJson(12));            // {callees, callers, indirect}
/// ```
///
/// Construction copies the bytes and decodes every function once (the call
/// map); each later call only touches what it asks for.
#[wasm_bindgen(js_name = WasmModule)]
pub struct WasmModuleHandle {
    bytes: Vec<u8>,
    module: repx_core::wasm::Module,
    calls: repx_core::wasm::CallMap,
}

impl WasmModuleHandle {
    /// Native constructor (the JS one wraps the error in a `JsError`).
    pub fn parse(data: &[u8]) -> Result<WasmModuleHandle, String> {
        let module = repx_core::wasm::parse_module(data)?;
        let calls = repx_core::wasm::CallMap::build(&module, data);
        Ok(WasmModuleHandle {
            bytes: data.to_vec(),
            module,
            calls,
        })
    }
}

#[wasm_bindgen(js_class = WasmModule)]
impl WasmModuleHandle {
    #[wasm_bindgen(constructor)]
    pub fn new(data: &[u8]) -> Result<WasmModuleHandle, JsError> {
        Self::parse(data).map_err(|e| JsError::new(&e))
    }

    /// Functions in the index space (imported + defined).
    #[wasm_bindgen(getter, js_name = functionCount)]
    pub fn function_count(&self) -> usize {
        self.module.funcs.len()
    }

    /// Function index for `"12"`, a name, or an export name; -1 if none.
    #[wasm_bindgen(js_name = findFunc)]
    pub fn find_func(&self, query: &str) -> i32 {
        // i32, not i64 (a JS BigInt): engines cap modules at 1,000,000 functions.
        self.module
            .find_func(query)
            .and_then(|i| i32::try_from(i).ok())
            .unwrap_or(-1)
    }

    /// The module summary, same shape as `repx disasm --json`.
    #[wasm_bindgen(js_name = infoJson)]
    pub fn info_json(&self) -> String {
        repx_core::wasm::module_json_with(&self.module, &self.calls).to_string()
    }

    /// One function's listing; at most `max_lines` lines (the whole body is
    /// still decoded, so `complete` is exact).
    #[wasm_bindgen(js_name = disasmJson)]
    pub fn disasm_json(&self, index: u32, max_lines: usize) -> String {
        let l = repx_core::wasm::disassemble(&self.module, &self.bytes, index, max_lines);
        repx_core::wasm::listing_json(&l).to_string()
    }

    /// Call graph in the repX graph schema. `root < 0` is the whole module;
    /// otherwise functions within `depth` calls of `root`, either direction.
    #[wasm_bindgen(js_name = callgraphJson)]
    pub fn callgraph_json(&self, root: i32, depth: u32, max_nodes: usize) -> String {
        let root = u32::try_from(root).ok();
        repx_core::wasm::call_graph_with(&self.module, &self.calls, root, depth, max_nodes)
            .to_json()
            .to_string()
    }

    /// Direct callees, callers, and the indirect-call count of one function.
    #[wasm_bindgen(js_name = xrefsJson)]
    pub fn xrefs_json(&self, index: u32) -> String {
        use repx_core::Json;
        let ids = |v: &[u32]| Json::Array(v.iter().map(|&i| Json::U64(i as u64)).collect());
        Json::Object(vec![
            ("callees".into(), ids(self.calls.callees_of(index))),
            ("callers".into(), ids(self.calls.callers_of(index))),
            (
                "indirect".into(),
                Json::U64(self.calls.indirect.get(&index).copied().unwrap_or(0) as u64),
            ),
        ])
        .to_string()
    }
}

/// Give the page repX's model, which conversations and agents need. Returns
/// whether it was one.
#[wasm_bindgen]
pub fn provide_model(bytes: &[u8]) -> bool {
    let model = repx_slm::Slm::read(bytes);
    let ok = model.is_some();
    model.into_iter().for_each(repx_slm::provide);
    ok
}

/// One open program: functions, disassembly, pseudo-C, behaviour, questions and
/// patches, through the same JSON requests `repx gui` uses.
///
/// ```js
/// const w = new Workbench("a.out", bytes);             // throws if not native code
/// const info = JSON.parse(w.call('{"do":"info"}'));
/// const fn = JSON.parse(w.call('{"do":"function","addr":"0x1000"}'));
/// ```
#[wasm_bindgen(js_name = Workbench)]
pub struct WasmWorkbench {
    inner: repx_assist::Workbench,
}

#[wasm_bindgen(js_class = Workbench)]
impl WasmWorkbench {
    #[wasm_bindgen(constructor)]
    pub fn new(title: &str, data: &[u8]) -> Result<WasmWorkbench, JsError> {
        repx_assist::Workbench::open(title, data, None)
            .map(|inner| WasmWorkbench { inner })
            .map_err(|e| JsError::new(&e))
    }

    /// One JSON request in, one JSON reply out.
    pub fn call(&mut self, request: &str) -> String {
        self.inner.call_text(request)
    }

    /// Names and comments, to store and [`attach`](Self::attach) later.
    pub fn project(&self) -> String {
        self.inner.project.to_json().to_string()
    }

    /// Restore saved names and comments; anything unreadable is ignored.
    pub fn attach(&mut self, saved: &str) {
        if let Some(p) = repx_assist::project::Project::from_json(saved) {
            self.inner.attach(p);
        }
    }

    /// The file with every patch applied.
    pub fn exported(&self) -> Vec<u8> {
        self.inner.export().to_vec()
    }
}

/// FNV-1a-64 of the file as `0x…` — the key notes are filed under.
#[wasm_bindgen]
pub fn content_hash(data: &[u8]) -> String {
    format!("0x{:016x}", repx_core::triage(data).content_hash)
}

/// Printable strings (ASCII + UTF-16LE) as
/// `[{"offset":n,"encoding":"ascii"|"utf16le","text":"…"}…]`, at most `max`.
#[wasm_bindgen]
pub fn strings_json(data: &[u8], min: usize, max: usize) -> String {
    use repx_core::Json;
    Json::Array(
        repx_core::strings::extract(data, min)
            .into_iter()
            .take(max)
            .map(|s| {
                Json::Object(vec![
                    ("offset".into(), Json::U64(s.offset as u64)),
                    ("encoding".into(), Json::str(s.encoding)),
                    ("text".into(), Json::str(s.text)),
                ])
            })
            .collect(),
    )
    .to_string()
}

/// The repX crate version this WASM module was built from.
#[wasm_bindgen]
pub fn version() -> String {
    env!("CARGO_PKG_VERSION").to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wasm_module_handle_lists_disassembles_and_walks_calls() {
        let b = include_bytes!("../../repx-core/tests/fixtures/sample.wasm");
        let h = WasmModuleHandle::parse(b).unwrap();
        assert_eq!(h.function_count(), 3);
        assert_eq!(h.find_func("main"), 2);
        assert_eq!(h.find_func("add"), 1);
        assert_eq!(h.find_func("missing"), -1);
        let info = h.info_json();
        assert!(info.contains("\"decoded_completely\":2"), "{info}");
        let l = h.disasm_json(2, 100);
        assert!(l.contains("\"complete\":true"), "{l}");
        assert!(l.contains("\"t\":\"call 1 <add>\",\"c\":1"), "{l}");
        let g = h.callgraph_json(2, 1, 50);
        assert!(g.contains("\"kind\":\"calls\""), "{g}");
        assert!(h.callgraph_json(-1, 0, 50).contains("\"fn:0\""));
        assert_eq!(
            h.xrefs_json(2),
            "{\"callees\":[0,1],\"callers\":[],\"indirect\":0}"
        );
        assert_eq!(
            h.xrefs_json(1),
            "{\"callees\":[],\"callers\":[2],\"indirect\":0}"
        );
        assert!(WasmModuleHandle::parse(b"not wasm").is_err());
    }

    #[test]
    fn triage_json_shapes_an_elf() {
        // Minimal x86-64 ELF ident.
        let mut b = vec![0u8; 64];
        b[..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
        b[4] = 2; // 64-bit
        b[5] = 1; // little-endian
        b[0x12] = 0x3e; // x86-64
        let json = triage_json(&b);
        assert!(json.contains("\"format\":\"ELF\""));
        assert!(json.contains("\"arch\":\"x86-64\""));
        assert!(json.contains("\"contentHash\":\"0x"));
        assert!(json.contains("\"wordSize\":\"64-bit\""));
    }

    #[test]
    fn inspect_json_includes_structure_for_real_elf() {
        let b = include_bytes!("../../repx-core/tests/fixtures/hello_x64.o");
        let json = inspect_json(b);
        assert!(json.starts_with("{\"triage\":{"));
        assert!(json.contains("\"name\":\".text\""));
        assert!(json.contains("\"name\":\"main\""));
        // Addresses are hex strings, never raw u64 numbers.
        assert!(json.contains("\"addr\":\"0x"));
    }

    #[test]
    fn explain_json_reports_rule_findings() {
        let b = include_bytes!("../../repx-core/tests/fixtures/hello_x64.o");
        let json = explain_json(b, -1);
        assert!(json.starts_with("{\"findings\":["), "{json}");
        assert!(json.contains("\"id\":\"relocatable-object\""), "{json}");
    }

    #[test]
    fn slice_selection_only_applies_to_fat_binaries() {
        let b = include_bytes!("../../repx-core/tests/fixtures/hello_x64.o");
        // Non-fat input ignores the slice and still parses.
        assert!(inspect_slice_json(b, 3).contains("\"name\":\".text\""));
        if let Ok(fat) = std::fs::read("/bin/ls") {
            if repx_core::detect(&fat).format == repx_core::Format::MachOFat {
                assert!(inspect_slice_json(&fat, 0).contains("\"program\":{"));
                assert!(inspect_slice_json(&fat, 99).ends_with("\"program\":null}"));
            }
        }
    }

    #[test]
    fn ident_json_has_hits_and_playbook() {
        let b = include_bytes!("../../repx-core/tests/fixtures/hello_x64.o");
        let json = ident_json(b, -1);
        assert!(json.starts_with("{\"hits\":["), "{json}");
        assert!(json.contains("\"kind\":\"toolchain\""), "{json}");
        assert!(json.contains("\"playbook\":[{\"title\""), "{json}");
    }

    #[test]
    fn graph_builder_links_files() {
        let mut g = WasmGraphBuilder::new();
        g.add(
            "main.o",
            include_bytes!("../../repx-core/tests/fixtures/graph_main_x64.o"),
        );
        g.add(
            "liba.o",
            include_bytes!("../../repx-core/tests/fixtures/graph_liba_x64.o"),
        );
        assert_eq!(g.length(), 2);
        let json = g.to_json(false);
        assert!(
            json.contains(
                "\"source\":\"bin:main.o\",\"target\":\"bin:liba.o\",\"kind\":\"resolves\""
            ),
            "{json}"
        );
        assert!(g.to_dot(true).starts_with("digraph repx"));
        assert!(g.to_graphml(false).contains("<graphml"));
    }

    #[test]
    fn inspect_json_null_program_for_unparsed_formats() {
        let json = inspect_json(b"!<arch>\nnot parsed yet");
        assert!(json.ends_with("\"program\":null}"));
    }
}
