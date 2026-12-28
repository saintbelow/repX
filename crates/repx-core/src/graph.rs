//! Relationship graphs across one or many files.
//!
//! Reverse engineering a real target usually means a *set* of files — an app
//! bundle, a firmware dump, a plugin directory — and the first map you want is
//! how they connect. [`GraphBuilder`] collects inspected files and [`build`]s
//! a directed graph from facts repX already extracts statically:
//!
//! - **links** — a binary loads a library (`DT_NEEDED`, `LC_LOAD_DYLIB`, PE
//!   imports). When that library is one of the input files, the edge points
//!   at the file itself; otherwise at an external `library` node.
//! - **resolves** — binary A imports symbols that binary B defines, labeled
//!   with the symbol names. This is the cross-file wiring.
//! - **identifies** — shared nodes for toolchains, runtimes, packers,
//!   installers, library versions, and crypto tables, so files built the same
//!   way cluster together.
//! - **contains** — embedded files, and in detail mode, sections.
//!
//! There are no call edges: without a disassembler, function-level calls are
//! not something repX can see, so the graph does not invent them.
//!
//! Output is a stable JSON schema (`source`/`target` edges, which d3,
//! Cytoscape.js, and sigma.js consume directly), Graphviz DOT, or GraphML
//! (Gephi, yEd, Cytoscape desktop).
//!
//! [`build`]: GraphBuilder::build

use crate::ident::{self, Kind as IdKind};
use crate::parse::SymKind;
use crate::{Format, Inspection, Json};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::Write as _;

/// Version of the JSON schema emitted by [`Graph::to_json`].
pub const SCHEMA_VERSION: u64 = 1;

/// Embedded-file nodes kept per input, so one blob can't swamp the graph.
const MAX_EMBEDDED_PER_FILE: usize = 16;
/// Symbol names listed on a `resolves` edge label (the weight has the total).
const MAX_EDGE_NAMES: usize = 4;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum NodeKind {
    Binary,
    Library,
    Ident,
    Embedded,
    Section,
    /// A defined function (WebAssembly call graphs).
    Function,
    /// An imported function (WebAssembly call graphs).
    Import,
}

impl NodeKind {
    pub fn label(self) -> &'static str {
        match self {
            NodeKind::Binary => "binary",
            NodeKind::Library => "library",
            NodeKind::Ident => "ident",
            NodeKind::Embedded => "embedded",
            NodeKind::Section => "section",
            NodeKind::Function => "function",
            NodeKind::Import => "import",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum EdgeKind {
    Links,
    Resolves,
    Identifies,
    Contains,
    /// A decoded direct call (WebAssembly call graphs).
    Calls,
}

impl EdgeKind {
    pub fn label(self) -> &'static str {
        match self {
            EdgeKind::Links => "links",
            EdgeKind::Resolves => "resolves",
            EdgeKind::Identifies => "identifies",
            EdgeKind::Contains => "contains",
            EdgeKind::Calls => "calls",
        }
    }
}

#[derive(Clone, Debug)]
pub struct Node {
    /// Stable, unique id (e.g. `bin:libfoo.so`, `lib:libc.so.6`, `id:toolchain:Go`).
    pub id: String,
    pub kind: NodeKind,
    pub label: String,
    /// Display facts in insertion order (format, arch, size, offset, …).
    pub attrs: Vec<(String, String)>,
}

#[derive(Clone, Debug)]
pub struct Edge {
    pub source: String,
    pub target: String,
    pub kind: EdgeKind,
    /// Multiplicity: resolved symbol count, otherwise 1.
    pub weight: u32,
    /// Short human label (symbol names, a version, a library path).
    pub label: String,
}

#[derive(Clone, Debug, Default)]
pub struct Graph {
    pub nodes: Vec<Node>,
    pub edges: Vec<Edge>,
}

/// What [`GraphBuilder::build`] includes.
#[derive(Clone, Copy, Debug, Default)]
pub struct Options {
    /// Add per-file section nodes and code-signature certificates.
    pub detail: bool,
}

/// The facts the graph needs from one file — kept instead of its bytes, so a
/// builder over hundreds of files stays small.
#[derive(Clone, Debug)]
struct Summary {
    name: String,
    format: Format,
    arch: String,
    size: usize,
    libraries: Vec<String>,
    /// (normalized name, `lib_key` of the library it is bound to, if the
    /// format records a binding — Mach-O two-level namespace).
    imports: Vec<(String, Option<String>)>,
    exports: Vec<String>,
    sections: Vec<(String, String, u64, u64)>, // name, perms, offset, size
    hits: Vec<ident::Hit>,
}

/// Accumulates files, then builds a [`Graph`].
#[derive(Clone, Debug, Default)]
pub struct GraphBuilder {
    files: Vec<Summary>,
}

/// Mach-O prefixes C symbols with `_`; compare names without it.
fn normalize(format: Format, name: &str) -> String {
    match format {
        Format::MachO | Format::MachOFat => name.strip_prefix('_').unwrap_or(name).to_string(),
        _ => name.to_string(),
    }
}

/// `/usr/lib/libSystem.B.dylib` → `libsystem.b.dylib`; `KERNEL32.dll` →
/// `kernel32.dll`. Used to match a library reference to an input file.
fn lib_key(path: &str) -> String {
    path.rsplit(['/', '\\'])
        .next()
        .unwrap_or(path)
        .to_ascii_lowercase()
}

impl GraphBuilder {
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of files added.
    pub fn len(&self) -> usize {
        self.files.len()
    }

    pub fn is_empty(&self) -> bool {
        self.files.is_empty()
    }

    /// Inspect and identify `bytes`, keeping only what the graph needs.
    pub fn add(&mut self, name: &str, bytes: &[u8]) {
        let ins = crate::inspect(bytes);
        let id = ident::identify(bytes, &ins);
        self.add_inspection(name, &ins, &id);
    }

    /// Add a file the caller has already inspected and identified.
    pub fn add_inspection(&mut self, name: &str, ins: &Inspection, id: &ident::Ident) {
        let d = &ins.triage.detection;
        let (libraries, imports, exports, sections, arch) = match &ins.program {
            Some(p) => {
                let imports = p
                    .symbols
                    .iter()
                    .filter(|s| !s.defined)
                    .map(|s| {
                        let bound = crate::parse::import_library(p, s).map(lib_key);
                        (normalize(d.format, &s.name), bound)
                    })
                    .collect();
                let exports = p
                    .symbols
                    .iter()
                    .filter(|s| {
                        s.defined
                            && s.global
                            && matches!(
                                s.kind,
                                SymKind::Function | SymKind::Object | SymKind::Other
                            )
                    })
                    .map(|s| normalize(d.format, &s.name))
                    .collect();
                let sections = p
                    .sections
                    .iter()
                    .map(|s| (s.name.clone(), s.perms.to_string(), s.offset, s.size))
                    .collect();
                (
                    p.libraries.clone(),
                    imports,
                    exports,
                    sections,
                    p.arch.to_string(),
                )
            }
            None => (
                Vec::new(),
                Vec::new(),
                Vec::new(),
                Vec::new(),
                d.arch.to_string(),
            ),
        };
        self.files.push(Summary {
            name: name.to_string(),
            format: d.format,
            arch,
            size: ins.triage.size,
            libraries,
            imports,
            exports,
            sections,
            hits: id.hits.clone(),
        });
    }

    /// Build the graph.
    pub fn build(&self, opts: Options) -> Graph {
        let mut g = Graph::default();
        let mut index: HashMap<String, usize> = HashMap::new();
        let mut add_node = |g: &mut Graph, node: Node| {
            if !index.contains_key(&node.id) {
                index.insert(node.id.clone(), g.nodes.len());
                g.nodes.push(node);
            }
        };

        // One node per input; duplicate names get a #n suffix.
        let mut seen: HashMap<&str, usize> = HashMap::new();
        let bin_ids: Vec<String> = self
            .files
            .iter()
            .map(|f| {
                let n = seen.entry(f.name.as_str()).or_insert(0);
                *n += 1;
                if *n == 1 {
                    format!("bin:{}", f.name)
                } else {
                    format!("bin:{}#{}", f.name, n)
                }
            })
            .collect();
        for (f, id) in self.files.iter().zip(&bin_ids) {
            add_node(
                &mut g,
                Node {
                    id: id.clone(),
                    kind: NodeKind::Binary,
                    label: f
                        .name
                        .rsplit(['/', '\\'])
                        .next()
                        .unwrap_or(&f.name)
                        .to_string(),
                    attrs: vec![
                        ("path".into(), f.name.clone()),
                        ("format".into(), f.format.to_string()),
                        ("arch".into(), f.arch.clone()),
                        ("size".into(), f.size.to_string()),
                        ("imports".into(), f.imports.len().to_string()),
                        ("exports".into(), f.exports.len().to_string()),
                    ],
                },
            );
        }

        // Input files by basename, for resolving library references to them.
        let mut by_key: HashMap<String, usize> = HashMap::new();
        for (i, f) in self.files.iter().enumerate() {
            by_key.entry(lib_key(&f.name)).or_insert(i);
        }

        let mut edges: BTreeMap<(String, String, EdgeKind), (u32, BTreeSet<String>)> =
            BTreeMap::new();
        let mut add_edge =
            |source: &str, target: &str, kind: EdgeKind, weight: u32, label: Option<String>| {
                let e = edges
                    .entry((source.to_string(), target.to_string(), kind))
                    .or_insert((0, BTreeSet::new()));
                e.0 += weight;
                if let Some(l) = label.filter(|l| !l.is_empty()) {
                    e.1.insert(l);
                }
            };

        for (i, f) in self.files.iter().enumerate() {
            let me = &bin_ids[i];

            // links
            for lib in &f.libraries {
                let key = lib_key(lib);
                match by_key.get(&key) {
                    Some(&j) if j != i => {
                        add_edge(me, &bin_ids[j], EdgeKind::Links, 1, Some(lib.clone()))
                    }
                    _ => {
                        let id = format!("lib:{key}");
                        add_node(
                            &mut g,
                            Node {
                                id: id.clone(),
                                kind: NodeKind::Library,
                                label: lib.rsplit(['/', '\\']).next().unwrap_or(lib).to_string(),
                                attrs: vec![("path".into(), lib.clone())],
                            },
                        );
                        add_edge(me, &id, EdgeKind::Links, 1, None);
                    }
                }
            }

            // identifies (shared nodes) and contains (embedded)
            let mut embedded = 0;
            for h in &f.hits {
                if h.kind == IdKind::Embedded {
                    let codesig = h.name.ends_with(ident::IN_CODE_SIGNATURE);
                    if (codesig && !opts.detail) || embedded >= MAX_EMBEDDED_PER_FILE {
                        continue;
                    }
                    embedded += 1;
                    let off = h.offset.unwrap_or(0);
                    let id = format!("emb:{me}@0x{off:x}");
                    let mut attrs = vec![("offset".into(), format!("0x{off:x}"))];
                    if let Some(s) = h.size {
                        attrs.push(("size".into(), s.to_string()));
                    }
                    add_node(
                        &mut g,
                        Node {
                            id: id.clone(),
                            kind: NodeKind::Embedded,
                            label: h.name.clone(),
                            attrs,
                        },
                    );
                    add_edge(me, &id, EdgeKind::Contains, 1, None);
                } else {
                    let id = format!("id:{}:{}", h.kind.label(), h.name);
                    add_node(
                        &mut g,
                        Node {
                            id: id.clone(),
                            kind: NodeKind::Ident,
                            label: h.name.clone(),
                            attrs: vec![("category".into(), h.kind.label().into())],
                        },
                    );
                    add_edge(me, &id, EdgeKind::Identifies, 1, h.version.clone());
                }
            }

            if opts.detail {
                for (name, perms, offset, size) in &f.sections {
                    let id = format!("sec:{me}:{name}");
                    add_node(
                        &mut g,
                        Node {
                            id: id.clone(),
                            kind: NodeKind::Section,
                            label: name.clone(),
                            attrs: vec![
                                ("perms".into(), perms.clone()),
                                ("offset".into(), format!("0x{offset:x}")),
                                ("size".into(), size.to_string()),
                            ],
                        },
                    );
                    add_edge(me, &id, EdgeKind::Contains, 1, None);
                }
            }
        }

        // resolves: imports of one file defined by another.
        let mut exporters: HashMap<&str, Vec<usize>> = HashMap::new();
        for (i, f) in self.files.iter().enumerate() {
            for e in &f.exports {
                let v = exporters.entry(e.as_str()).or_default();
                if v.last() != Some(&i) {
                    v.push(i);
                }
            }
        }
        for (i, f) in self.files.iter().enumerate() {
            // Input files this one links directly (ELF DT_NEEDED and friends).
            let needed: BTreeSet<usize> = f
                .libraries
                .iter()
                .filter_map(|l| by_key.get(&lib_key(l)).copied())
                .filter(|&j| j != i)
                .collect();
            let mut per_target: BTreeMap<usize, Vec<&str>> = BTreeMap::new();
            for (imp, bound) in &f.imports {
                let all = exporters
                    .get(imp.as_str())
                    .map(Vec::as_slice)
                    .unwrap_or(&[]);
                let targets: Vec<usize> = match bound {
                    // Two-level namespace: the binding names the library, so
                    // only that file can satisfy it (or none, if it's not an input).
                    Some(key) => all
                        .iter()
                        .copied()
                        .filter(|&j| lib_key(&self.files[j].name) == *key)
                        .collect(),
                    // By-name binding: prefer what this file links directly, as
                    // the dynamic linker searches its own dependencies first.
                    None => {
                        let direct: Vec<usize> =
                            all.iter().copied().filter(|j| needed.contains(j)).collect();
                        if direct.is_empty() {
                            all.to_vec()
                        } else {
                            direct
                        }
                    }
                };
                for j in targets {
                    if j != i {
                        per_target.entry(j).or_default().push(imp);
                    }
                }
            }
            for (j, names) in per_target {
                let mut sorted = names.clone();
                sorted.sort_unstable();
                sorted.dedup();
                let mut label = sorted
                    .iter()
                    .take(MAX_EDGE_NAMES)
                    .copied()
                    .collect::<Vec<_>>()
                    .join(", ");
                if sorted.len() > MAX_EDGE_NAMES {
                    let _ = write!(label, ", +{}", sorted.len() - MAX_EDGE_NAMES);
                }
                add_edge(
                    &bin_ids[i],
                    &bin_ids[j],
                    EdgeKind::Resolves,
                    sorted.len() as u32,
                    Some(label),
                );
            }
        }

        g.edges = edges
            .into_iter()
            .map(|((source, target, kind), (weight, labels))| Edge {
                source,
                target,
                kind,
                weight,
                label: labels.into_iter().collect::<Vec<_>>().join(" · "),
            })
            .collect();
        g
    }
}

impl Graph {
    /// Count of nodes of `kind`.
    pub fn count(&self, kind: NodeKind) -> usize {
        self.nodes.iter().filter(|n| n.kind == kind).count()
    }

    /// Count of edges of `kind`.
    pub fn edge_count(&self, kind: EdgeKind) -> usize {
        self.edges.iter().filter(|e| e.kind == kind).count()
    }

    pub fn to_json(&self) -> Json {
        let kinds = [
            NodeKind::Binary,
            NodeKind::Library,
            NodeKind::Ident,
            NodeKind::Embedded,
            NodeKind::Section,
            NodeKind::Function,
            NodeKind::Import,
        ];
        let ekinds = [
            EdgeKind::Links,
            EdgeKind::Resolves,
            EdgeKind::Identifies,
            EdgeKind::Contains,
            EdgeKind::Calls,
        ];
        Json::Object(vec![
            ("repx_graph".into(), Json::U64(SCHEMA_VERSION)),
            (
                "stats".into(),
                Json::Object(vec![
                    ("nodes".into(), Json::U64(self.nodes.len() as u64)),
                    ("edges".into(), Json::U64(self.edges.len() as u64)),
                    (
                        "by_kind".into(),
                        Json::Object(
                            kinds
                                .iter()
                                .map(|k| (k.label().to_string(), Json::U64(self.count(*k) as u64)))
                                .collect(),
                        ),
                    ),
                    (
                        "by_edge_kind".into(),
                        Json::Object(
                            ekinds
                                .iter()
                                .map(|k| {
                                    (k.label().to_string(), Json::U64(self.edge_count(*k) as u64))
                                })
                                .collect(),
                        ),
                    ),
                ]),
            ),
            (
                "nodes".into(),
                Json::Array(
                    self.nodes
                        .iter()
                        .map(|n| {
                            Json::Object(vec![
                                ("id".into(), Json::str(n.id.clone())),
                                ("kind".into(), Json::str(n.kind.label())),
                                ("label".into(), Json::str(n.label.clone())),
                                (
                                    "attrs".into(),
                                    Json::Object(
                                        n.attrs
                                            .iter()
                                            .map(|(k, v)| (k.clone(), Json::str(v.clone())))
                                            .collect(),
                                    ),
                                ),
                            ])
                        })
                        .collect(),
                ),
            ),
            (
                "edges".into(),
                Json::Array(
                    self.edges
                        .iter()
                        .map(|e| {
                            Json::Object(vec![
                                ("source".into(), Json::str(e.source.clone())),
                                ("target".into(), Json::str(e.target.clone())),
                                ("kind".into(), Json::str(e.kind.label())),
                                ("weight".into(), Json::U64(e.weight as u64)),
                                ("label".into(), Json::str(e.label.clone())),
                            ])
                        })
                        .collect(),
                ),
            ),
        ])
    }

    /// Graphviz DOT (`dot -Tsvg graph.dot -o graph.svg`).
    pub fn to_dot(&self) -> String {
        let mut out = String::from("digraph repx {\n  graph [rankdir=LR, overlap=false, splines=true];\n  node [fontname=\"monospace\", fontsize=10];\n  edge [fontname=\"monospace\", fontsize=8];\n");
        for n in &self.nodes {
            let shape = match n.kind {
                NodeKind::Binary => "box, style=filled, fillcolor=\"#d8ffe0\"",
                NodeKind::Library => "box",
                NodeKind::Ident => "diamond",
                NodeKind::Embedded => "ellipse",
                NodeKind::Section => "note",
                NodeKind::Function => "ellipse, style=filled, fillcolor=\"#e8f0ff\"",
                NodeKind::Import => "box, style=dashed",
            };
            let _ = writeln!(
                out,
                "  {} [label={}, shape={shape}];",
                dot_str(&n.id),
                dot_str(&n.label)
            );
        }
        for e in &self.edges {
            let style = match e.kind {
                EdgeKind::Links => String::new(),
                EdgeKind::Resolves => format!(
                    ", penwidth={}, color=\"#1a7f37\"",
                    1 + (e.weight.min(64) as f32).log2().ceil() as u32
                ),
                EdgeKind::Identifies => ", style=dashed".into(),
                EdgeKind::Contains => ", style=dotted, arrowhead=none".into(),
                EdgeKind::Calls => String::new(),
            };
            let label = if e.label.is_empty() {
                e.kind.label().to_string()
            } else {
                e.label.clone()
            };
            let _ = writeln!(
                out,
                "  {} -> {} [label={}{style}];",
                dot_str(&e.source),
                dot_str(&e.target),
                dot_str(&label)
            );
        }
        out.push_str("}\n");
        out
    }

    /// GraphML for Gephi, yEd, and Cytoscape.
    pub fn to_graphml(&self) -> String {
        let mut out = String::from(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
             <graphml xmlns=\"http://graphml.graphdrawing.org/xmlns\">\n\
             \x20 <key id=\"label\" for=\"node\" attr.name=\"label\" attr.type=\"string\"/>\n\
             \x20 <key id=\"kind\" for=\"node\" attr.name=\"kind\" attr.type=\"string\"/>\n\
             \x20 <key id=\"rid\" for=\"node\" attr.name=\"repx_id\" attr.type=\"string\"/>\n\
             \x20 <key id=\"ekind\" for=\"edge\" attr.name=\"kind\" attr.type=\"string\"/>\n\
             \x20 <key id=\"weight\" for=\"edge\" attr.name=\"weight\" attr.type=\"int\"/>\n\
             \x20 <key id=\"elabel\" for=\"edge\" attr.name=\"label\" attr.type=\"string\"/>\n\
             \x20 <graph id=\"repx\" edgedefault=\"directed\">\n",
        );
        let ids: HashMap<&str, usize> = self
            .nodes
            .iter()
            .enumerate()
            .map(|(i, n)| (n.id.as_str(), i))
            .collect();
        for (i, n) in self.nodes.iter().enumerate() {
            let _ = writeln!(
                out,
                "    <node id=\"n{i}\"><data key=\"label\">{}</data><data key=\"kind\">{}</data><data key=\"rid\">{}</data></node>",
                xml(&n.label),
                n.kind.label(),
                xml(&n.id)
            );
        }
        for (i, e) in self.edges.iter().enumerate() {
            let (Some(s), Some(t)) = (ids.get(e.source.as_str()), ids.get(e.target.as_str()))
            else {
                continue;
            };
            let _ = writeln!(
                out,
                "    <edge id=\"e{i}\" source=\"n{s}\" target=\"n{t}\"><data key=\"ekind\">{}</data><data key=\"weight\">{}</data><data key=\"elabel\">{}</data></edge>",
                e.kind.label(),
                e.weight,
                xml(&e.label)
            );
        }
        out.push_str("  </graph>\n</graphml>\n");
        out
    }
}

/// A DOT double-quoted string.
fn dot_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' | '\r' => out.push_str("\\n"),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// XML text/attribute escaping; drops characters XML 1.0 cannot carry.
fn xml(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            '\t' | '\n' | '\r' => out.push(c),
            c if (c as u32) < 0x20 || c == '\u{fffe}' || c == '\u{ffff}' => {}
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse::{Perms, Program, Symbol};
    use crate::{Arch, Endianness, WordSize};

    const MAIN: &[u8] = include_bytes!("../tests/fixtures/graph_main_x64.o");
    const LIBA: &[u8] = include_bytes!("../tests/fixtures/graph_liba_x64.o");

    fn edge<'a>(g: &'a Graph, kind: EdgeKind, from: &str, to: &str) -> Option<&'a Edge> {
        g.edges
            .iter()
            .find(|e| e.kind == kind && e.source == from && e.target == to)
    }

    #[test]
    fn real_objects_resolve_across_files() {
        let mut b = GraphBuilder::new();
        b.add("main.o", MAIN);
        b.add("liba.o", LIBA);
        let g = b.build(Options::default());
        let e =
            edge(&g, EdgeKind::Resolves, "bin:main.o", "bin:liba.o").expect("main.o uses liba.o");
        assert_eq!(e.weight, 2, "{e:?}");
        assert_eq!(e.label, "helper_add, helper_scale");
        // Nothing resolves the other way, and printf stays unresolved.
        assert!(edge(&g, EdgeKind::Resolves, "bin:liba.o", "bin:main.o").is_none());
        // Both share one compiler node.
        let cc: Vec<&Edge> = g
            .edges
            .iter()
            .filter(|e| e.kind == EdgeKind::Identifies && e.target.contains("clang"))
            .collect();
        assert_eq!(cc.len(), 2, "{:?}", g.edges);
        assert_eq!(g.count(NodeKind::Ident), 1);
    }

    fn program(libs: &[&str], symbols: Vec<Symbol>) -> Program {
        Program {
            format: Format::Elf,
            arch: Arch::X86_64,
            endianness: Endianness::Little,
            word_size: WordSize::Bits64,
            entry: None,
            image_base: None,
            code_signature: None,
            segments: vec![],
            sections: vec![crate::parse::Section {
                name: ".text".into(),
                addr: 0,
                offset: 0x40,
                size: 0x100,
                kind: "PROGBITS".into(),
                perms: Perms::rwx(true, false, true),
            }],
            symbols,
            libraries: libs.iter().map(|s| s.to_string()).collect(),
            file_base: 0,
            starts: Vec::new(),
            slots: Vec::new(),
            pointers: Vec::new(),
            slot_library: Vec::new(),
            callbacks: Vec::new(),
            notes: vec![],
        }
    }

    fn add_synthetic(b: &mut GraphBuilder, name: &str, p: Program) {
        let ins = Inspection {
            triage: crate::triage(b"\x7fELF"),
            program: Some(p),
        };
        b.add_inspection(name, &ins, &ident::Ident::default());
    }

    #[test]
    fn links_point_at_input_files_when_present() {
        let mut b = GraphBuilder::new();
        add_synthetic(
            &mut b,
            "bin/app",
            program(&["libcore.so.1", "libc.so.6"], vec![]),
        );
        add_synthetic(&mut b, "lib/libcore.so.1", program(&["libc.so.6"], vec![]));
        let g = b.build(Options::default());
        // app → libcore resolved to the input file, by basename.
        let e = edge(&g, EdgeKind::Links, "bin:bin/app", "bin:lib/libcore.so.1")
            .expect("resolved link");
        assert_eq!(e.label, "libcore.so.1");
        // libc is external and shared by both.
        assert_eq!(g.count(NodeKind::Library), 1);
        assert!(edge(&g, EdgeKind::Links, "bin:lib/libcore.so.1", "lib:libc.so.6").is_some());
        assert!(edge(&g, EdgeKind::Links, "bin:bin/app", "lib:libc.so.6").is_some());
        // Binary node labels are basenames; full path kept in attrs.
        let app = g.nodes.iter().find(|n| n.id == "bin:bin/app").unwrap();
        assert_eq!(app.label, "app");
        assert!(app.attrs.contains(&("path".into(), "bin/app".into())));
    }

    #[test]
    fn detail_adds_sections_and_duplicate_names_stay_distinct() {
        let mut b = GraphBuilder::new();
        add_synthetic(&mut b, "x", program(&[], vec![]));
        add_synthetic(&mut b, "x", program(&[], vec![]));
        let plain = b.build(Options::default());
        assert_eq!(plain.count(NodeKind::Binary), 2);
        assert_eq!(plain.count(NodeKind::Section), 0);
        let detail = b.build(Options { detail: true });
        assert_eq!(detail.count(NodeKind::Section), 2);
        assert!(detail.nodes.iter().any(|n| n.id == "bin:x#2"));
    }

    #[test]
    fn resolves_counts_names_and_truncates_label() {
        let imp = |n: &str| Symbol {
            name: n.into(),
            value: 0,
            size: 0,
            kind: SymKind::Other,
            global: true,
            defined: false,
            lib_ordinal: None,
        };
        let exp = |n: &str| Symbol {
            name: n.into(),
            value: 0x10,
            size: 0,
            kind: SymKind::Function,
            global: true,
            defined: true,
            lib_ordinal: None,
        };
        let mut b = GraphBuilder::new();
        add_synthetic(
            &mut b,
            "a",
            program(&[], (0..6).map(|i| imp(&format!("f{i}"))).collect()),
        );
        add_synthetic(
            &mut b,
            "b",
            program(&[], (0..6).map(|i| exp(&format!("f{i}"))).collect()),
        );
        let g = b.build(Options::default());
        let e = edge(&g, EdgeKind::Resolves, "bin:a", "bin:b").unwrap();
        assert_eq!(e.weight, 6);
        assert_eq!(e.label, "f0, f1, f2, f3, +2");
    }

    #[test]
    fn two_level_bindings_beat_name_matches() {
        // Both libs export `shared`; the importer's binding says libB.
        let sym = |n: &str, defined: bool, ord: Option<u8>| Symbol {
            name: n.into(),
            value: 0,
            size: 0,
            kind: if defined {
                SymKind::Function
            } else {
                SymKind::Other
            },
            global: true,
            defined,
            lib_ordinal: ord,
        };
        let mut b = GraphBuilder::new();
        add_synthetic(
            &mut b,
            "app",
            program(
                &["/usr/lib/libA.dylib", "@rpath/libB.dylib"],
                vec![sym("shared", false, Some(2)), sym("loose", false, None)],
            ),
        );
        add_synthetic(
            &mut b,
            "libA.dylib",
            program(
                &[],
                vec![sym("shared", true, None), sym("loose", true, None)],
            ),
        );
        add_synthetic(
            &mut b,
            "libB.dylib",
            program(&[], vec![sym("shared", true, None)]),
        );
        let g = b.build(Options::default());
        let to_b =
            edge(&g, EdgeKind::Resolves, "bin:app", "bin:libB.dylib").expect("bound to libB");
        assert_eq!(to_b.label, "shared");
        // libA only gets the by-name import nobody else exports.
        assert_eq!(
            edge(&g, EdgeKind::Resolves, "bin:app", "bin:libA.dylib")
                .unwrap()
                .label,
            "loose"
        );
    }

    #[test]
    fn by_name_prefers_direct_dependencies() {
        let sym = |n: &str, defined: bool| Symbol {
            name: n.into(),
            value: 0,
            size: 0,
            kind: SymKind::Function,
            global: true,
            defined,
            lib_ordinal: None,
        };
        let mut b = GraphBuilder::new();
        add_synthetic(
            &mut b,
            "app",
            program(&["libnear.so"], vec![sym("dup", false)]),
        );
        add_synthetic(&mut b, "libnear.so", program(&[], vec![sym("dup", true)]));
        add_synthetic(&mut b, "libfar.so", program(&[], vec![sym("dup", true)]));
        let g = b.build(Options::default());
        assert!(edge(&g, EdgeKind::Resolves, "bin:app", "bin:libnear.so").is_some());
        assert!(
            edge(&g, EdgeKind::Resolves, "bin:app", "bin:libfar.so").is_none(),
            "{:?}",
            g.edges
        );
    }

    #[test]
    fn exports_are_well_formed_and_escaped() {
        let mut b = GraphBuilder::new();
        let hostile = "evil\"<&>'\u{1}\nname";
        add_synthetic(&mut b, hostile, program(&["lib\"x.so"], vec![]));
        let g = b.build(Options::default());

        let json = g.to_json().to_string();
        let back = Json::parse(&json).expect("valid JSON");
        assert_eq!(back.get("repx_graph").and_then(Json::as_u64), Some(1));
        assert_eq!(
            back.get("nodes")
                .and_then(Json::as_array)
                .map(<[Json]>::len),
            Some(2)
        );

        let dot = g.to_dot();
        assert!(dot.starts_with("digraph repx {") && dot.trim_end().ends_with('}'));
        assert!(dot.contains(r#"evil\"<&>'\nname"#), "{dot}");
        assert!(!dot.contains('\u{1}'));

        let gml = g.to_graphml();
        assert!(gml.contains("evil&quot;&lt;&amp;&gt;&apos;\nname"), "{gml}");
        assert!(!gml.contains('\u{1}'));
        assert!(
            gml.contains("<edge id=\"e0\" source=\"n0\" target=\"n1\">"),
            "{gml}"
        );
        assert!(gml.trim_end().ends_with("</graphml>"));
    }

    #[test]
    fn empty_builder_builds_empty_graph() {
        let g = GraphBuilder::new().build(Options::default());
        assert!(g.nodes.is_empty() && g.edges.is_empty());
        assert!(g.to_dot().contains("digraph"));
    }
}
