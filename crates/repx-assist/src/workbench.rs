//! One open file, driven by JSON requests.
//!
//! This is the whole backend of the graphical interface. `repx gui` puts it
//! behind a loopback HTTP endpoint and the WebAssembly build calls it directly
//! in the page, so both run the same code. [`Workbench::call`] takes
//! `{"do": "...", ...}` and returns a result object or `{"error": "..."}`.
//!
//! Patches are byte edits on an in-memory copy. They can be undone one by one,
//! and only [`Workbench::export`] produces a patched file, as new bytes; the
//! original is never written.

use crate::project::Project;
use repx_core::analysis::{Analysis, Function, RefKind};
use repx_core::disasm::{Flow, Insn, Operand};
use repx_core::image::Image;
use repx_core::ir::EdgeKind;
use repx_core::{decompile, Arch, Format, Json};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;

mod edit;
mod more;
mod shown;
mod views;
// formats: the File structure panel's request.
mod structure;
// Phase 4: the analyzers.
mod analyzers;
// Phase 5: other tools' files, written and read.
mod interop;
// Phase 5: the calculator, checksums, entropy, snapshots and comparing.
mod tools;
// Phase 6: Ghidra's language specifications.
mod language;
// Phase 6: emulating a function on any CPU through p-code.
mod pemu;
// Phase 6: p-code.
mod pcode;
// Phase 6: the whole program as one listing.
mod program;
// Phase 6: Ghidra's Select menu and its next and previous arrows.
mod select;
// Phase 6: one place in full, as Ghidra's Instruction Info window has it.
mod about;
// Phase 6: every table of the workspace, and what each holds.
mod sheets;
mod table;

/// One byte edit, in application order.
#[derive(Clone, Debug, PartialEq)]
pub struct Patch {
    pub addr: u64,
    pub old: Vec<u8>,
    pub new: Vec<u8>,
}

pub struct Workbench {
    title: String,
    /// The file with patches applied.
    file: Vec<u8>,
    hash: u64,
    a: Analysis,
    pub project: Project,
    patches: Vec<Patch>,
    slices: usize,
    /// Where the file is on disk, if the host read it from there. Only the
    /// host sets this, so a request can't name a program to run.
    path: Option<String>,
    /// The program being debugged. Never locked by two: the lock lets tables
    /// be worked out on several threads, which leave the session alone.
    debug: Mutex<Option<repx_debug::Session>>,
    /// Earlier states of the project, for undo, and undone ones, for redo.
    past: Vec<Project>,
    future: Vec<Project>,
    /// The project changed since [`take_edited`](Self::take_edited).
    edited: bool,
    /// Function starts the file itself records.
    seeds: Vec<u64>,
    /// Signature files applied this session: library, and what each named.
    sigs_applied: Vec<(String, Vec<(u64, String)>)>,
    /// The whole program's listing, until something changes, and how it is
    /// folded: functions closed (or, with `fold_all`, open) and data opened.
    listing: Option<std::sync::Arc<program::Program>>,
    folds: BTreeSet<u64>,
    fold_all: bool,
    opened: BTreeSet<u64>,
    /// Rows of tables, and the orders they were put in, by what was asked for;
    /// kept as long as the listing.
    tables: Vec<(String, std::sync::Arc<Vec<sheets::Row>>)>,
    orders: Vec<(String, std::sync::Arc<Vec<u32>>)>,
}

/// Requests that change nothing the whole program's listing shows, unless
/// they say they edited something. Any other request drops the listing, and
/// its reply says so with `redraw`.
const READS: &[&str] = &[
    "info",
    "list",
    "function",
    "locate",
    "hex",
    "map",
    "peek",
    "xrefs",
    "calls",
    "search",
    "history",
    "xrefs-from",
    "info-file",
    "types",
    "describe",
    "type-info",
    "findings",
    "export",
    "calc",
    "checksum",
    "entropy-map",
    "convert",
    "xor-search",
    "signatures",
    "project",
    "patches",
    "structure",
    "relocations",
    "classes",
    "exceptions",
    "constants",
    "panics",
    "hidden",
    "languages",
    "language",
    "emulate-function",
    "pcode",
    "debug",
    "diff",
    "data",
    "frame",
    "problems",
    "tree",
    "symbol-tree",
    "graph",
    "next",
    "file-offset",
    "field-refs",
    // The listing's own; `fold` renews it itself.
    "rows",
    "row-at",
    "rows-of",
    "fold",
    "overview",
    "select",
    "seek",
    "about",
    "tables",
    "table",
    "table-text",
    "table-ranges",
    "table-values",
];

/// What a module of its own answers: `None` for a request it doesn't know.
type Part = fn(&mut Workbench, &str, &Json) -> Option<Reply>;

/// The modules that answer requests of their own, each with those of its
/// requests that, like [`READS`], change nothing the listing shows.
const PARTS: &[(&[&str], Part)] = &[];

/// Whether a request leaves the listing as it is.
fn reads(what: &str) -> bool {
    READS.contains(&what) || PARTS.iter().any(|(r, _)| r.contains(&what))
}

pub use table::tables;

type Reply = Result<Json, String>;

fn obj(fields: Vec<(&str, Json)>) -> Json {
    Json::Object(
        fields
            .into_iter()
            .map(|(k, v)| (k.to_string(), v))
            .collect(),
    )
}

fn hex(v: u64) -> Json {
    Json::str(format!("0x{v:x}"))
}

fn num(v: usize) -> Json {
    Json::U64(v as u64)
}

/// `"0x1234"` or a plain number.
fn addr(j: &Json, key: &str) -> Result<u64, String> {
    let v = j.get(key).ok_or_else(|| format!("{key} is missing"))?;
    match v {
        Json::U64(n) => Ok(*n),
        v => v
            .as_str()
            .and_then(|s| u64::from_str_radix(s.strip_prefix("0x").unwrap_or(s), 16).ok())
            .ok_or_else(|| format!("{key} is not an address")),
    }
}

fn text<'j>(j: &'j Json, key: &str) -> &'j str {
    j.get(key).and_then(Json::as_str).unwrap_or("")
}

fn bytes_hex(b: &[u8]) -> String {
    b.iter().map(|b| format!("{b:02x}")).collect()
}

fn parse_hex(s: &str) -> Option<Vec<u8>> {
    let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    if s.is_empty() || s.len() % 2 != 0 || !s.is_ascii() {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

impl Workbench {
    /// Open a file. `slice` picks an architecture of a universal Mach-O.
    pub fn open(title: &str, bytes: &[u8], slice: Option<usize>) -> Result<Workbench, String> {
        let t = repx_core::triage(bytes);
        let format = t.detection.format;
        let program = match slice {
            Some(n) if format == Format::MachOFat => {
                repx_core::parse::macho::parse_fat_slice(bytes, n)
            }
            _ => repx_core::parse::parse(bytes),
        };
        let image = program
            .and_then(|p| Image::from_program(bytes, p))
            .ok_or_else(|| format!("{format} has no native code to analyze"))?;
        Self::with_image(
            title,
            bytes,
            t.content_hash,
            image,
            t.detection.slices.len(),
        )
    }

    /// Open headerless code at an address.
    pub fn open_raw(title: &str, bytes: &[u8], arch: Arch, base: u64) -> Result<Workbench, String> {
        let hash = repx_core::triage(bytes).content_hash;
        Self::with_image(title, bytes, hash, Image::raw(bytes, arch, base), 0)
    }

    fn with_image(
        title: &str,
        bytes: &[u8],
        hash: u64,
        image: Image,
        slices: usize,
    ) -> Result<Workbench, String> {
        if !repx_core::disasm::supported(image.arch()) {
            return Err(format!("no decoder for {} yet", image.arch()));
        }
        let seeds = image.seeds.clone();
        let mut a = Analysis::run(image);
        // Type libraries apply from the start, as IDA's do.
        Project::default().apply(&mut a);
        Ok(Workbench {
            seeds,
            title: title.into(),
            file: bytes.to_vec(),
            hash,
            a,
            project: Project::default(),
            patches: vec![],
            slices,
            path: None,
            debug: Mutex::default(),
            past: Vec::new(),
            future: Vec::new(),
            edited: false,
            sigs_applied: Vec::new(),
            listing: None,
            folds: BTreeSet::new(),
            fold_all: false,
            opened: BTreeSet::new(),
            tables: Vec::new(),
            orders: Vec::new(),
        })
    }

    /// Use saved names, comments and types.
    pub fn attach(&mut self, project: Project) {
        self.forget();
        self.project = project;
        self.past.clear();
        self.future.clear();
        if !self.project.shapes_differ(&Project::default()) {
            self.project.apply(&mut self.a);
        } else {
            self.reanalyze(self.a.image.clone());
        }
    }

    /// Drop what was worked out for the listing and the tables.
    fn forget(&mut self) {
        self.listing = None;
        self.tables.clear();
        self.orders.clear();
    }

    /// Whether the project changed since this was last asked: the host saves
    /// it then.
    pub fn take_edited(&mut self) -> bool {
        std::mem::take(&mut self.edited)
    }

    /// Allow [`launch`](Self::debug) to run the file from this path.
    pub fn located(&mut self, path: &str) {
        self.path = Some(path.into());
    }

    pub fn hash(&self) -> u64 {
        self.hash
    }

    /// The file with every patch applied.
    pub fn export(&self) -> &[u8] {
        &self.file
    }

    pub fn call(&mut self, r: &Json) -> Json {
        let was = self.edited;
        self.edited = false;
        let result = match text(r, "do") {
            "info" => Ok(self.info()),
            "list" => self.list(r),
            "function" => self.function(r),
            "locate" => self.locate(r),
            "hex" => self.hex(r),
            "map" => Ok(self.map(r)),
            "peek" => self.peek(r),
            "xrefs" => self.xrefs(r),
            "calls" => self.calls(r),
            "search" => self.search(r),
            "rename" => self.rename(r),
            "comment" => self.comment(r),
            "bookmark" => self.bookmark(r),
            "make-function" => self.make_function(r),
            "edit-undo" => self.history(false),
            "edit-redo" => self.history(true),
            "history" => Ok(self.history_list()),
            "xrefs-from" => self.xrefs_from(r),
            "info-file" => Ok(self.file_info()),
            "types" => Ok(self.types()),
            "declare" => self.declare(r),
            "undeclare" => self.undeclare(r),
            "describe" => self.describe(r),
            "signature" => self.signature(r),
            "local" => self.local(r),
            "data" => self.data(r),
            "operand" => self.operand(r),
            "make-string" => self.make_string(r),
            "type-info" => self.type_info(r),
            "type-edit" => self.type_edit(r),
            "findings" => Ok(self.findings()),
            "export" => self.export_text(r),
            "import-names" => self.import_names(r),
            "import-script" => self.import_script(r),
            "load-pdb" => self.load_pdb(r),
            "calc" => self.calc(r),
            "checksum" => self.checksum(r),
            "entropy-map" => self.entropy_map(r),
            "snapshot" => self.snapshot(r),
            "diff" => self.compare(r),
            "diff-apply" => self.compare_apply(r),
            "apply-sigs" => self.apply_sigs(r),
            "convert" => self.convert(r),
            "xor-search" => self.xor_search(r),
            "signatures" => Ok(self.signatures_applied()),
            "project" => Ok(self.project.to_json()),
            "patch" => self.patch(r),
            "undo" => self.undo(),
            "patches" => Ok(self.patch_list()),
            "debug" => self.debug(r),
            "structure" => self.structure(r),
            "relocations" => self.relocations(r),
            "names" => self.names_style(r),
            "classes" => self.classes(r),
            "exceptions" => self.exceptions(r),
            "constants" => self.constants(),
            "panics" => self.panics(r),
            "hidden" => self.hidden(),
            "languages" => self.languages(),
            "language" => self.language(r),
            "emulate-function" => self.emulate_function(r),
            "pcode" => self.pcode(r),
            "rows" => self.rows(r),
            "row-at" => self.row_at(r),
            "rows-of" => self.rows_of(r),
            "fold" => self.fold(r),
            "overview" => self.overview(r),
            "select" => self.select(r),
            "seek" => self.seek(r),
            "about" => self.about(r),
            "tables" => Ok(tables()),
            "table" => self.table(r),
            "table-text" => self.table_text(r),
            "table-ranges" => self.table_ranges(r),
            "table-values" => self.table_values(r),
            "table-edit" => self.table_edit(r),
            "" => Err("the request has no \"do\"".into()),
            other => self
                .more_call(other, r)
                .or_else(|| PARTS.iter().find_map(|(_, call)| call(self, other, r)))
                .unwrap_or_else(|| Err(format!("unknown request {other:?}"))),
        };
        let edited = self.edited;
        self.edited |= was;
        let redraw = edited || !reads(text(r, "do"));
        if redraw {
            self.forget();
        }
        match result {
            Ok(Json::Object(mut v)) => {
                if edited {
                    v.push(("edited".into(), Json::Bool(true)));
                    v.push(("undo".into(), num(self.past.len())));
                    v.push(("redo".into(), num(self.future.len())));
                }
                if redraw {
                    v.push(("redraw".into(), Json::Bool(true)));
                }
                Json::Object(v)
            }
            Ok(j) => j,
            Err(e) => obj(vec![("error", Json::str(e))]),
        }
    }

    /// [`call`](Self::call) on text.
    pub fn call_text(&mut self, request: &str) -> String {
        match Json::parse(request) {
            Ok(r) => self.call(&r),
            Err(e) => obj(vec![("error", Json::str(format!("not JSON: {e}")))]),
        }
        .to_string()
    }

    fn name(&self, a: u64) -> String {
        self.a
            .name_of(a)
            .map_or_else(|| format!("0x{a:x}"), str::to_string)
    }

    fn info(&self) -> Json {
        // Start at the entry point, else main, else the first real function.
        let im = &self.a.image;
        let start = im
            .entry
            .filter(|e| self.a.functions.contains_key(e))
            .or_else(|| self.a.find("main").map(|f| f.addr))
            .or_else(|| {
                let real = self.a.functions.values().find(|f| f.thunk.is_none());
                real.map(|f| f.addr)
            });
        obj(vec![
            ("title", Json::str(self.title.clone())),
            ("format", Json::str(im.program.format.to_string())),
            ("arch", Json::str(im.arch().to_string())),
            ("slices", num(self.slices)),
            ("size", num(self.file.len())),
            ("hash", Json::str(format!("0x{:016x}", self.hash))),
            ("entry", im.entry.map_or(Json::Null, hex)),
            ("start", start.map_or(Json::Null, hex)),
            ("functions", num(self.a.functions.len())),
            (
                "named",
                num(self.a.functions.values().filter(|f| f.named).count()),
            ),
            (
                "imports",
                num(im.imports.values().collect::<BTreeSet<_>>().len()),
            ),
            // Every cross-reference found, for the workspace's telemetry.
            ("xrefs", num(self.a.xrefs.values().map(Vec::len).sum())),
            (
                "libraries",
                Json::Array(
                    im.program
                        .libraries
                        .iter()
                        .map(|l| Json::str(l.clone()))
                        .collect(),
                ),
            ),
            (
                "regions",
                Json::Array(
                    im.regions
                        .iter()
                        .map(|r| {
                            obj(vec![
                                ("name", Json::str(r.name.clone())),
                                ("addr", hex(r.va)),
                                ("size", Json::U64(r.size)),
                                ("perms", Json::str(r.perms.to_string())),
                                ("code", Json::Bool(r.code)),
                            ])
                        })
                        .collect(),
                ),
            ),
            (
                "notes",
                Json::Array(
                    im.program
                        .notes
                        .iter()
                        .map(|n| Json::str(n.clone()))
                        .collect(),
                ),
            ),
            ("patches", num(self.patches.len())),
            ("launchable", Json::Bool(self.launchable())),
        ])
    }

    /// Whether this computer could run the file itself.
    fn launchable(&self) -> bool {
        let native = match self.a.image.program.format {
            Format::MachO | Format::MachOFat => cfg!(target_os = "macos"),
            Format::Elf => cfg!(target_os = "linux"),
            Format::Pe => cfg!(all(windows, target_arch = "x86_64")),
            _ => false,
        };
        native && self.path.is_some() && self.a.image.entry.is_some()
    }

    /// Debugging: `act` is `emulate` (with `addr` and `args`), `launch`,
    /// `connect` (with `to`), `attach` (with `pid`, on Windows), `stop`, or
    /// anything a session understands.
    fn debug(&mut self, r: &Json) -> Reply {
        let args = || -> Result<Vec<u64>, String> {
            let list = r.get("args").and_then(Json::as_array).unwrap_or(&[]);
            list.iter()
                .map(|v| match v {
                    Json::U64(n) => Ok(*n),
                    v => v
                        .as_str()
                        .and_then(repx_debug::session::parse_number)
                        .ok_or_else(|| format!("{v} is not a number")),
                })
                .collect()
        };
        let mut s = match text(r, "act") {
            "emulate" => {
                let at = addr(r, "addr")?;
                if !self.a.image.is_code(at) {
                    return Err(format!("there is no code at 0x{at:x}"));
                }
                repx_debug::Session::emulate(&self.a, at, &args()?)
            }
            #[cfg(not(target_family = "wasm"))]
            "launch" => {
                if !self.launchable() {
                    return Err("this file can't be run here; emulate a function, or connect to a debug server".into());
                }
                let words: Vec<String> = text(r, "line")
                    .split_whitespace()
                    .map(str::to_string)
                    .collect();
                // NAME=VALUE pairs, one per line or space.
                let env: Vec<(String, String)> = text(r, "env")
                    .split_whitespace()
                    .filter_map(|kv| kv.split_once('='))
                    .map(|(k, v)| (k.to_string(), v.to_string()))
                    .collect();
                let entry = !matches!(r.get("entry"), Some(Json::Bool(false)));
                self.debug = Mutex::default(); // ends an earlier process first
                let path = self.path.clone().unwrap_or_default();
                repx_debug::Session::launch_with(&self.a, &path, &words, &env, entry)?
            }
            #[cfg(not(target_family = "wasm"))]
            "attach" => {
                // Windows' own interface there, a debug server elsewhere; a
                // process id is decimal, as Task Manager and ps show it.
                let pid = r
                    .get("pid")
                    .and_then(|p| p.as_u64().or_else(|| p.as_str()?.trim().parse().ok()))
                    .ok_or("pid is missing")?;
                self.debug = Mutex::default();
                repx_debug::Session::attach(&self.a, pid as u32)?
            }
            #[cfg(not(target_family = "wasm"))]
            "processes" => return Ok(self.processes()),
            #[cfg(not(target_family = "wasm"))]
            "connect" => {
                self.debug = Mutex::default();
                repx_debug::Session::connect(&self.a, text(r, "to").trim())?
            }
            "stop" => {
                self.debug = Mutex::default();
                return Ok(obj(vec![("mode", Json::Null)]));
            }
            act => {
                let session = self.debug.get_mut();
                return match session.unwrap_or_else(|e| e.into_inner()) {
                    Some(s) => s.request(&self.a, r),
                    None if act == "state" => Ok(obj(vec![("mode", Json::Null)])),
                    None => Err("nothing is being debugged".into()),
                };
            }
        };
        for b in r.get("breakpoints").and_then(Json::as_array).unwrap_or(&[]) {
            if let Some(b) = b.as_str().and_then(repx_debug::session::parse_number) {
                if !s.points().iter().any(|p| p.kind.code() && p.at == b) {
                    s.toggle_breakpoint(b)?;
                }
            }
        }
        // Breakpoints made before starting, with their conditions and logs.
        for p in r.get("points").and_then(Json::as_array).unwrap_or(&[]) {
            if let Json::Object(fields) = p {
                let mut ask = fields.clone();
                ask.retain(|(k, _)| k != "act" && k != "hits");
                ask.push(("act".into(), Json::str("point")));
                s.request(&self.a, &Json::Object(ask))?;
            }
        }
        let state = s.state(&self.a);
        self.debug = Mutex::new(Some(s));
        Ok(state)
    }

    /// Processes on this computer to attach to: the open program's first.
    #[cfg(not(target_family = "wasm"))]
    fn processes(&self) -> Json {
        let me = repx_debug::system::me();
        let path = self
            .path
            .as_deref()
            .and_then(|p| std::fs::canonicalize(p).ok());
        let mut rows: Vec<(bool, Json)> = repx_debug::system::processes()
            .into_iter()
            .filter(|p| p.pid as u64 != u64::from(std::process::id()))
            .map(|p| {
                let same = path
                    .as_deref()
                    .is_some_and(|x| std::path::Path::new(&p.path) == x);
                let row = obj(vec![
                    ("pid", Json::U64(p.pid as u64)),
                    ("name", Json::str(p.name)),
                    ("path", Json::str(p.path)),
                    ("parent", Json::U64(p.parent as u64)),
                    ("mine", Json::Bool(p.uid == me)),
                    ("same", Json::Bool(same)),
                ]);
                (same, row)
            })
            .collect();
        rows.sort_by_key(|r| !r.0);
        obj(vec![(
            "rows",
            Json::Array(rows.into_iter().map(|r| r.1).collect()),
        )])
    }

    /// `{"do":"list","what":"functions|strings|imports","filter":"…"}`.
    fn list(&self, r: &Json) -> Reply {
        let want = text(r, "filter").to_lowercase();
        let keep = |s: &str| want.is_empty() || s.to_lowercase().contains(&want);
        let limit = r.get("limit").and_then(Json::as_u64).unwrap_or(20_000) as usize;
        let refs = |x: u64| num(self.a.xrefs_to(x).len());
        let rows: Vec<Json> = match text(r, "what") {
            "functions" => {
                let cols: Vec<&str> = r
                    .get("columns")
                    .and_then(Json::as_array)
                    .unwrap_or(&[])
                    .iter()
                    .filter_map(Json::as_str)
                    .collect();
                let tags = |f: &Function| {
                    self.project
                        .tags
                        .get(&f.addr)
                        .map(|t| t.iter().cloned().collect::<Vec<_>>().join(", "))
                };
                self.a
                    .functions
                    .values()
                    .filter(|f| keep(&f.name) || tags(f).is_some_and(|t| keep(&t)))
                    .enumerate()
                    .map(|(n, f)| {
                        let mut v = vec![
                            ("addr", hex(f.addr)),
                            ("name", Json::str(f.name.clone())),
                            ("size", Json::U64(f.size())),
                            ("blocks", num(f.blocks.len())),
                            ("refs", refs(f.addr)),
                            ("named", Json::Bool(f.named)),
                            ("thunk", Json::Bool(f.thunk.is_some())),
                        ];
                        // As the file spells it, when it shows demangled.
                        if let Some(m) = self.a.image.mangled.get(&f.addr) {
                            v.push(("mangled", Json::str(m.clone())));
                        }
                        if let Some(c) = self.project.fcolors.get(&f.addr) {
                            v.push(("color", Json::str(c.clone())));
                        }
                        if let Some(t) = tags(f) {
                            v.push(("tags", Json::str(t)));
                        }
                        v.extend(self.function_columns(f, &cols, n));
                        obj(v)
                    })
                    .collect()
            }
            "strings"
                if r.get("min").is_some() || r.get("all").is_some() || r.get("wide").is_some() =>
            {
                self.strings_list(r, &keep)
            }
            "strings" => {
                let mut v: Vec<(u64, String)> = self
                    .a
                    .xrefs
                    .keys()
                    .filter(|x| !self.a.image.is_code(**x))
                    .filter_map(|&x| Some((x, self.a.image.string(x)?)))
                    .filter(|s| s.1.chars().count() >= 3 && keep(&s.1))
                    .collect();
                v.sort_unstable();
                v.into_iter()
                    .map(|(x, s)| {
                        obj(vec![
                            ("addr", hex(x)),
                            ("name", Json::str(s)),
                            ("refs", refs(x)),
                        ])
                    })
                    .collect()
            }
            "imports" => {
                let mut v: BTreeMap<&String, u64> = BTreeMap::new();
                for (&x, n) in self.a.image.imports.iter().filter(|(_, n)| keep(n)) {
                    let e = v.entry(n).or_insert(x);
                    if (self.a.xrefs_to(x).len(), x) > (self.a.xrefs_to(*e).len(), *e) {
                        *e = x;
                    }
                }
                v.into_iter()
                    .map(|(n, x)| {
                        obj(vec![
                            ("addr", hex(x)),
                            ("name", Json::str(n.clone())),
                            ("refs", refs(x)),
                        ])
                    })
                    .collect()
            }
            w => self
                .more_list(w, &keep)
                .ok_or_else(|| format!("can't list {w:?}"))?,
        };
        let total = rows.len();
        Ok(obj(vec![
            ("rows", Json::Array(rows.into_iter().take(limit).collect())),
            ("total", num(total)),
        ]))
    }

    /// Everything the code views need for the function containing an address.
    fn function(&mut self, r: &Json) -> Reply {
        let at = addr(r, "addr")?;
        if self.owner(at).is_none() && !self.a.functions.contains_key(&at) {
            if let Some(j) = self.loose_function(at, r) {
                return Ok(j);
            }
        }
        let f = self
            .a
            .functions
            .get(&at)
            .or_else(|| self.owner(at))
            .ok_or_else(|| format!("no function contains 0x{at:x}"))?;
        let f_addr = f.addr;
        let Some(f) = self.a.functions.get(&f_addr) else {
            return Err("gone".into());
        };
        let d = decompile::decompile(&self.a, f);
        let cx = self.shown(f, r);
        let blocks = f
            .blocks
            .iter()
            .map(|b| {
                let succ = b
                    .succ
                    .iter()
                    .map(|(t, k)| {
                        let k = match k {
                            EdgeKind::BranchTaken => "true",
                            EdgeKind::BranchNotTaken => "false",
                            EdgeKind::Fallthrough => "next",
                            _ => "jump",
                        };
                        Json::Array(vec![hex(*t), Json::str(k)])
                    })
                    .collect();
                obj(vec![
                    ("a", hex(b.start)),
                    (
                        "insns",
                        Json::Array(
                            self.a
                                .insns(b)
                                .iter()
                                .map(|i| self.insn(f, i, &cx))
                                .collect(),
                        ),
                    ),
                    ("succ", Json::Array(succ)),
                ])
            })
            .collect();
        let calls: Vec<(u64, u64)> = f
            .refs
            .iter()
            .filter(|r| matches!(r.kind, RefKind::Call | RefKind::TailCall))
            .map(|r| (r.from, r.to))
            .collect();
        let pseudo = self
            .pseudo_lines(f, &d)
            .iter()
            .map(|l| {
                let mut v = vec![
                    ("i", num(l.indent as usize)),
                    ("t", Json::str(l.text.clone())),
                ];
                if let Some(a) = l.addr {
                    v.push(("a", hex(a)));
                    if let Some(c) = calls.iter().find(|c| c.0 == a) {
                        v.push(("g", hex(c.1)));
                    }
                }
                obj(v)
            })
            .collect();
        // Names in this function's text that can be followed.
        let names: BTreeMap<String, Json> = f
            .refs
            .iter()
            .filter_map(|r| Some((self.a.name_of(r.to)?.to_string(), hex(r.to))))
            .collect();
        // The calling convention, where the code says (32-bit x86).
        let conv = repx_core::conv::detect(&self.a, f).map_or(Json::Null, |c| {
            let mut t = c.name.to_string();
            match (c.regs.is_empty(), c.stack) {
                (false, Some(n)) => t.push_str(&format!(
                    ": {} in registers, {n} on the stack",
                    c.regs.join(" and ")
                )),
                (true, Some(n)) => {
                    t.push_str(&format!(": {n} on the stack, popped by the function"))
                }
                _ => {}
            }
            Json::str(t)
        });
        let mut j = obj(vec![
            ("addr", hex(f.addr)),
            ("name", Json::str(f.name.clone())),
            ("named", Json::Bool(f.named)),
            ("conv", conv),
            ("source", self.panic_source(f.addr)),
            ("size", Json::U64(f.size())),
            ("complexity", Json::U64(f.complexity().max(0) as u64)),
            ("refs", num(self.a.xrefs_to(f.addr).len())),
            ("noreturn", Json::Bool(f.noreturn)),
            ("blocks", Json::Array(blocks)),
            ("pseudo", Json::Array(pseudo)),
            ("names", Json::Object(names.into_iter().collect())),
            (
                "notes",
                Json::Array(d.notes.iter().map(|n| Json::str(n.clone())).collect()),
            ),
            (
                "vars",
                Json::Array(
                    d.vars
                        .iter()
                        .map(|v| {
                            obj(vec![
                                ("key", Json::str(v.key.clone())),
                                ("name", Json::str(v.name.clone())),
                                ("type", Json::str(v.ty.clone())),
                                ("param", Json::Bool(v.param)),
                            ])
                        })
                        .collect(),
                ),
            ),
            (
                "sig",
                self.project
                    .signatures
                    .get(&f_addr)
                    .map_or(Json::Null, |s| Json::str(s.clone())),
            ),
            (
                "marks",
                Json::Object(
                    self.project
                        .bookmarks
                        .range(f.addr..f.addr + f.size().max(1))
                        .map(|(a, t)| (format!("0x{a:x}"), Json::str(t.clone())))
                        .collect(),
                ),
            ),
        ]);
        if let Json::Object(v) = &mut j {
            v.extend(
                self.function_extra(f)
                    .into_iter()
                    .map(|(k, x)| (k.to_string(), x)),
            );
        }
        Ok(j)
    }

    /// What is at an address or name: where a "go to" should lead.
    fn locate(&self, r: &Json) -> Reply {
        let q = text(r, "q").trim();
        let by_name = self
            .a
            .functions
            .values()
            .find(|f| f.name == q)
            .map(|f| f.addr)
            // A name as the file spells it, while it shows demangled.
            .or_else(|| {
                self.a
                    .image
                    .mangled
                    .iter()
                    .chain(self.a.image.mangled_imports.iter())
                    .find(|(_, m)| m.as_str() == q)
                    .map(|(a, _)| *a)
            })
            .or_else(|| {
                self.a
                    .image
                    .names
                    .iter()
                    .chain(
                        &self
                            .a
                            .image
                            .imports
                            .iter()
                            .map(|(a, n)| (*a, n.clone()))
                            .collect::<BTreeMap<_, _>>(),
                    )
                    .find(|(_, n)| *n == q)
                    .map(|x| *x.0)
            });
        // What the listing and the pseudo-C call a place without a name.
        let spelled = ["sub_", "loc_", "g_", "0x"]
            .iter()
            .find_map(|p| q.strip_prefix(p))
            .unwrap_or(q);
        let at = by_name
            .or_else(|| u64::from_str_radix(spelled, 16).ok())
            .ok_or_else(|| format!("nothing is called {q:?}"))?;
        let kind = if self.a.image.imports.contains_key(&at) && !self.a.functions.contains_key(&at)
        {
            "import"
        } else if self.a.functions.contains_key(&at)
            || self.owner(at).is_some()
            || self.loose_function(at, &Json::Null).is_some()
        {
            "code"
        } else if self.a.image.region(at).is_some() {
            "data"
        } else {
            return Err(format!("nothing is mapped at 0x{at:x}"));
        };
        Ok(obj(vec![
            ("addr", hex(at)),
            ("kind", Json::str(kind)),
            ("name", Json::str(self.name(at))),
        ]))
    }

    fn hex(&self, r: &Json) -> Reply {
        let at = addr(r, "addr")?;
        let len = r
            .get("len")
            .and_then(Json::as_u64)
            .unwrap_or(1024)
            .min(65_536) as usize;
        let g = self
            .a
            .image
            .region(at)
            .ok_or_else(|| format!("nothing is mapped at 0x{at:x}"))?;
        let b = self.a.image.bytes(at);
        Ok(obj(vec![
            ("addr", hex(at)),
            ("bytes", Json::str(bytes_hex(&b[..len.min(b.len())]))),
            ("region", Json::str(g.name.clone())),
            ("start", hex(g.va)),
            ("end", hex(g.va + g.size)),
            ("writable", Json::Bool(g.perms.w)),
            ("items", self.typed_in(at, len as u64)),
        ]))
    }

    /// Typed data overlapping `[at, at + len)`, for the bytes view to mark.
    fn typed_in(&self, at: u64, len: u64) -> Json {
        let lib = &self.a.types.lib;
        Json::Array(
            self.a
                .types
                .data
                .iter()
                .filter_map(|(&a, ty)| {
                    let size = lib.size_of(ty)?.max(1);
                    (a < at.saturating_add(len) && a.saturating_add(size) > at).then(|| {
                        obj(vec![
                            ("addr", hex(a)),
                            ("size", Json::U64(size)),
                            ("decl", Json::str(lib.declarator(ty, &self.name(a)))),
                        ])
                    })
                })
                .collect(),
        )
    }

    /// What is at an address, short enough for a hover card.
    fn peek(&mut self, r: &Json) -> Reply {
        let at = addr(r, "addr")?;
        let mut v = vec![("addr", hex(at)), ("name", Json::str(self.name(at)))];
        if let Some(f) = self.a.functions.get(&at).cloned() {
            let refs = self.a.xrefs_to(at).len();
            v.push(("kind", Json::str("function")));
            v.push(("refs", num(refs)));
            v.push(("size", Json::U64(f.size())));
            // Decompiling a huge function would outlast the hover.
            if f.size() < 8192 {
                let d = decompile::decompile(&self.a, &f);
                let line = |l: &decompile::Line| {
                    Json::Array(vec![num(l.indent as usize), Json::str(l.text.clone())])
                };
                v.push((
                    "lines",
                    Json::Array(d.lines.iter().take(11).map(line).collect()),
                ));
                v.push(("total", num(d.lines.len())));
            }
        } else if let Some(n) = self.a.image.imports.get(&at) {
            v.push(("kind", Json::str("import")));
            v.push(("text", Json::str(n.clone())));
        } else if let Some(s) = self.a.image.string(at).filter(|s| s.chars().count() >= 3) {
            v.push(("kind", Json::str("string")));
            v.push(("text", Json::str(s.chars().take(300).collect::<String>())));
        } else if let Some(g) = self.a.image.region(at) {
            let b = self.a.image.bytes(at);
            v.push(("kind", Json::str(if g.code { "code" } else { "data" })));
            v.push(("region", Json::str(g.name.clone())));
            v.push(("bytes", Json::str(bytes_hex(&b[..b.len().min(48)]))));
        } else {
            return Err(format!("nothing is mapped at 0x{at:x}"));
        }
        Ok(obj(v))
    }

    /// The whole file as a strip of `bins` cells, for a navigation band. Each
    /// cell is a letter: `c` named code, `f` unnamed code, `i` import stubs,
    /// `x` code in no function, `s` text, `d` data, `z` zeros or not stored.
    fn map(&self, r: &Json) -> Json {
        let bins = r
            .get("bins")
            .and_then(Json::as_u64)
            .unwrap_or(1000)
            .clamp(16, 4096);
        let im = &self.a.image;
        let stored = |g: &repx_core::image::Region| (g.len as u64).max(1);
        let total: u64 = im.regions.iter().map(stored).sum::<u64>().max(1);
        let step = total.div_ceil(bins).max(1);
        let (mut cells, mut rows) = (String::new(), Vec::new());
        for g in &im.regions {
            let from = cells.len();
            let data = im.data.get(g.off..g.off + g.len).unwrap_or(&[]);
            let mut at = 0;
            while at < stored(g) {
                let end = (at + step).min(stored(g));
                let part = data.get(at as usize..end as usize).unwrap_or(&[]);
                let middle = g.va + (at + end) / 2;
                cells.push(if part.iter().all(|&b| b == 0) {
                    'z'
                } else if g.code {
                    match self.a.function_at(middle) {
                        Some(f) if f.thunk.is_some() => 'i',
                        Some(f) if f.named => 'c',
                        Some(_) => 'f',
                        None => 'x',
                    }
                } else {
                    let text = part.iter().filter(|b| (0x20..0x7f).contains(*b)).count();
                    if text * 10 > part.len() * 7 {
                        's'
                    } else {
                        'd'
                    }
                });
                at = end;
            }
            rows.push(obj(vec![
                ("name", Json::str(g.name.clone())),
                ("addr", hex(g.va)),
                ("from", num(from)),
            ]));
        }
        obj(vec![
            ("cells", Json::str(cells)),
            ("step", Json::U64(step)),
            ("regions", Json::Array(rows)),
        ])
    }

    fn xrefs(&self, r: &Json) -> Reply {
        let at = addr(r, "addr")?;
        let rows = self
            .a
            .xrefs_to(at)
            .iter()
            .map(|x| {
                obj(vec![
                    ("from", hex(x.from)),
                    ("func", hex(x.func)),
                    // A pointer in data is in no function: where it is, then.
                    (
                        "name",
                        Json::str(match x.kind {
                            RefKind::Pointer => self.place(x.from),
                            _ => self.name(x.func),
                        }),
                    ),
                    ("offset", Json::U64(x.from.wrapping_sub(x.func))),
                    ("kind", Json::str(x.kind.label())),
                ])
            })
            .collect();
        Ok(obj(vec![
            ("addr", hex(at)),
            ("name", Json::str(self.name(at))),
            ("rows", Json::Array(rows)),
        ]))
    }

    /// `{"do":"names","style":"short|full|off"}`: how C++ and Rust names
    /// show everywhere, as IDA's demangled-names option. Renames stay.
    fn names_style(&mut self, r: &Json) -> Reply {
        let style = repx_core::demangle::Style::parse(text(r, "style"))
            .ok_or("style is short, full or off")?;
        repx_core::demangle::show(&mut self.a, style);
        self.project.apply(&mut self.a);
        Ok(obj(vec![
            ("style", Json::str(style.id())),
            (
                "mangled",
                num(self.a.image.mangled.len() + self.a.image.mangled_imports.len()),
            ),
        ]))
    }

    /// `{"do":"classes","filter":…}`: C++ classes from RTTI, with their
    /// bases and vtables, as IDA's ClassInformer lists them.
    fn classes(&self, r: &Json) -> Reply {
        let q = text(r, "filter").to_lowercase();
        let rows: Vec<Json> = self
            .a
            .classes
            .iter()
            .filter(|c| {
                q.is_empty()
                    || c.name.to_lowercase().contains(&q)
                    || c.bases.iter().any(|b| b.name.to_lowercase().contains(&q))
            })
            .map(|c| {
                let bases = c
                    .bases
                    .iter()
                    .map(|b| {
                        obj(vec![
                            ("name", Json::str(b.name.clone())),
                            ("typeinfo", hex(b.typeinfo)),
                            ("offset", Json::str(b.offset.to_string())),
                            ("virtual", Json::Bool(b.virtual_)),
                            ("public", Json::Bool(b.public)),
                        ])
                    })
                    .collect();
                let vtables = c
                    .vtables
                    .iter()
                    .map(|v| {
                        let funcs = v
                            .functions
                            .iter()
                            .map(|&f| {
                                obj(vec![
                                    ("addr", hex(f)),
                                    (
                                        "name",
                                        Json::str(if f == 0 {
                                            "pure virtual".into()
                                        } else {
                                            self.name(f)
                                        }),
                                    ),
                                ])
                            })
                            .collect();
                        let mut o = vec![
                            ("addr", hex(v.addr)),
                            ("start", hex(v.start)),
                            ("offset", Json::str(v.offset.to_string())),
                            ("functions", Json::Array(funcs)),
                        ];
                        if let Some(w) = &v.within {
                            o.push(("within", Json::str(w.clone())));
                        }
                        obj(o)
                    })
                    .collect();
                obj(vec![
                    ("name", Json::str(c.name.clone())),
                    ("kind", Json::str(c.kind)),
                    ("typeinfo", hex(c.typeinfo)),
                    ("bases", Json::Array(bases)),
                    ("vtables", Json::Array(vtables)),
                ])
            })
            .collect();
        Ok(obj(vec![
            ("total", num(self.a.classes.len())),
            ("rows", Json::Array(rows)),
        ]))
    }

    /// Where a function is in the source, by the panic locations its code
    /// uses: "file.rs:12" (its first), or null.
    fn panic_source(&self, f: u64) -> Json {
        repx_core::panics::uses(&self.a, &self.a.panics)
            .into_iter()
            .filter(|u| u.1 == f)
            .map(|u| u.2)
            .min_by_key(|l| (l.file.clone(), l.line))
            .map_or(Json::Null, |l| Json::str(format!("{}:{}", l.file, l.line)))
    }

    /// `{"do":"panics","filter":…}`: Rust panic locations by source file,
    /// with the functions whose code uses each.
    fn panics(&self, r: &Json) -> Reply {
        let q = text(r, "filter").to_lowercase();
        let uses = repx_core::panics::uses(&self.a, &self.a.panics);
        let mut files: std::collections::BTreeMap<&str, Vec<Json>> =
            std::collections::BTreeMap::new();
        for l in &self.a.panics {
            let by: Vec<&(u64, u64, &repx_core::panics::Location)> =
                uses.iter().filter(|u| u.2.addr == l.addr).collect();
            let names: Vec<String> = by.iter().map(|u| self.name(u.1)).collect();
            if !q.is_empty()
                && !l.file.to_lowercase().contains(&q)
                && !names.iter().any(|n| n.to_lowercase().contains(&q))
            {
                continue;
            }
            let used: Vec<Json> = by
                .iter()
                .zip(&names)
                .map(|(u, n)| {
                    obj(vec![
                        ("at", hex(u.0)),
                        ("function", hex(u.1)),
                        ("name", Json::str(n.clone())),
                    ])
                })
                .collect();
            files.entry(&l.file).or_default().push(obj(vec![
                ("addr", hex(l.addr)),
                ("line", Json::U64(l.line as u64)),
                ("col", Json::U64(l.col as u64)),
                ("uses", Json::Array(used)),
            ]));
        }
        let rows: Vec<Json> = files
            .into_iter()
            .map(|(f, mut ls)| {
                ls.sort_by_key(|l| {
                    (
                        l.get("line").and_then(Json::as_u64),
                        l.get("col").and_then(Json::as_u64),
                    )
                });
                obj(vec![
                    ("file", Json::str(f)),
                    ("count", num(ls.len())),
                    ("locations", Json::Array(ls)),
                ])
            })
            .collect();
        Ok(obj(vec![
            ("total", num(self.a.panics.len())),
            ("rows", Json::Array(rows)),
        ]))
    }

    /// `{"do":"hidden"}`: what code hides: strings it builds on the stack,
    /// and functions it finds by a hash of their name.
    fn hidden(&self) -> Reply {
        let strings: Vec<Json> = repx_core::obfus::stack_strings(&self.a)
            .into_iter()
            .map(|x| {
                obj(vec![
                    ("addr", hex(x.addr)),
                    ("function", hex(x.function)),
                    ("name", Json::str(self.name(x.function))),
                    ("text", Json::str(x.text)),
                    ("wide", Json::Bool(x.wide)),
                ])
            })
            .collect();
        let hashes: Vec<Json> = repx_core::obfus::api_hashes(&self.a)
            .into_iter()
            .map(|h| {
                let f = self.a.function_at(h.addr).map(|f| f.addr);
                obj(vec![
                    ("addr", hex(h.addr)),
                    ("value", Json::str(format!("0x{:08x}", h.value))),
                    ("algorithm", Json::str(h.algorithm)),
                    ("api", Json::str(h.api)),
                    ("function", f.map_or(Json::Null, hex)),
                    ("name", f.map_or(Json::Null, |f| Json::str(self.name(f)))),
                ])
            })
            .collect();
        Ok(obj(vec![
            ("strings", Json::Array(strings)),
            ("hashes", Json::Array(hashes)),
        ]))
    }

    /// `{"do":"constants"}`: the magic numbers of hashes, checksums,
    /// ciphers and random number generators where code uses them, and their
    /// tables in data, as IDA's FindCrypt.
    fn constants(&self) -> Reply {
        let uses: Vec<Json> = repx_core::consts::find(&self.a)
            .into_iter()
            .map(|(at, v, what)| {
                let f = self.a.function_at(at).map(|f| f.addr);
                obj(vec![
                    ("addr", hex(at)),
                    ("value", hex(v)),
                    ("what", Json::str(what)),
                    ("function", f.map_or(Json::Null, hex)),
                    ("name", f.map_or(Json::Null, |f| Json::str(self.name(f)))),
                ])
            })
            .collect();
        let tables: Vec<Json> = repx_core::consts::tables(&self.a)
            .into_iter()
            .map(|(at, what)| {
                let readers: Vec<Json> = self
                    .a
                    .xrefs_to(at)
                    .iter()
                    .filter_map(|x| self.a.function_at(x.from).map(|f| f.addr))
                    .collect::<std::collections::BTreeSet<u64>>()
                    .into_iter()
                    .map(|f| obj(vec![("addr", hex(f)), ("name", Json::str(self.name(f)))]))
                    .collect();
                obj(vec![
                    ("addr", hex(at)),
                    ("what", Json::str(what)),
                    ("readers", Json::Array(readers)),
                ])
            })
            .collect();
        Ok(obj(vec![
            ("uses", Json::Array(uses)),
            ("tables", Json::Array(tables)),
        ]))
    }

    /// `{"do":"exceptions","filter":…}`: C++ try blocks, with the code they
    /// cover, their landing pad or catch funclets, and what each catches.
    fn exceptions(&self, r: &Json) -> Reply {
        let q = text(r, "filter").to_lowercase();
        let rows: Vec<Json> = self
            .a
            .tries
            .iter()
            .filter(|t| {
                let kind = match t.seh {
                    Some(repx_core::eh::Seh::Except { .. }) => "__except",
                    Some(repx_core::eh::Seh::Finally { .. }) => "__finally",
                    None => "",
                };
                q.is_empty()
                    || self.name(t.function).to_lowercase().contains(&q)
                    || (!kind.is_empty() && kind.contains(&q))
                    || t.catches
                        .iter()
                        .any(|c| c.ty.as_deref().unwrap_or("...").to_lowercase().contains(&q))
            })
            .map(|t| {
                let ranges = t
                    .ranges
                    .iter()
                    .map(|&(a, b)| Json::Array(vec![hex(a), hex(b)]))
                    .collect();
                let catches = t
                    .catches
                    .iter()
                    .map(|c| {
                        obj(vec![
                            ("type", c.ty.clone().map_or(Json::Null, Json::str)),
                            ("typeinfo", hex(c.typeinfo)),
                            ("handler", hex(c.handler)),
                        ])
                    })
                    .collect();
                let seh = match &t.seh {
                    Some(repx_core::eh::Seh::Except {
                        filter,
                        constant,
                        block,
                    }) => obj(vec![
                        ("kind", Json::str("except")),
                        (
                            "filter",
                            if constant.is_some() {
                                Json::Null
                            } else {
                                hex(*filter)
                            },
                        ),
                        (
                            "filterName",
                            if constant.is_some() {
                                Json::Null
                            } else {
                                Json::str(self.name(*filter))
                            },
                        ),
                        (
                            "constant",
                            constant.map_or(Json::Null, |c| Json::str(c.to_string())),
                        ),
                        ("block", hex(*block)),
                    ]),
                    Some(repx_core::eh::Seh::Finally { handler }) => obj(vec![
                        ("kind", Json::str("finally")),
                        ("handler", hex(*handler)),
                        ("handlerName", Json::str(self.name(*handler))),
                    ]),
                    None => Json::Null,
                };
                obj(vec![
                    ("function", hex(t.function)),
                    ("name", Json::str(self.name(t.function))),
                    ("ranges", Json::Array(ranges)),
                    ("landing", hex(t.landing)),
                    ("cleanup", Json::Bool(t.cleanup)),
                    ("catches", Json::Array(catches)),
                    ("seh", seh),
                ])
            })
            .collect();
        Ok(obj(vec![
            ("total", num(self.a.tries.len())),
            ("rows", Json::Array(rows)),
        ]))
    }

    fn rename(&mut self, r: &Json) -> Reply {
        let at = addr(r, "addr")?;
        if !self.a.functions.contains_key(&at) && self.a.image.region(at).is_none() {
            return Err(format!("nothing is mapped at 0x{at:x}"));
        }
        let name = text(r, "name").to_string();
        self.edit(|w| {
            w.project.rename(&mut w.a, at, &name)?;
            Ok(obj(vec![
                ("addr", hex(at)),
                ("name", Json::str(w.name(at))),
            ]))
        })
    }

    fn comment(&mut self, r: &Json) -> Reply {
        let at = addr(r, "addr")?;
        let note = text(r, "text").to_string();
        self.edit(|w| {
            w.project.comment(at, &note);
            Ok(obj(vec![("addr", hex(at))]))
        })
    }

    /// `{"addr":…,"bytes":"90 90"}`, or `"nop":true` / `"invert":true` to
    /// remove the instruction there or flip a conditional jump.
    fn patch(&mut self, r: &Json) -> Reply {
        let at = addr(r, "addr")?;
        let here = || {
            let b = self.a.image.bytes(at);
            repx_core::disasm::decode(self.a.image.arch(), b, at)
                .map(|i| (b[..i.len as usize].to_vec(), i))
                .ok_or_else(|| format!("there is no instruction at 0x{at:x}"))
        };
        let flag = |k: &str| matches!(r.get(k), Some(Json::Bool(true)));
        let new = if flag("nop") {
            let (old, _) = here()?;
            nops(self.a.image.arch(), old.len())
        } else if flag("invert") {
            let (old, i) = here()?;
            invert(self.a.image.arch(), &old, &i)
                .ok_or_else(|| format!("{i} is not a conditional jump"))?
        } else {
            parse_hex(text(r, "bytes")).ok_or("bytes must be pairs of hex digits")?
        };
        if new.len() > 4096 {
            return Err("a patch can be at most 4096 bytes".into());
        }
        let end = at
            .checked_add(new.len() as u64 - 1)
            .ok_or("the patch runs past the end of memory")?;
        let (Some(first), Some(last)) =
            (self.a.image.file_offset(at), self.a.image.file_offset(end))
        else {
            return Err("those bytes aren't stored in the file".into());
        };
        if last - first != new.len() - 1 {
            return Err("the patch crosses into another section".into());
        }
        let old = self.file[first..=last].to_vec();
        if old == new {
            return Err("those bytes are already there".into());
        }
        self.write(at, &new)?;
        self.patches.push(Patch { addr: at, old, new });
        Ok(self.patch_list())
    }

    fn undo(&mut self) -> Reply {
        let p = self.patches.pop().ok_or("there is nothing to undo")?;
        self.write(p.addr, &p.old)?;
        Ok(self.patch_list())
    }

    fn write(&mut self, at: u64, b: &[u8]) -> Result<(), String> {
        self.write_all(&[(at, b)])
    }

    /// Write bytes at several places, then analyze the program once. Where one
    /// of them isn't in the file, nothing is written.
    fn write_all(&mut self, all: &[(u64, &[u8])]) -> Result<(), String> {
        let mut image = self.a.image.clone();
        let mut file = self.file.clone();
        for &(at, b) in all {
            let off = image.file_offset(at);
            for data in [&mut file, &mut image.data] {
                off.and_then(|o| data.get_mut(o..o.checked_add(b.len())?))
                    .ok_or("those bytes aren't stored in the file")?
                    .copy_from_slice(b);
            }
        }
        self.file = file;
        self.reanalyze(image);
        Ok(())
    }

    fn patch_list(&self) -> Json {
        let row = |p: &Patch| {
            obj(vec![
                ("addr", hex(p.addr)),
                (
                    "offset",
                    self.a
                        .image
                        .file_offset(p.addr)
                        .map_or(Json::Null, |o| hex(o as u64)),
                ),
                ("old", Json::str(bytes_hex(&p.old))),
                ("new", Json::str(bytes_hex(&p.new))),
                (
                    "in",
                    Json::str(
                        self.a
                            .function_at(p.addr)
                            .map_or(String::new(), |f| f.name.clone()),
                    ),
                ),
            ])
        };
        let mut notes = Vec::new();
        if !self.patches.is_empty() && self.a.image.program.code_signature.is_some() {
            notes.push(Json::str("This file is signed. A patched copy must be signed again before macOS will run it."));
        }
        obj(vec![
            ("rows", Json::Array(self.patches.iter().map(row).collect())),
            ("notes", Json::Array(notes)),
        ])
    }
}

/// `n` bytes that do nothing.
fn nops(arch: Arch, n: usize) -> Vec<u8> {
    match arch {
        Arch::AArch64 => [0x1f, 0x20, 0x03, 0xd5].repeat(n / 4),
        _ => vec![0x90; n],
    }
}

/// The same conditional jump with the opposite condition.
fn invert(arch: Arch, old: &[u8], i: &Insn) -> Option<Vec<u8>> {
    if i.flow != Flow::Branch {
        return None;
    }
    let mut b = old.to_vec();
    if arch == Arch::AArch64 {
        let word = u32::from_le_bytes(old.try_into().ok()?);
        let flipped = match &*i.mnemonic {
            "cbz" | "cbnz" | "tbz" | "tbnz" => word ^ 1 << 24,
            // `al` and `nv` have no opposite.
            m if m.starts_with("b.") && word & 0xe != 0xe => word ^ 1,
            _ => return None,
        };
        return Some(flipped.to_le_bytes().to_vec());
    }
    // Jcc is 70+cc, or 0F 80+cc, after any prefixes; bit 0 negates it.
    if !matches!(i.ops.first(), Some(Operand::Target(_)))
        || !i.mnemonic.starts_with('j')
        || i.mnemonic.ends_with("cxz")
    {
        return None;
    }
    let at = b.iter().position(|b| matches!(b, 0x70..=0x7f | 0x0f))?;
    let at = if b[at] == 0x0f { at + 1 } else { at };
    b[at] ^= 1;
    Some(b)
}

#[cfg(test)]
mod tests {
    use super::*;

    const X64: &[u8] = include_bytes!("../../repx-core/tests/fixtures/mind_x64.o");
    const A64: &[u8] = include_bytes!("../../repx-core/tests/fixtures/mind_a64.o");

    fn ask(w: &mut Workbench, r: &str) -> Json {
        let t = w.call_text(r);
        Json::parse(&t).unwrap_or_else(|e| panic!("{e}: {t}"))
    }

    fn rows(j: &Json) -> &[Json] {
        j.get("rows")
            .and_then(Json::as_array)
            .unwrap_or_else(|| panic!("{j}"))
    }

    #[test]
    fn browse_a_file() {
        let mut w = Workbench::open("mind", X64, None).unwrap();
        let i = ask(&mut w, r#"{"do":"info"}"#);
        assert_eq!(i.get("arch").and_then(Json::as_str), Some("x86-64"));
        // An object file has no entry point, and still opens somewhere.
        assert!(i.get("start").and_then(Json::as_str).is_some(), "{i}");
        // The workspace's telemetry counts every cross-reference.
        assert!(
            i.get("xrefs").and_then(Json::as_u64).unwrap_or(0) > 0,
            "{i}"
        );
        let l = ask(
            &mut w,
            r#"{"do":"list","what":"functions","filter":"HOME"}"#,
        );
        assert_eq!(rows(&l).len(), 1);
        let at = rows(&l)[0]
            .get("addr")
            .and_then(Json::as_str)
            .unwrap()
            .to_string();
        let f = ask(&mut w, &format!(r#"{{"do":"function","addr":"{at}"}}"#));
        assert_eq!(f.get("name").and_then(Json::as_str), Some("call_home"));
        let s = f.to_string();
        assert!(
            s.contains("socket(2, 1, 0)") && s.contains("\"c\":\"connect\""),
            "{s}"
        );
        for what in ["strings", "imports"] {
            assert!(!rows(&ask(&mut w, &format!(r#"{{"do":"list","what":"{what}"}}"#))).is_empty());
        }
        let x = ask(&mut w, &format!(r#"{{"do":"xrefs","addr":"{at}"}}"#));
        assert_eq!(
            rows(&x)[0].get("name").and_then(Json::as_str),
            Some("start")
        );
        let h = ask(&mut w, &format!(r#"{{"do":"hex","addr":"{at}","len":16}}"#));
        assert_eq!(
            h.get("bytes").and_then(Json::as_str).map(str::len),
            Some(32)
        );
        let p = ask(&mut w, &format!(r#"{{"do":"peek","addr":"{at}"}}"#));
        assert_eq!(p.get("kind").and_then(Json::as_str), Some("function"));
        assert!(p.get("lines").is_some(), "{p}");
        let m = ask(&mut w, r#"{"do":"map","bins":64}"#);
        let cells = m.get("cells").and_then(Json::as_str).unwrap();
        assert!(
            cells.contains('c') && cells.contains('s') && cells.len() >= 16,
            "{m}"
        );
    }

    #[test]
    fn patches_apply_undo_and_leave_the_rest_alone() {
        for (bytes, arch) in [(X64, "x64"), (A64, "a64")] {
            let mut w = Workbench::open(arch, bytes, None).unwrap();
            let f = w.a.find("tree_sum").unwrap().clone();
            let b = f
                .blocks
                .iter()
                .find(|b| w.a.insns(b).last().unwrap().flow == Flow::Branch)
                .unwrap();
            let jump = w.a.insns(b).pop().unwrap();
            let p = ask(
                &mut w,
                &format!(
                    r#"{{"do":"patch","addr":"0x{:x}","invert":true}}"#,
                    jump.addr
                ),
            );
            assert_eq!(rows(&p).len(), 1, "{arch}: {p}");
            let after =
                repx_core::disasm::decode(w.a.image.arch(), w.a.image.bytes(jump.addr), jump.addr)
                    .unwrap();
            assert_ne!(after.mnemonic, jump.mnemonic, "{arch}");
            assert_eq!(
                (after.target, after.len),
                (jump.target, jump.len),
                "{arch}: same place, opposite condition"
            );
            let differ = w.export().iter().zip(bytes).filter(|(a, b)| a != b).count();
            assert_eq!(differ, 1, "{arch}: one byte changed in the file");

            let p = ask(
                &mut w,
                &format!(r#"{{"do":"patch","addr":"0x{:x}","nop":true}}"#, jump.addr),
            );
            assert_eq!(rows(&p).len(), 2);
            assert!(
                w.a.insns(&w.a.find("tree_sum").unwrap().blocks[0])
                    .iter()
                    .any(|i| i.mnemonic == "nop"),
                "{arch}"
            );
            ask(&mut w, r#"{"do":"undo"}"#);
            ask(&mut w, r#"{"do":"undo"}"#);
            assert_eq!(w.export(), bytes, "{arch}: undo restores the file exactly");
            assert!(ask(&mut w, r#"{"do":"undo"}"#).get("error").is_some());
        }
    }

    #[test]
    fn debugging_by_request() {
        let mut w = Workbench::open("mind", X64, None).unwrap();
        let at = w.a.find("tree_sum").unwrap().addr;
        let none = ask(&mut w, r#"{"do":"debug","act":"state"}"#);
        assert!(matches!(none.get("mode"), Some(Json::Null)));
        for bad in [
            r#"{"do":"debug","act":"step"}"#,
            r#"{"do":"debug","act":"launch"}"#,
            r#"{"do":"debug","act":"emulate","addr":"0x1"}"#,
        ] {
            assert!(ask(&mut w, bad).get("error").is_some(), "{bad}");
        }
        let s = ask(
            &mut w,
            &format!(r#"{{"do":"debug","act":"emulate","addr":"0x{at:x}","args":["0"]}}"#),
        );
        assert_eq!(
            s.get("pc").and_then(Json::as_str),
            Some(&*format!("0x{at:x}"))
        );
        for act in ["step", "back", "over", "back", "go", "seek\",\"count\":\"1"] {
            let r = ask(&mut w, &format!(r#"{{"do":"debug","act":"{act}"}}"#));
            assert!(r.get("error").is_none(), "{act}: {r}");
        }
        let end = ask(&mut w, r#"{"do":"debug","act":"state"}"#);
        assert_eq!(end.get("count").and_then(Json::as_u64), Some(1));
        assert!(end.get("furthest").and_then(Json::as_u64) > Some(1));
        let end = ask(&mut w, r#"{"do":"debug","act":"go"}"#);
        assert_eq!(
            end.get("reason").and_then(Json::as_str),
            Some("returned 0x0")
        );
        for bad in [
            r#"{"do":"debug","act":"write","addr":"0x1","bytes":"é"}"#,
            r#"{"do":"debug","act":"memory"}"#,
            r#"{"do":"debug","act":"nope"}"#,
        ] {
            assert!(ask(&mut w, bad).get("error").is_some(), "{bad}");
        }
    }

    #[test]
    fn debugger_windows_by_request() {
        let mut w = Workbench::open("mind", X64, None).unwrap();
        let at = w.a.find("checksum").unwrap().addr;
        // Breakpoints made before starting keep their conditions.
        let s = ask(
            &mut w,
            &format!(
                r#"{{"do":"debug","act":"emulate","addr":"0x{at:x}","args":["0","0"],"points":[{{"kind":"hardware","addr":"0x{:x}","condition":"rax == 1","log":"x","hits":9}}]}}"#,
                at + 3
            ),
        );
        let points = s.get("points").and_then(Json::as_array).unwrap();
        assert_eq!(points.len(), 1, "{s}");
        assert_eq!(
            points[0].get("condition").and_then(Json::as_str),
            Some("rax == 1")
        );
        assert_eq!(points[0].get("hits").and_then(Json::as_u64), Some(0));
        let m = ask(&mut w, r#"{"do":"debug","act":"memmap"}"#);
        assert!(m
            .get("rows")
            .and_then(Json::as_array)
            .is_some_and(|r| !r.is_empty()));
        let r = ask(&mut w, r#"{"do":"debug","act":"command","line":"? 6 * 7"}"#);
        assert!(r.to_string().contains("0x2a = 42"), "{r}");
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            let p = ask(&mut w, r#"{"do":"debug","act":"processes"}"#);
            assert!(
                p.get("rows")
                    .and_then(Json::as_array)
                    .is_some_and(|r| !r.is_empty()),
                "{p}"
            );
            let bad = ask(&mut w, r#"{"do":"debug","act":"attach","pid":"x"}"#);
            assert!(bad.get("error").is_some());
        }
    }

    #[test]
    fn bad_requests_are_errors_not_panics() {
        let mut w = Workbench::open("mind", X64, None).unwrap();
        for r in [
            "",
            "[]",
            "{}",
            r#"{"do":"nope"}"#,
            r#"{"do":"function"}"#,
            r#"{"do":"function","addr":"0xzz"}"#,
            r#"{"do":"function","addr":18446744073709551615}"#,
            r#"{"do":"hex","addr":"0xffffffffffffffff"}"#,
            r#"{"do":"peek","addr":"0xffffffffffffffff"}"#,
            r#"{"do":"list","what":"x"}"#,
            r#"{"do":"rename","addr":"0x1000","name":"a b"}"#,
            r#"{"do":"locate","q":""}"#,
            r#"{"do":"patch","addr":"0x1000","bytes":"9"}"#,
            r#"{"do":"patch","addr":"0x1000","bytes":""}"#,
            r#"{"do":"patch","addr":"0x1000","bytes":"é0"}"#,
            r#"{"do":"patch","addr":"0xffffffffffffffff","bytes":"9090"}"#,
            r#"{"do":"patch","addr":"0x1000","invert":true}"#,
        ] {
            assert!(ask(&mut w, r).get("error").is_some(), "{r}");
        }
        assert_eq!(w.export(), X64);
        assert!(Workbench::open("x", b"plain text, not a program", None).is_err());
    }
}
