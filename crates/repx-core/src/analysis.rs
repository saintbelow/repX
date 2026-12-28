//! Functions, control flow, and cross-references for native code.
//!
//! Discovery is recursive descent: start from addresses known to be functions
//! (symbols, unwind tables, `LC_FUNCTION_STARTS`, the entry point), follow
//! control flow, and treat every direct call target as another function. Data
//! between functions is therefore never disassembled as code.
//!
//! Instructions are not stored. A [`Function`] keeps block boundaries and
//! decodes on demand, so a binary with millions of instructions stays cheap.

use crate::arch::Arch;
use crate::disasm::{self, Flow, Insn, Mem, Operand, Reg, RegClass};
use crate::graph::{Edge, Graph, Node, NodeKind};
use crate::image::Image;
use crate::ir::EdgeKind;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};

#[derive(Clone, Debug)]
pub struct Block {
    pub start: u64,
    /// One past the last byte.
    pub end: u64,
    pub insns: u32,
    pub succ: Vec<(u64, EdgeKind)>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash, PartialOrd, Ord)]
pub enum RefKind {
    Call,
    /// A jump into another function.
    TailCall,
    /// The address is computed or stored.
    Address,
    Read,
    Write,
    /// A pointer in data, which no instruction makes.
    Pointer,
}

impl RefKind {
    pub fn label(self) -> &'static str {
        match self {
            RefKind::Call => "call",
            RefKind::TailCall => "tail call",
            RefKind::Address => "address",
            RefKind::Read => "read",
            RefKind::Write => "write",
            RefKind::Pointer => "pointer",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Xref {
    /// Instruction making the reference, or the pointer in data that does.
    pub from: u64,
    /// Function it is in; a pointer in data is in none, and has its own
    /// address here.
    pub func: u64,
    pub to: u64,
    pub kind: RefKind,
}

#[derive(Clone, Debug)]
pub struct Function {
    pub addr: u64,
    pub name: String,
    /// The name came from the file rather than being made up (`sub_…`).
    pub named: bool,
    /// Sorted by address; the entry block is the one starting at `addr`.
    pub blocks: Vec<Block>,
    /// Outgoing references, in address order.
    pub refs: Vec<Xref>,
    /// Calls whose target isn't a constant.
    pub indirect_calls: u32,
    /// Indirect jumps that could not be resolved to a table.
    pub unresolved_jumps: u32,
    /// Jump tables: the dispatching jump and its targets in table order.
    pub switches: Vec<(u64, Vec<u64>)>,
    /// Never returns to its caller.
    pub noreturn: bool,
    /// Only forwards to this import.
    pub thunk: Option<String>,
    /// Decoding hit undefined bytes here, so the listing is incomplete.
    pub bad: Option<u64>,
}

impl Function {
    /// Bytes of code (gaps between blocks excluded).
    pub fn size(&self) -> u64 {
        self.blocks.iter().map(|b| b.end - b.start).sum()
    }

    pub fn insn_count(&self) -> usize {
        self.blocks.iter().map(|b| b.insns as usize).sum()
    }

    pub fn edge_count(&self) -> usize {
        self.blocks.iter().map(|b| b.succ.len()).sum()
    }

    pub fn complexity(&self) -> i64 {
        let exits = self.blocks.iter().filter(|b| b.succ.is_empty()).count() as i64;
        self.edge_count() as i64 - self.blocks.len() as i64 + exits.max(1) + 1
    }

    pub fn contains(&self, va: u64) -> bool {
        let i = self.blocks.partition_point(|b| b.start <= va);
        i > 0 && va < self.blocks[i - 1].end
    }
}

pub struct Analysis {
    pub image: Image,
    pub functions: BTreeMap<u64, Function>,
    /// References grouped by what they point at.
    pub xrefs: HashMap<u64, Vec<Xref>>,
    /// Pointers in data that only look like it: see [`Image::pointers`] for
    /// those that are certain.
    pub guessed: Vec<u64>,
    /// Types the analyst declared and applied.
    pub types: crate::types::Typing,
    /// C++ classes the file's RTTI describes.
    pub classes: Vec<crate::rtti::Class>,
    /// C++ `try` blocks, from the file's exception data.
    pub tries: Vec<crate::eh::Try>,
    /// Rust panic locations: the source file and line of code that can panic.
    pub panics: Vec<crate::panics::Location>,
    /// The file's DWARF: functions, types, globals and source lines.
    pub debug: Option<crate::dwarf::Debug>,
    /// Ghidra's names of functions that never return, for this kind of file
    /// and compiler.
    known_noreturn: &'static crate::spec::noreturn::Names,
}

/// Library functions that never return.
const NORETURN: [&str; 26] = [
    "exit",
    "_exit",
    "_Exit",
    "quick_exit",
    "abort",
    "__stack_chk_fail",
    "__assert_fail",
    "__assert_rtn",
    "err",
    "errx",
    "verr",
    "verrx",
    "longjmp",
    "siglongjmp",
    "pthread_exit",
    "__cxa_throw",
    "__cxa_rethrow",
    "__cxa_bad_cast",
    "_Unwind_Resume",
    "__libc_start_main",
    "ExitProcess",
    "ExitThread",
    "TerminateProcess",
    "RaiseException",
    "__fortify_fail",
    "__chk_fail",
];

const MAX_INSNS: usize = 400_000;

/// One decoded instruction: its length, whether it ends its block, and where
/// control goes from it.
type Step = (u8, bool, Vec<(u64, EdgeKind)>);

struct Explored {
    function: Function,
    callees: Vec<u64>,
}

/// What the analyst says about functions, which analysis takes as given:
/// functions that never return, and functions that do although they look
/// as if they don't.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Hints {
    pub noreturn: BTreeSet<u64>,
    pub returns: BTreeSet<u64>,
    /// Leave out Ghidra's function-start patterns (on by default where
    /// Ghidra has patterns for the language).
    pub no_patterns: bool,
}

static PATTERNS: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(true);

/// Turn Ghidra's function-start patterns on or off for every analysis this
/// process runs from now on (`repx --no-patterns`); [`Hints::no_patterns`]
/// turns them off for one.
pub fn set_patterns(on: bool) {
    PATTERNS.store(on, std::sync::atomic::Ordering::Relaxed);
}

/// Functions known never to return, and those the analyst says do.
#[derive(Clone, Copy)]
struct Ends<'a> {
    found: &'a HashSet<u64>,
    returns: &'a BTreeSet<u64>,
    /// Ghidra's lists of functions that never return.
    known: &'a crate::spec::noreturn::Names,
}

impl Ends<'_> {
    /// Whether a call to `t` never comes back.
    fn never(&self, image: &Image, t: u64) -> bool {
        if self.returns.contains(&t) {
            return false;
        }
        let name = image.imports.get(&t).or_else(|| image.names.get(&t));
        self.found.contains(&t)
            || name.is_some_and(|n| NORETURN.contains(&n.as_str()) || self.known.matches(n))
    }
}

impl Analysis {
    pub fn run(image: Image) -> Analysis {
        Self::run_with(image, &Hints::default())
    }

    /// [`run`](Self::run), taking the analyst's word on what returns.
    pub fn run_with(image: Image, hints: &Hints) -> Analysis {
        let mut known: BTreeSet<u64> = image.seeds.iter().copied().collect();
        let known_noreturn = crate::spec::noreturn::known_for(&image.data, &image.program);
        let mut functions: BTreeMap<u64, Function> = BTreeMap::new();
        let mut noreturn: HashSet<u64> = hints.noreturn.iter().copied().collect();
        let mut round: Vec<u64> = known.iter().copied().collect();
        if disasm::supported(image.arch()) {
            while !round.is_empty() {
                let ends = Ends {
                    found: &noreturn,
                    returns: &hints.returns,
                    known: known_noreturn,
                };
                let results = explore_all(&image, &round, &known, ends);
                let mut next = BTreeSet::new();
                for e in results {
                    next.extend(e.callees.iter().filter(|a| !known.contains(a)));
                    functions.insert(e.function.addr, e.function);
                }
                known.extend(&next);
                round = next.into_iter().collect();
            }
            // A call to a function that never returns ends its block. Finding
            // one can make its callers noreturn too, so iterate to a fixpoint.
            for _ in 0..6 {
                let fresh: Vec<u64> = functions
                    .values()
                    .filter(|f| f.noreturn && !noreturn.contains(&f.addr))
                    .map(|f| f.addr)
                    .collect();
                if fresh.is_empty() {
                    break;
                }
                noreturn.extend(&fresh);
                let hit: HashSet<u64> = fresh.into_iter().collect();
                let redo: Vec<u64> = functions
                    .values()
                    .filter(|f| {
                        f.refs.iter().any(|r| {
                            matches!(r.kind, RefKind::Call | RefKind::TailCall)
                                && hit.contains(&r.to)
                        })
                    })
                    .map(|f| f.addr)
                    .collect();
                let ends = Ends {
                    found: &noreturn,
                    returns: &hints.returns,
                    known: known_noreturn,
                };
                for e in explore_all(&image, &redo, &known, ends) {
                    functions.insert(e.function.addr, e.function);
                }
            }
        }
        for (a, f) in functions.iter_mut() {
            if hints.noreturn.contains(a) {
                f.noreturn = true;
            } else if hints.returns.contains(a) {
                f.noreturn = false;
            }
        }
        let target = crate::types::Target::of(image.arch(), image.program.format);
        let mut a = Analysis {
            image,
            functions,
            xrefs: HashMap::new(),
            guessed: Vec::new(),
            types: crate::types::Typing::new(target),
            classes: Vec::new(),
            tries: Vec::new(),
            panics: Vec::new(),
            debug: None,
            known_noreturn,
        };
        a.index_refs();
        // Functions only tables of pointers in data reach: callbacks, handlers.
        let tabled = a.pointer_tables();
        a.add_functions(&tabled);
        // Debug information: its functions are functions, named as written.
        if let Some(d) = crate::dwarf::read(&a.image) {
            a.use_debug(d);
        }
        // Ghidra's function-start patterns, over the code nothing reached.
        if !hints.no_patterns && PATTERNS.load(std::sync::atomic::Ordering::Relaxed) {
            crate::spec::fstart::apply(&mut a);
        }
        // C++ and Rust names read as their language writes them.
        crate::demangle::show(&mut a, crate::demangle::Style::Short);
        // Classes from RTTI, which names vtables and virtual functions.
        let classes = crate::rtti::find(&a);
        crate::rtti::name(&mut a, &classes);
        a.classes = classes;
        // Exception data, with catches named from the classes.
        let tries = crate::eh::find(&a);
        let mut handlers: Vec<u64> = tries
            .iter()
            .flat_map(|t| t.catches.iter().map(|c| c.handler))
            .filter(|&h| h != 0)
            .collect();
        handlers.extend(crate::eh::funclets(&tries));
        a.add_functions(&handlers);
        crate::eh::name(&mut a, &tries);
        a.tries = tries;
        a.panics = crate::panics::locations(&a.image);
        a.image.texts = crate::pool::texts(&a);
        a.guessed = a.guess_pointers();
        if !a.guessed.is_empty() {
            a.index_refs();
        }
        a
    }

    /// Explore one function again, as Ghidra's Analyze Function does, with
    /// what is known of the rest: whether its blocks or references changed.
    pub fn reexplore(&mut self, addr: u64) -> bool {
        let known: BTreeSet<u64> = self.functions.keys().copied().collect();
        let noreturn: HashSet<u64> = self
            .functions
            .values()
            .filter(|f| f.noreturn && f.addr != addr)
            .map(|f| f.addr)
            .collect();
        let returns = BTreeSet::new();
        let ends = Ends {
            found: &noreturn,
            returns: &returns,
            known: self.known_noreturn,
        };
        let f = explore(&self.image, addr, &known, ends).function;
        let changed = self.functions.get(&addr).map_or(true, |o| {
            o.refs != f.refs
                || o.blocks
                    .iter()
                    .map(|b| (b.start, b.end))
                    .ne(f.blocks.iter().map(|b| (b.start, b.end)))
        });
        self.functions.insert(addr, f);
        self.index_refs();
        changed
    }

    /// Make functions at `starts` that aren't functions yet, as tables of
    /// code pointers (vtables, callbacks) show them, and the code they call.
    pub fn add_functions(&mut self, starts: &[u64]) -> usize {
        let mut known: BTreeSet<u64> = self.functions.keys().copied().collect();
        let noreturn: HashSet<u64> = self
            .functions
            .values()
            .filter(|f| f.noreturn)
            .map(|f| f.addr)
            .collect();
        let returns = BTreeSet::new();
        let mut todo: Vec<u64> = starts
            .iter()
            .copied()
            .filter(|a| !known.contains(a) && self.image.is_code(*a))
            .collect();
        let mut added = 0;
        while let Some(addr) = todo.pop() {
            if !known.insert(addr) || added > 100_000 {
                continue;
            }
            let ends = Ends {
                found: &noreturn,
                returns: &returns,
                known: self.known_noreturn,
            };
            let f = explore(&self.image, addr, &known, ends).function;
            for r in &f.refs {
                if r.kind == RefKind::Call && self.image.is_code(r.to) && !known.contains(&r.to) {
                    todo.push(r.to);
                }
            }
            self.functions.insert(addr, f);
            added += 1;
        }
        if added > 0 {
            self.index_refs();
        }
        added
    }

    /// Gather who refers to what: the references of every function, and the
    /// pointers in data.
    pub fn index_refs(&mut self) {
        let mut xrefs: HashMap<u64, Vec<Xref>> = HashMap::new();
        for f in self.functions.values() {
            for r in &f.refs {
                xrefs.entry(r.to).or_default().push(*r);
            }
        }
        for x in self.pointers() {
            xrefs.entry(x.to).or_default().push(x);
        }
        self.xrefs = xrefs;
    }

    /// The pointers in data, and where each leads. The slot of an import
    /// leads out of the file.
    pub fn pointers(&self) -> impl Iterator<Item = Xref> + '_ {
        let im = &self.image;
        let all = im.pointers.iter().chain(&self.guessed);
        all.filter_map(move |&from| {
            let to = im.ptr(from).filter(|_| !im.imports.contains_key(&from))?;
            im.region(to).is_some().then_some(Xref {
                from,
                func: from,
                to,
                kind: RefKind::Pointer,
            })
        })
    }

    /// Pointers in the data of a program that says nothing of its own, as one
    /// that always loads at the same address doesn't: words that lead to the
    /// start of a function or of a text, or to what code refers to.
    fn guess_pointers(&self) -> Vec<u64> {
        let im = &self.image;
        let w = im.ptr_size() as u64;
        // Near zero, any small number would lead somewhere.
        let low = im.regions.iter().any(|r| r.va < 0x1_0000);
        if !im.pointers.is_empty() || !im.relocated.is_empty() || !im.fixed() {
            return Vec::new();
        }
        // Symbols and unwind tables hold addresses too, but aren't data.
        let loader = |n: &str| {
            [
                ".dyn",
                ".gnu",
                ".rel",
                ".hash",
                ".eh_frame",
                ".note",
                ".pdata",
                ".xdata",
            ]
            .iter()
            .any(|p| n.starts_with(p))
                || n.ends_with("__unwind_info")
                || n.ends_with("__eh_frame")
        };
        let begins = |t: u64| {
            if im.is_code(t) {
                return self.functions.contains_key(&t);
            }
            if self.xrefs.contains_key(&t) {
                return true;
            }
            // A text that something else ends just before.
            let after = t
                .checked_sub(1)
                .map_or(true, |p| im.bytes(p).first() == Some(&0));
            after && !low && im.string(t).is_some_and(|s| s.len() >= crate::pool::LEAST)
        };
        let mut out = Vec::new();
        let data = im.regions.iter().filter(|r| !r.code && r.len > 0);
        for r in data.filter(|r| !loader(&r.name)) {
            let end = r.va + r.len as u64;
            let mut at = r.va.next_multiple_of(w);
            while at + w <= end {
                let to = im.ptr(at).filter(|&t| t != 0 && im.region(t).is_some());
                if to.is_some_and(begins) {
                    out.push(at);
                }
                at += w;
            }
        }
        out
    }

    /// Take debug information (DWARF, or a PDB read later): its functions
    /// become functions, and they and its globals get its names where the
    /// file gave none. Its types and prototypes reach the decompiler through
    /// the project's types (see `Project::apply_types` in repx-assist).
    pub fn use_debug(&mut self, d: crate::dwarf::Debug) {
        let starts: Vec<u64> = d.functions.iter().map(|f| f.addr).collect();
        self.add_functions(&starts);
        for f in d.functions.iter().filter(|f| !f.name.is_empty()) {
            let name = f.linkage.clone().unwrap_or_else(|| f.name.clone());
            // A mangled linkage name reads as its language writes it.
            let shown = crate::demangle::short(&name).unwrap_or_else(|| name.clone());
            if shown != name {
                self.image.mangled.entry(f.addr).or_insert(name.clone());
            }
            self.image.names.entry(f.addr).or_insert(shown.clone());
            if let Some(x) = self.functions.get_mut(&f.addr).filter(|x| !x.named) {
                (x.name, x.named) = (shown, true);
            }
        }
        for g in d.globals.iter().filter(|g| !g.name.is_empty()) {
            if let Some(at) = g.addr {
                self.image.names.entry(at).or_insert(g.name.clone());
            }
        }
        self.debug = Some(d);
    }

    /// Code addresses held in tables in data: runs of at least two aligned
    /// pointers into code that each start something decodable and aren't
    /// inside a known function. Tables of callbacks and handlers, which
    /// nothing in the code calls by address.
    pub fn pointer_tables(&self) -> Vec<u64> {
        let im = &self.image;
        let w = im.ptr_size() as u64;
        // Lazy-binding GOT entries point into the PLT until they're bound:
        // neither is a table of functions.
        let stubs = |t: u64| {
            im.region(t)
                .is_some_and(|r| r.name.contains("plt") || r.name.starts_with("__stub"))
        };
        let fresh = |t: u64| -> bool {
            im.is_code(t)
                && !stubs(t)
                && !self.functions.contains_key(&t)
                && self.function_at(t).is_none()
                && (im.arch() != crate::Arch::AArch64 || t % 4 == 0)
                && disasm::decode(im.arch(), im.bytes(t), t).is_some()
        };
        let code = |t: u64| im.is_code(t) && (self.functions.contains_key(&t) || fresh(t));
        let mut out = Vec::new();
        for r in im.regions.iter().filter(|r| {
            !r.code && r.len > 0 && !r.name.contains("got") && !r.name.contains("symbol_ptr")
        }) {
            let (lo, hi) = (r.va.next_multiple_of(w), r.va + r.len as u64);
            let mut at = lo;
            while at + w <= hi {
                // A run of code pointers.
                let mut run = Vec::new();
                let mut k = at;
                while k + w <= hi {
                    match im.ptr(k) {
                        Some(t) if code(t) => run.push(t),
                        _ => break,
                    }
                    k += w;
                }
                if run.len() >= 2 {
                    out.extend(run.into_iter().filter(|&t| fresh(t)));
                    at = k;
                } else {
                    at += w;
                }
            }
        }
        out.sort_unstable();
        out.dedup();
        out
    }

    /// The function whose blocks include `va`.
    pub fn function_at(&self, va: u64) -> Option<&Function> {
        // Blocks may be out of line, so check a few preceding functions.
        self.functions
            .range(..=va)
            .rev()
            .take(64)
            .map(|(_, f)| f)
            .find(|f| f.contains(va))
    }

    /// Find a function by name, `0x…` address, or an address inside it.
    pub fn find(&self, q: &str) -> Option<&Function> {
        if let Some(f) = self.functions.values().find(|f| f.name == q) {
            return Some(f);
        }
        // As the file spells it: a mangled name.
        if let Some((&a, _)) = self.image.mangled.iter().find(|(_, m)| *m == q) {
            if let Some(f) = self.functions.get(&a) {
                return Some(f);
            }
        }
        let hex = q
            .strip_prefix("0x")
            .or_else(|| q.strip_prefix("sub_"))
            .unwrap_or(q);
        let va = u64::from_str_radix(hex, 16).ok()?;
        self.functions.get(&va).or_else(|| self.function_at(va))
    }

    /// What an address is called: function, import, symbol, or `None`.
    pub fn name_of(&self, va: u64) -> Option<&str> {
        self.functions
            .get(&va)
            .map(|f| f.name.as_str())
            .or_else(|| self.image.imports.get(&va).map(String::as_str))
            .or_else(|| self.image.names.get(&va).map(String::as_str))
    }

    pub fn insns(&self, b: &Block) -> Vec<Insn> {
        decode_range(&self.image, b.start, b.end)
    }

    pub fn xrefs_to(&self, va: u64) -> &[Xref] {
        self.xrefs.get(&va).map_or(&[], Vec::as_slice)
    }

    /// A short note on what an instruction refers to: a callee's name, a
    /// string, or a named global.
    pub fn comment(&self, f: &Function, insn: &Insn) -> Option<String> {
        let i = f.refs.partition_point(|r| r.from < insn.addr);
        f.refs[i..]
            .iter()
            .take_while(|r| r.from == insn.addr)
            .find_map(|r| {
                if let Some(n) = self.name_of(r.to) {
                    return Some(n.to_string());
                }
                if matches!(r.kind, RefKind::Call | RefKind::TailCall) {
                    return None;
                }
                self.image
                    .string(r.to)
                    .map(|s| format!("{:?}", clip(&s, 80)))
            })
    }
}

fn clip(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        s.into()
    } else {
        s.chars().take(n).chain(['…']).collect()
    }
}

/// Who calls whom, in the graph schema of `docs/GRAPH.md`. With a `root`, only
/// functions within `depth` calls of it in either direction; above `max` nodes
/// the best connected are kept. Calls through pointers are counted on their
/// function, never drawn.
pub fn call_graph(a: &Analysis, root: Option<u64>, depth: u32, max: usize) -> Graph {
    let mut callees: BTreeMap<u64, BTreeSet<u64>> = BTreeMap::new();
    let mut callers: BTreeMap<u64, BTreeSet<u64>> = BTreeMap::new();
    for f in a.functions.values() {
        for r in f
            .refs
            .iter()
            .filter(|r| matches!(r.kind, RefKind::Call | RefKind::TailCall))
        {
            callees.entry(f.addr).or_default().insert(r.to);
            callers.entry(r.to).or_default().insert(f.addr);
        }
    }
    let near = |n: u64| {
        callees
            .get(&n)
            .into_iter()
            .chain(callers.get(&n))
            .flatten()
            .copied()
    };
    let mut keep: BTreeSet<u64> = match root {
        None => a
            .functions
            .keys()
            .copied()
            .chain(callers.keys().copied())
            .collect(),
        Some(r) => {
            let mut seen = BTreeSet::from([r]);
            let mut edge = vec![r];
            for _ in 0..depth {
                edge = edge
                    .into_iter()
                    .flat_map(near)
                    .filter(|n| seen.insert(*n))
                    .collect();
            }
            seen
        }
    };
    if keep.len() > max {
        let mut ranked: Vec<u64> = keep.into_iter().collect();
        ranked.sort_by_key(|n| (std::cmp::Reverse(near(*n).count()), *n));
        keep = ranked.into_iter().take(max).chain(root).collect();
    }
    let id = |n: u64| format!("fn:0x{n:x}");
    let mut g = Graph::default();
    for &n in &keep {
        let f = a.functions.get(&n).filter(|f| f.thunk.is_none());
        let mut attrs = vec![("address".to_string(), format!("0x{n:x}"))];
        if let Some(f) = f {
            attrs.push(("size".into(), f.size().to_string()));
            if f.indirect_calls > 0 {
                attrs.push(("indirect_calls".into(), f.indirect_calls.to_string()));
            }
        }
        let kind = if f.is_some() {
            NodeKind::Function
        } else {
            NodeKind::Import
        };
        let label = a
            .name_of(n)
            .map_or_else(|| format!("sub_{n:x}"), str::to_string);
        g.nodes.push(Node {
            id: id(n),
            kind,
            label,
            attrs,
        });
    }
    for (&from, to) in callees.iter().filter(|(n, _)| keep.contains(n)) {
        for &to in to.iter().filter(|n| keep.contains(n)) {
            g.edges.push(Edge {
                source: id(from),
                target: id(to),
                kind: crate::graph::EdgeKind::Calls,
                weight: 1,
                label: String::new(),
            });
        }
    }
    g
}

pub fn decode_range(image: &Image, start: u64, end: u64) -> Vec<Insn> {
    let b = image.bytes(start);
    let mut out = Vec::new();
    let mut va = start;
    while va < end {
        let Some(i) = b
            .get((va - start) as usize..)
            .and_then(|b| disasm::decode(image.arch(), b, va))
        else {
            break;
        };
        va = i.next();
        out.push(i);
    }
    out
}

/// Explore many functions, spreading the work over the CPUs. Each one only
/// reads shared state, so the result doesn't depend on scheduling.
fn explore_all(
    image: &Image,
    addrs: &[u64],
    known: &BTreeSet<u64>,
    noreturn: Ends,
) -> Vec<Explored> {
    let n = if cfg!(target_family = "wasm") {
        1
    } else {
        std::thread::available_parallelism()
            .map_or(1, |n| n.get())
            .min(8)
    };
    if n == 1 || addrs.len() < 64 {
        return addrs
            .iter()
            .map(|&a| explore(image, a, known, noreturn))
            .collect();
    }
    let next = std::sync::atomic::AtomicUsize::new(0);
    let mut out: Vec<Explored> = std::thread::scope(|s| {
        let workers: Vec<_> = (0..n)
            .map(|_| {
                s.spawn(|| {
                    let mut mine = Vec::new();
                    loop {
                        let i = next.fetch_add(16, std::sync::atomic::Ordering::Relaxed);
                        if i >= addrs.len() {
                            return mine;
                        }
                        for &a in &addrs[i..(i + 16).min(addrs.len())] {
                            mine.push(explore(image, a, known, noreturn));
                        }
                    }
                })
            })
            .collect();
        workers
            .into_iter()
            .flat_map(|w| w.join().expect("analysis worker panicked"))
            .collect()
    });
    out.sort_by_key(|e| e.function.addr);
    out
}

/// Constants held in registers along a straight run of code. Enough to pair
/// `adrp`+`add`/`ldr`, and to find the base of a jump table.
#[derive(Default, Clone)]
struct Consts {
    regs: HashMap<Reg, u64>,
    /// Return address pushed by `call next`, until the `pop` that reads it.
    pushed: Option<u64>,
}

/// The full-width register `r` is part of.
fn full(r: Reg) -> Reg {
    match r.class {
        RegClass::Gp8 | RegClass::Gp16 | RegClass::Gp32 => Reg::new(RegClass::Gp64, r.num),
        RegClass::Gp8High => Reg::new(RegClass::Gp64, r.num),
        RegClass::W => Reg::new(RegClass::X, r.num),
        _ => r,
    }
}

impl Consts {
    fn get(&self, r: Reg) -> Option<u64> {
        self.regs.get(&full(r)).copied()
    }

    fn mem(&self, m: &Mem) -> Option<u64> {
        if m.addr.is_some() {
            return m.addr;
        }
        if m.index.is_some() {
            return None;
        }
        Some(self.get(m.base?)?.wrapping_add(m.disp as u64))
    }

    /// The address `i` computes or touches, then the effect on registers.
    fn step(&mut self, image: &Image, i: &Insn) -> Option<(u64, RefKind)> {
        let m = &*i.mnemonic;
        let mut found = None;
        let mut value = None;
        match i.ops.as_slice() {
            [Operand::Reg(_), Operand::Addr(a), ..] => {
                if m == "adrp" || m == "adr" {
                    value = Some(*a);
                    if m == "adr" {
                        found = Some((*a, RefKind::Address));
                    }
                } else {
                    found = Some((*a, RefKind::Read));
                }
            }
            [Operand::Reg(_), Operand::Reg(b), Operand::Imm(n), rest @ ..] if m == "add" => {
                let n = if matches!(rest, [Operand::Shift("lsl", Some(12))]) {
                    n << 12
                } else {
                    *n
                };
                value = self.get(*b).map(|v| v.wrapping_add(n as u64));
                found = value.map(|v| (v, RefKind::Address));
            }
            [Operand::Reg(_), Operand::Mem(x)] if m == "lea" => {
                value = self.mem(x);
                found = value.map(|v| (v, RefKind::Address));
            }
            [Operand::Reg(_), Operand::Reg(b)] if m == "mov" => value = self.get(*b),
            [Operand::Reg(d), Operand::Imm(n)] if matches!(m, "mov" | "movabs") => {
                let v = if d.size() == 4 {
                    *n as u32 as u64
                } else {
                    *n as u64
                };
                value = Some(v);
                if image.region(v).is_some() && v >= 0x1_0000 {
                    found = Some((v, RefKind::Address));
                }
            }
            [Operand::Reg(_)] if m == "pop" => value = self.pushed.take(),
            [Operand::Reg(d), Operand::Imm(n)] if matches!(m, "add" | "sub") => {
                let n = if m == "sub" { n.wrapping_neg() } else { *n };
                let v = self.get(*d).map(|v| v.wrapping_add(n as u64));
                value = v.map(|v| if d.size() == 4 { v as u32 as u64 } else { v });
                found = value.map(|v| (v, RefKind::Address));
            }
            ops => {
                for (k, o) in ops.iter().enumerate() {
                    let Operand::Mem(x) = o else {
                        if let (Operand::Imm(n), true) =
                            (o, i.len >= 5 && matches!(m, "push" | "mov" | "cmp"))
                        {
                            if image.region(*n as u64).is_some() && *n >= 0x1_0000 {
                                found = Some((*n as u64, RefKind::Address));
                            }
                        }
                        continue;
                    };
                    if x.segment.is_some_and(|s| s.num >= 4) {
                        continue;
                    }
                    if let Some(a) = self.mem(x) {
                        let write = m.starts_with("st")
                            || (k == 0 && !matches!(m, "cmp" | "test" | "push" | "call" | "jmp"));
                        found = Some((a, if write { RefKind::Write } else { RefKind::Read }));
                    }
                }
            }
        }
        // Kill what the instruction writes; calls clobber everything volatile.
        if i.flow == Flow::Call && i.target == Some(i.next()) {
            self.pushed = i.target;
        } else if i.flow == Flow::Call {
            self.regs.retain(|r, _| match r.class {
                RegClass::X => (19..=28).contains(&r.num),
                _ => matches!(r.num, 3 | 5 | 12..=15),
            });
        } else if !matches!(m, "cmp" | "test" | "tst" | "cmn" | "push") && !m.starts_with("st") {
            if let Some(Operand::Reg(d)) = i.ops.first() {
                match value {
                    Some(v) => self.regs.insert(full(*d), v),
                    None => self.regs.remove(&full(*d)),
                };
            }
            if m.starts_with("ldp") || m == "xchg" {
                if let Some(Operand::Reg(d)) = i.ops.get(1) {
                    self.regs.remove(&full(*d));
                }
            }
        }
        found.filter(|(a, _)| image.region(*a).is_some())
    }
}

fn explore(image: &Image, addr: u64, known: &BTreeSet<u64>, noreturn: Ends) -> Explored {
    let arch = image.arch();
    let mut f = Function {
        addr,
        name: String::new(),
        named: false,
        blocks: Vec::new(),
        refs: Vec::new(),
        indirect_calls: 0,
        unresolved_jumps: 0,
        switches: Vec::new(),
        noreturn: false,
        thunk: None,
        bad: None,
    };
    let mut callees = Vec::new();
    let mut seen: BTreeMap<u64, Step> = BTreeMap::new();
    let mut leaders = BTreeSet::from([addr]);
    let mut work = VecDeque::from([(addr, Consts::default())]);
    // Exception landing pads: only unwinding reaches them.
    for &p in image.landing.get(&addr).into_iter().flatten() {
        if leaders.insert(p) {
            work.push_back((p, Consts::default()));
        }
    }
    let mut returns = false;
    // `jmp` to a known function is a tail call, unless it's a loop to itself.
    let external = |t: u64| t != addr && (known.contains(&t) || image.imports.contains_key(&t));

    while let Some((start, mut consts)) = work.pop_front() {
        let bytes = image.bytes(start);
        let mut va = start;
        // Recent instructions of this run, for jump-table recovery.
        let mut recent: Vec<Insn> = Vec::new();
        loop {
            if seen.contains_key(&va) {
                leaders.insert(va);
                break;
            }
            let insn = bytes
                .get((va - start) as usize..)
                .and_then(|b| disasm::decode(arch, b, va));
            let Some(mut i) = insn.filter(|_| seen.len() < MAX_INSNS) else {
                f.bad.get_or_insert(va);
                // Close the run so the block before it still exists.
                if let Some((_, e)) = seen.range_mut(..va).next_back().filter(|_| va != start) {
                    e.1 = true;
                }
                break;
            };
            let data = consts.step(image, &i);
            let mut succ = Vec::new();
            let mut ends = true;
            match i.flow {
                Flow::Next => ends = false,
                Flow::Stop => {}
                Flow::Return => returns = true,
                Flow::Call => {
                    ends = false;
                    let to = i.target.or_else(|| match data {
                        // `call [rip + slot]` reaches whatever the slot imports.
                        Some((a, RefKind::Read)) => image.through(a),
                        _ => None,
                    });
                    match to {
                        // `call next; pop reg`: position-independent x86
                        // reading its own address, not a call.
                        Some(t) if t == i.next() => {}
                        Some(t) => {
                            f.refs.push(Xref {
                                from: va,
                                func: addr,
                                to: t,
                                kind: RefKind::Call,
                            });
                            if image.is_code(t) && !image.imports.contains_key(&t) {
                                callees.push(t);
                            }
                            ends = noreturn.never(image, t);
                        }
                        None => f.indirect_calls += 1,
                    }
                }
                Flow::Branch => {
                    if let Some(t) = i.target {
                        if external(t) {
                            f.refs.push(Xref {
                                from: va,
                                func: addr,
                                to: t,
                                kind: RefKind::TailCall,
                            });
                            returns = true;
                        } else if image.is_code(t) {
                            succ.push((t, EdgeKind::BranchTaken));
                        }
                    }
                    succ.push((i.next(), EdgeKind::BranchNotTaken));
                }
                Flow::Jump => match i.target {
                    Some(t) if external(t) => {
                        f.refs.push(Xref {
                            from: va,
                            func: addr,
                            to: t,
                            kind: RefKind::TailCall,
                        });
                        returns |= !noreturn.never(image, t);
                    }
                    Some(t) if image.is_code(t) => succ.push((t, EdgeKind::Jump)),
                    Some(_) => {}
                    None => {
                        let slot = match data {
                            Some((a, RefKind::Read)) => Some(a),
                            // The load may be a few instructions back, as in
                            // AArch64's PLT: ldr x17, [x16, …]; add x16 …; br x17.
                            _ => recent
                                .iter()
                                .rev()
                                .take(3)
                                .find_map(|p| loaded_slot(p, &f.refs)),
                        }
                        .and_then(|a| image.through(a));
                        if let Some(a) = slot {
                            f.refs.push(Xref {
                                from: va,
                                func: addr,
                                to: a,
                                kind: RefKind::TailCall,
                            });
                            // A stub for abort or exit never returns either.
                            returns |= !noreturn.never(image, a);
                        } else {
                            let targets = jump_table(image, &i, &recent, &consts);
                            if targets.is_empty() {
                                // With no indexed load feeding it, this is a
                                // tail call through a pointer, not a switch.
                                if indexed(&i, &recent) {
                                    f.unresolved_jumps += 1;
                                } else {
                                    f.indirect_calls += 1;
                                }
                                returns = true;
                            }
                            let mut uniq = HashSet::new();
                            succ.extend(
                                targets
                                    .iter()
                                    .filter(|t| uniq.insert(**t))
                                    .map(|t| (*t, EdgeKind::Jump)),
                            );
                            if !targets.is_empty() {
                                f.switches.push((va, targets));
                            }
                        }
                    }
                },
            }
            if let Some((to, kind)) = data.filter(|_| i.flow == Flow::Next) {
                // `adrp`+`add` should be one reference, not two.
                f.refs.push(Xref {
                    from: va,
                    func: addr,
                    to,
                    kind,
                });
            }
            let mut next = i.next();
            // A delay slot runs before control leaves, so it belongs to this
            // block and carries the branch's edges.
            let slot = (ends && i.delay > 0)
                .then(|| bytes.get((next - start) as usize..))
                .flatten()
                .and_then(|b| disasm::decode(arch, b, next))
                .filter(|d| d.flow == Flow::Next && !seen.contains_key(&next));
            if let Some(d) = slot {
                seen.insert(va, (i.len, false, Vec::new()));
                for s in &mut succ {
                    if s.1 == EdgeKind::BranchNotTaken {
                        s.0 = d.next();
                    }
                }
                consts.step(image, &d);
                recent.push(i.clone());
                va = next;
                next = d.next();
                i = Insn { flow: i.flow, ..d };
            }
            for (t, k) in &succ {
                leaders.insert(*t);
                if *k != EdgeKind::BranchNotTaken {
                    work.push_back((*t, consts.clone()));
                }
            }
            seen.insert(va, (i.len, ends, succ));
            // Falling into another function's entry means the last call there
            // didn't return; don't swallow the neighbour.
            let falls = !ends || i.flow == Flow::Branch;
            if !falls || (next != addr && known.contains(&next) && i.flow != Flow::Branch) {
                if falls {
                    if let Some(e) = seen.get_mut(&va) {
                        e.1 = true;
                    }
                }
                break;
            }
            recent.push(i);
            va = next;
        }
    }

    // Cut the instruction stream into blocks.
    let mut cur: Option<Block> = None;
    for (&va, (len, ends, succ)) in &seen {
        if let Some(b) = cur.take() {
            if b.end != va || leaders.contains(&va) {
                let mut b = b;
                if b.end == va {
                    b.succ.push((va, EdgeKind::Fallthrough));
                }
                f.blocks.push(b);
            } else {
                cur = Some(b);
            }
        }
        let b = cur.get_or_insert(Block {
            start: va,
            end: va,
            insns: 0,
            succ: Vec::new(),
        });
        b.end = va + *len as u64;
        b.insns += 1;
        if *ends {
            b.succ = succ
                .iter()
                .filter(|(t, _)| seen.contains_key(t))
                .copied()
                .collect();
            f.blocks.extend(cur.take());
        }
    }
    f.blocks.extend(cur);
    f.refs.sort_by_key(|r| (r.from, r.kind));
    f.refs.dedup();
    f.noreturn = !returns && f.bad.is_none() && !f.blocks.is_empty();
    // A couple of instructions ending in a jump to an import is a PLT entry,
    // stub, or import thunk.
    // It must do nothing else: `malloc(n + 16)` as a tail call isn't a stub.
    let forwards = |i: &Insn| {
        matches!(i.ops.first(), Some(Operand::Reg(r)) if r.class == RegClass::X && matches!(r.num, 16 | 17))
            || i.mnemonic.starts_with("endbr")
            || matches!(&*i.mnemonic, "nop" | "bti")
            || matches!(i.flow, Flow::Jump)
    };
    if f.blocks.len() == 1 && f.insn_count() <= 5 {
        let run = decode_range(image, f.blocks[0].start, f.blocks[0].end);
        let to = f.refs.iter().find(|r| r.kind == RefKind::TailCall);
        if let Some(to) = to.map(|r| r.to).filter(|_| run.iter().all(forwards)) {
            // A stub that goes through a slot to what the library itself
            // exports bears its name, as one for an import does.
            let slot = run.last().is_some_and(|i| i.target.is_none());
            let own = || image.names.get(&to).filter(|_| slot);
            f.thunk = image.imports.get(&to).or_else(own).cloned();
        }
    }
    let known_name = image
        .imports
        .get(&addr)
        .or_else(|| image.names.get(&addr))
        .or(f.thunk.as_ref())
        .cloned();
    f.named = known_name.is_some();
    f.name = known_name.unwrap_or_else(|| format!("sub_{addr:x}"));
    if f.thunk.is_none() {
        f.thunk = image.imports.get(&addr).cloned();
    }
    Explored {
        function: f,
        callees,
    }
}

/// The slot the previous instruction loaded (`ldr x16, [x16, #off]; br x16`).
fn loaded_slot(prev: &Insn, refs: &[Xref]) -> Option<u64> {
    refs.iter()
        .rev()
        .take(4)
        .find(|r| r.from == prev.addr && r.kind == RefKind::Read)
        .map(|r| r.to)
}

/// Whether an indexed memory load could feed this jump.
fn indexed(jump: &Insn, recent: &[Insn]) -> bool {
    let table = |i: &Insn| {
        i.ops
            .iter()
            .any(|o| matches!(o, Operand::Mem(m) if m.index.is_some()))
    };
    table(jump)
        || recent
            .iter()
            .rev()
            .take(8)
            .any(|i| i.flow == Flow::Next && table(i))
}

/// Resolve `switch` dispatch: find the indexed load that feeds the jump, its
/// table, and the bound checked before it.
fn jump_table(image: &Image, jump: &Insn, recent: &[Insn], consts: &Consts) -> Vec<u64> {
    let window = &recent[recent.len().saturating_sub(24)..];
    // `cmp idx, N` guards the table: N+1 entries.
    let bound = window
        .iter()
        .rev()
        .find_map(|i| match (&*i.mnemonic, i.ops.as_slice()) {
            ("cmp" | "sub" | "subs", [.., Operand::Imm(n)]) if (1..2048).contains(n) => {
                Some(*n as u64 + 1)
            }
            _ => None,
        });
    let limit = bound.unwrap_or(512);
    // Registers are reused (`adrp x17` table, then `adr x17` anchor), so a
    // base is the value live at instruction `at`, not the last one seen.
    let base_of = |m: &Mem, at: usize| -> Option<u64> {
        match m.base {
            Some(b) => {
                let v = consts_before(image, &window[..at], b);
                Some(v.or_else(|| consts.get(b))?.wrapping_add(m.disp as u64))
            }
            None => Some(m.addr.unwrap_or(m.disp as u64)),
        }
    };
    let here = image.region(jump.addr);
    let valid = |t: u64| {
        here.is_some_and(|r| r.contains(t)) && (image.arch() != Arch::AArch64 || t & 3 == 0)
    };
    let collect = |f: &dyn Fn(u64) -> Option<u64>| -> Vec<u64> {
        let mut out = Vec::new();
        for i in 0..limit {
            match f(i).filter(|&t| valid(t)) {
                Some(t) => out.push(t),
                // A bad entry inside a known bound means this isn't the table.
                None if bound.is_some() => return Vec::new(),
                None => break,
            }
        }
        if out.len() < 2 {
            out.clear();
        }
        out
    };

    // jmp [table + idx*ptr]
    if let Some(Operand::Mem(m)) = jump.ops.first() {
        if let (Some(_), Some(t)) = (m.index, base_of(m, window.len())) {
            let p = image.ptr_size() as u64;
            return collect(&|i| image.ptr(t.wrapping_add(i * p)));
        }
        return Vec::new();
    }
    let Some((at, load, m)) =
        window
            .iter()
            .enumerate()
            .rev()
            .find_map(|(k, i)| match i.ops.as_slice() {
                [Operand::Reg(_), Operand::Mem(m)]
                    if m.index.is_some()
                        && (i.mnemonic == "add"
                            || i.mnemonic.starts_with("mov")
                            || i.mnemonic.starts_with("ldr")) =>
                {
                    Some((k, i, *m))
                }
                _ => None,
            })
    else {
        return Vec::new();
    };
    let Some(table) = base_of(&m, at) else {
        return Vec::new();
    };
    let width = m.size as u64;
    let signed = load.mnemonic.contains("rs") || load.mnemonic.contains("sx");
    let entry = |i: u64| -> Option<i64> {
        let b = image.bytes(table.wrapping_add(i * width));
        let v = b
            .get(..width as usize)?
            .iter()
            .rev()
            .fold(0u64, |a, &c| a << 8 | c as u64);
        let sh = 64 - 8 * width as u32;
        Some(if signed {
            ((v << sh) as i64) >> sh
        } else {
            v as i64
        })
    };
    // Pointer-sized entries are addresses unless something is added to them.
    let rebased = load.mnemonic == "add" || window[at + 1..].iter().any(|i| i.mnemonic == "add");
    if width == image.ptr_size() as u64 && !rebased {
        return collect(&|i| image.ptr(table.wrapping_add(i * width)));
    }
    // The load is relative: some later `add` applies a base and maybe a scale.
    let mut scale = 0;
    let mut anchor = None;
    // `add r, [r + 4*idx + table]` loads and rebases in one step.
    if let ("add", Some(Operand::Reg(r))) = (&*load.mnemonic, load.ops.first()) {
        anchor = consts_before(image, &window[..at], *r);
    }
    for (k, i) in window.iter().enumerate().skip(at + 1) {
        if let ("add", [Operand::Reg(_), rest @ ..]) = (&*i.mnemonic, i.ops.as_slice()) {
            for o in rest {
                match o {
                    Operand::Reg(r) => anchor = anchor.or(consts_before(image, &window[..k], *r)),
                    Operand::Shift(_, Some(s)) => scale = *s,
                    _ => {}
                }
            }
            if rest.len() == 1 {
                if let Some(Operand::Reg(r)) = i.ops.first() {
                    anchor = anchor.or(consts_before(image, &window[..k], *r));
                }
            }
        }
    }
    let base = anchor.unwrap_or(table);
    let narrow = image.ptr_size() == 4;
    collect(&|i| {
        let t = base.wrapping_add((entry(i)? << scale) as u64);
        Some(if narrow { t as u32 as u64 } else { t })
    })
}

/// The last constant loaded into `r` within `window`, replayed from scratch.
fn consts_before(image: &Image, window: &[Insn], r: Reg) -> Option<u64> {
    let mut c = Consts::default();
    let mut last = None;
    for i in window {
        c.step(image, i);
        last = c.get(r).or(last);
    }
    last
}
