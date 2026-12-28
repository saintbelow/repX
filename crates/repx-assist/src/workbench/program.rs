//! The whole program as one listing, as Ghidra's Listing shows it: every
//! section in address order, functions under their headers, and between them
//! the data: strings, pointers, typed data, padding, and bytes that nothing
//! explains.
//!
//! Rows are counted, not stored. The index holds one item for each block,
//! piece of data or run of bytes, with how many rows it takes, so any row of a
//! program of millions is found by a binary search, and only what is asked for
//! is decoded.

use super::shown::Shown;
use super::{addr, bytes_hex, hex, num, obj, text, Reply, Workbench};
use repx_core::analysis::{decode_range, Analysis, Block, Function};
use repx_core::disasm::Flow;
use repx_core::image::Region;
use repx_core::ir::EdgeKind;
use repx_core::types::Type;
use repx_core::{decompile, Json};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

/// Bytes to a row, where nothing says what they are.
const WIDTH: u64 = 16;
/// Rows in one reply.
const MAX_ROWS: u64 = 600;
/// A run of one value this long is folded into a row.
const LONG_RUN: usize = 48;
/// The shortest text taken for a string where nothing refers to it.
const MIN_TEXT: usize = 5;
/// Fields or elements shown when a structure or an array is opened.
const MAX_MEMBERS: usize = 4096;
/// A function's prototype is worked out for its header up to this many blocks.
const PROTO_BLOCKS: usize = 400;
/// Lanes beside the code for its jumps to run in; what doesn't fit in them
/// isn't drawn, and its operand still names where it goes.
const LANES: usize = 6;

/// What an item of the listing is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Kind {
    /// A section's header.
    Section(u32),
    /// A function's header: its prototype, then who refers to it.
    Function,
    /// A name, or a place that something refers to.
    Label,
    /// A comment on lines of its own, by its kind's place in `NOTES`.
    Note(u8),
    /// Instructions of a function (by its address).
    Code(u64),
    /// Instructions made by hand outside any function.
    Loose,
    /// A function's code while the function is folded.
    Folded(u64),
    /// Data with a type.
    Data,
    /// Text ending in a zero, in bytes or in UTF-16.
    Text(bool),
    /// An address of something in the program.
    Pointer,
    /// Padding up to an alignment.
    Align,
    /// Bytes that nothing explains.
    Bytes,
    /// A long run of one value.
    Fill(u8),
    /// Memory with nothing in the file: zeros once the program is loaded.
    Bare,
    /// A range the analyst folded away.
    Hidden,
}

impl Kind {
    /// Takes up memory: headers, labels and comments only sit at an address.
    pub(super) fn solid(self) -> bool {
        !matches!(
            self,
            Kind::Section(_) | Kind::Function | Kind::Label | Kind::Note(_)
        )
    }

    pub(super) fn code(self) -> bool {
        matches!(self, Kind::Code(_) | Kind::Loose | Kind::Folded(_))
    }

    pub(super) fn data(self) -> bool {
        matches!(self, Kind::Data | Kind::Text(_) | Kind::Pointer)
    }

    /// Bytes nothing explains, as Ghidra's "undefined".
    pub(super) fn undefined(self) -> bool {
        matches!(self, Kind::Bytes | Kind::Fill(_) | Kind::Bare)
    }
}

/// The comments that take rows of their own, in the order they show.
const NOTES: [&str; 4] = ["plate", "pre", "post", "function"];

#[derive(Clone, Copy, Debug)]
pub(super) struct Item {
    pub at: u64,
    /// One past the last byte; `at` itself for what takes no memory.
    pub end: u64,
    /// The first row, counted from the start of the program.
    pub first: u64,
    pub rows: u32,
    pub kind: Kind,
}

/// A jump inside a function, as a line beside its rows: the rows it leaves
/// and lands on, and the lane it runs in, 0 nearest the code.
#[derive(Clone, Copy, Debug)]
struct Jump {
    from: u64,
    to: u64,
    lane: u8,
    /// `l` back to an earlier row, `j` always taken, `c` on a condition.
    kind: &'static str,
}

/// The index, and what showing its rows worked out so far.
pub(super) struct Program {
    pub items: Vec<Item>,
    pub rows: u64,
    protos: Mutex<HashMap<u64, String>>,
    /// What tables of the program look up, made when one first asks.
    pub found: OnceLock<super::sheets::Found>,
    shown: Mutex<Vec<(u64, Arc<Shown>)>>,
    jumps: Mutex<HashMap<u64, Arc<Vec<Jump>>>>,
}

impl Program {
    /// A function's prototype, if it was worked out already.
    pub(super) fn known_proto(&self, f: u64) -> Option<String> {
        self.protos.lock().ok()?.get(&f).cloned()
    }

    /// The item that holds a row.
    fn item(&self, row: u64) -> Option<usize> {
        let i = self.items.partition_point(|i| i.first <= row);
        (row < self.rows && i > 0).then(|| i - 1)
    }

    /// The item whose memory includes an address.
    pub(super) fn at(&self, a: u64) -> Option<usize> {
        let mut i = self.items.partition_point(|i| i.at <= a);
        while i > 0 {
            i -= 1;
            let it = &self.items[i];
            if it.kind.solid() {
                return (a < it.end).then_some(i);
            }
        }
        None
    }

    /// The first item that belongs with item `i`: its label, its comments and
    /// its function's header.
    fn head(&self, mut i: usize) -> usize {
        let at = self.items[i].at;
        while i > 0 {
            let p = &self.items[i - 1];
            if p.at != at || p.kind.solid() || matches!(p.kind, Kind::Section(_)) {
                break;
            }
            i -= 1;
        }
        i
    }
}

/// A piece of memory something explains, before the gaps are filled in.
struct Piece {
    at: u64,
    end: u64,
    kind: Kind,
    /// Instructions, for code.
    insns: u32,
    /// Which wins where two start together.
    rank: u8,
}

/// Printable text at the start of `b` that a zero ends: its length.
fn text_len(b: &[u8]) -> Option<usize> {
    let n = b.iter().position(|&c| c == 0)?;
    let fine = |c: &u8| (0x20..0x7f).contains(c) || matches!(c, b'\n' | b'\t' | b'\r' | 0x1b);
    (n > 0 && b[..n].iter().all(fine)).then_some(n)
}

/// The same in UTF-16 (of characters below 0x80): its length in characters.
fn wide_len(b: &[u8]) -> Option<usize> {
    let mut n = 0;
    loop {
        match b.get(n * 2..n * 2 + 2)? {
            [0, 0] => return (n > 0).then_some(n),
            [c, 0] if (0x20..0x7f).contains(c) || matches!(c, b'\n' | b'\t' | b'\r') => n += 1,
            _ => return None,
        }
    }
}

/// Whether a section holds text and nothing else, by the names compilers and
/// linkers give those: there, text of any length is a string.
fn only_text(section: &str) -> bool {
    let n = section.rsplit(',').next().unwrap_or(section);
    n.starts_with(".rodata.str")
        || matches!(
            n,
            "__cstring"
                | "__objc_methname"
                | "__objc_classname"
                | "__objc_methtype"
                | "__oslogstring"
                | ".comment"
                | ".interp"
                | ".dynstr"
                | ".strtab"
                | ".shstrtab"
        )
}

/// A function's prototype as the pseudo-C writes it; its name where it has no
/// code of its own, or so much that decompiling it takes a while.
fn proto_of(a: &Analysis, f: &Function) -> String {
    if f.blocks.is_empty() || f.blocks.len() > PROTO_BLOCKS || f.thunk.is_some() {
        return f.name.clone();
    }
    decompile::decompile(a, f)
        .lines
        .iter()
        .find(|l| l.text.contains('(') && !l.text.starts_with("//"))
        .map_or_else(|| f.name.clone(), |l| l.text.trim().to_string())
}

/// Rows that `[at, end)` takes, sixteen bytes to a row on round addresses.
fn byte_rows(at: u64, end: u64) -> u32 {
    if end <= at {
        return 0;
    }
    ((end - 1) / WIDTH - at / WIDTH + 1).min(u64::from(u32::MAX)) as u32
}

impl Workbench {
    /// The index of the whole program, made when first asked for and kept
    /// until something changes.
    pub(super) fn program(&mut self) -> Arc<Program> {
        if let Some(p) = &self.listing {
            return p.clone();
        }
        let p = Arc::new(self.index());
        self.listing = Some(p.clone());
        p
    }

    /// What an address without a name is called: `loc_…` in code and `g_…`
    /// in data, as the listing and the pseudo-C write them.
    pub(super) fn label(&self, a: u64) -> String {
        match self.a.name_of(a) {
            Some(n) => n.to_string(),
            None if self.a.image.is_code(a) => format!("loc_{a:x}"),
            None => format!("g_{a:x}"),
        }
    }

    /// Whether a value read from data is an address in the program. Programs
    /// that load at 0 have small addresses, which ordinary numbers look like,
    /// so there something must be known to start at it.
    fn points(&self, v: u64, low: bool, labels: &BTreeSet<u64>) -> bool {
        let im = &self.a.image;
        v != 0
            && im.region(v).is_some_and(|r| !r.code || im.may_start(v))
            && (!low || self.a.functions.contains_key(&v) || labels.contains(&v))
    }

    fn index(&self) -> Program {
        let im = &self.a.image;
        let lib = &self.a.types.lib;

        // Everything that is explained, by address.
        let mut pieces: Vec<Piece> = Vec::new();
        let mut landings: BTreeSet<u64> = BTreeSet::new();
        for f in self.a.functions.values() {
            for b in &f.blocks {
                pieces.push(Piece {
                    at: b.start,
                    end: b.end,
                    kind: Kind::Code(f.addr),
                    insns: b.insns,
                    rank: 0,
                });
                for (t, k) in &b.succ {
                    // Falling through needs no label; a jump does.
                    if !matches!(k, EdgeKind::Fallthrough | EdgeKind::BranchNotTaken) {
                        landings.insert(*t);
                    }
                }
            }
        }
        for &c in &self.project.code {
            let run = self.loose_code(c);
            if let (Some(a), Some(z)) = (run.first(), run.last()) {
                pieces.push(Piece {
                    at: a.addr,
                    end: z.next(),
                    kind: Kind::Loose,
                    insns: run.len() as u32,
                    rank: 1,
                });
            }
        }
        for (&a, ty) in &self.a.types.data {
            let size = lib.size_of(ty).unwrap_or(1).max(1);
            pieces.push(Piece {
                at: a,
                end: a.saturating_add(size),
                kind: Kind::Data,
                insns: 0,
                rank: 2,
            });
        }
        for (&a, &n) in &self.project.aligns {
            if n > 0 {
                pieces.push(Piece {
                    at: a,
                    end: a.saturating_add(n - a % n),
                    kind: Kind::Align,
                    insns: 0,
                    rank: 3,
                });
            }
        }
        // What the loader writes is an address, whatever it reads as.
        let word = im.ptr_size() as u64;
        pieces.extend(im.pointers.iter().map(|&at| Piece {
            at,
            end: at.saturating_add(word),
            kind: Kind::Pointer,
            insns: 0,
            rank: 4,
        }));
        // Text that no zero ends.
        pieces.extend(
            im.texts
                .iter()
                .filter(|t| t.1.fine())
                .map(|(&at, t)| Piece {
                    at,
                    end: at + u64::from(t.len),
                    kind: Kind::Text(false),
                    insns: 0,
                    rank: 5,
                }),
        );
        // Names, and what something refers to.
        let mut labels: BTreeSet<u64> = im.names.keys().copied().collect();
        labels.extend(im.imports.keys().copied());
        labels.extend(self.project.names.keys().copied());
        labels.extend(self.a.functions.keys().copied());
        for &a in self.a.xrefs.keys() {
            if im.region(a).is_none() {
                continue;
            }
            labels.insert(a);
            if im.texts.contains_key(&a) || (im.is_code(a) && self.a.function_at(a).is_some()) {
                continue;
            }
            let wide = im.string(a).is_none();
            let n = if wide {
                wide_len(im.bytes(a)).filter(|n| *n > 1).map(|n| n * 2 + 2)
            } else {
                text_len(im.bytes(a)).filter(|n| *n > 1).map(|n| n + 1)
            };
            let n = n.map(|n| a + n as u64);
            if let Some(end) = n.filter(|e| im.pointer_in(a, *e).is_none()) {
                pieces.push(Piece {
                    at: a,
                    end,
                    kind: Kind::Text(wide),
                    insns: 0,
                    rank: 5,
                });
            }
        }
        pieces.sort_by_key(|p| (p.at, p.rank, std::cmp::Reverse(p.end)));

        // Places a run of code or bytes must stop, so that something can show
        // there: comments with rows of their own, and folded ranges.
        let mut stops: BTreeSet<u64> = BTreeSet::new();
        for k in NOTES {
            stops.extend(self.project.notes.get(k).into_iter().flat_map(|m| m.keys()));
        }
        for (&s, &e) in &self.project.hidden {
            stops.extend([s, e]);
        }

        let mut w = Walk {
            wb: self,
            labels: &labels,
            landings: &landings,
            stops: &stops,
            low: im.regions.iter().any(|r| r.va < 0x1_0000),
            items: Vec::new(),
        };
        let mut done = 0u64;
        let mut p = 0;
        for (n, r) in im.regions.iter().enumerate() {
            w.push(r.va, r.va, 1, Kind::Section(n as u32));
            let mut cur = r.va.max(done);
            let end = r.va.saturating_add(r.size);
            while p < pieces.len() && pieces[p].at < cur {
                p += 1;
            }
            while let Some(x) = pieces.get(p).filter(|x| x.at < end) {
                p += 1;
                if x.at < cur {
                    continue; // inside something already shown
                }
                w.gap(r, cur, x.at);
                let e = x.end.min(end);
                match x.kind {
                    Kind::Code(f) => w.code(f, x.at, e, x.insns),
                    k => {
                        w.above(x.at);
                        let rows = match k {
                            Kind::Loose => x.insns,
                            Kind::Data => 1 + self.open_members(x.at),
                            _ => 1,
                        };
                        w.push(x.at, e, rows, k);
                        w.below(x.at);
                    }
                }
                cur = e;
            }
            w.gap(r, cur, end);
            done = done.max(end);
        }
        let mut items = w.items;
        self.hide_ranges(&mut items);
        let mut rows = 0u64;
        for i in &mut items {
            i.first = rows;
            rows += u64::from(i.rows);
        }
        Program {
            items,
            rows,
            protos: Mutex::new(HashMap::new()),
            found: OnceLock::new(),
            shown: Mutex::new(Vec::new()),
            jumps: Mutex::new(HashMap::new()),
        }
    }

    /// Put one row in place of what the analyst folded away.
    fn hide_ranges(&self, items: &mut Vec<Item>) {
        for (&s, &e) in &self.project.hidden {
            let from = items.partition_point(|i| i.at < s);
            let to = items.partition_point(|i| i.at < e);
            // Section headers stay where they are.
            let mut kept: Vec<Item> = items[from..to]
                .iter()
                .filter(|i| matches!(i.kind, Kind::Section(_)))
                .copied()
                .collect();
            if kept.len() == to - from {
                continue;
            }
            kept.push(Item {
                at: s,
                end: e,
                first: 0,
                rows: 1,
                kind: Kind::Hidden,
            });
            items.splice(from..to, kept);
        }
    }

    /// Whether a function's code is folded under its header.
    fn folded(&self, f: u64) -> bool {
        self.fold_all != self.folds.contains(&f)
    }

    /// The fields of a structure or the elements of an array, one level deep.
    fn members(&self, ty: &Type) -> Vec<(String, Type, u64)> {
        let lib = &self.a.types.lib;
        match lib.resolve(ty) {
            Type::Record(i) => {
                let lay = lib.layout(*i);
                lib.records[*i]
                    .fields
                    .iter()
                    .enumerate()
                    .take(MAX_MEMBERS)
                    .map(|(k, f)| {
                        let at = lay.and_then(|l| l.fields.get(k)).map_or(0, |p| p.offset());
                        (f.name.clone().unwrap_or_default(), f.ty.clone(), at)
                    })
                    .collect()
            }
            Type::Array(t, n) => {
                let step = lib.size_of(t).unwrap_or(1).max(1);
                let n = n.unwrap_or(0).min(MAX_MEMBERS as u64);
                (0..n)
                    .map(|k| (format!("[{k}]"), (**t).clone(), k * step))
                    .collect()
            }
            _ => Vec::new(),
        }
    }

    /// Rows that opened data at an address takes under its own.
    fn open_members(&self, at: u64) -> u32 {
        if !self.opened.contains(&at) {
            return 0;
        }
        self.a
            .types
            .data
            .get(&at)
            .map_or(0, |t| self.members(t).len() as u32)
    }

    /// `{"do":"rows","from":0,"count":200}`: rows of the whole program from
    /// one on. Each says what it is in `w`: `sec`, `fn` and `fnx` (a
    /// function's two header rows), `label`, `note`, `insn` (with the fields
    /// a function's instructions have), `folded`, `data`, `field`, `str`,
    /// `ptr`, `align`, `bytes`, `fill`, `bss` or `hidden`. With them, `jumps`
    /// lists the jumps that touch these rows, as `[from, to, lane, kind]`
    /// with rows counted over the whole program, and `fns` names the
    /// functions the rows belong to.
    pub(super) fn rows(&mut self, r: &Json) -> Reply {
        let p = self.program();
        let from = r.get("from").and_then(Json::as_u64).unwrap_or(0);
        let count = r
            .get("count")
            .and_then(Json::as_u64)
            .unwrap_or(200)
            .clamp(1, MAX_ROWS);
        let mut out = Vec::new();
        let mut funcs: BTreeSet<u64> = BTreeSet::new();
        let end = from.saturating_add(count).min(p.rows);
        if let Some(mut i) = p.item(from) {
            let mut row = from;
            while row < end {
                let Some(it) = p.items.get(i) else { break };
                let skip = (row - it.first) as usize;
                let take = (end - row).min(u64::from(it.rows) - skip as u64) as usize;
                self.show_item(&p, it, skip, take, r, &mut out);
                match it.kind {
                    Kind::Code(f) | Kind::Folded(f) => funcs.insert(f),
                    Kind::Function => funcs.insert(it.at),
                    _ => false,
                };
                row += take as u64;
                i += 1;
            }
        }
        let functions = || funcs.iter().filter_map(|f| self.a.functions.get(f));
        let mut jumps = Vec::new();
        for f in functions() {
            for j in self.jumps(&p, f).iter() {
                if j.from.min(j.to) < end && j.from.max(j.to) >= from {
                    jumps.push(Json::Array(vec![
                        Json::U64(j.from),
                        Json::U64(j.to),
                        Json::U64(u64::from(j.lane)),
                        Json::str(j.kind),
                    ]));
                }
            }
        }
        let names = functions()
            .map(|f| (format!("0x{:x}", f.addr), Json::str(f.name.clone())))
            .collect();
        Ok(obj(vec![
            ("total", Json::U64(p.rows)),
            ("from", Json::U64(from)),
            ("rows", Json::Array(out)),
            ("jumps", Json::Array(jumps)),
            ("fns", Json::Object(names)),
        ]))
    }

    /// The jumps inside a function, each in a lane beside the code that no
    /// other jump there runs in; the shortest sit nearest the code. Worked
    /// out for the whole function, so a line keeps its lane however the
    /// listing is scrolled.
    fn jumps(&self, p: &Program, f: &Function) -> Arc<Vec<Jump>> {
        if let Ok(m) = p.jumps.lock() {
            if let Some(j) = m.get(&f.addr) {
                return j.clone();
            }
        }
        let row = |a: u64| {
            let it = &p.items[p.at(a)?];
            matches!(it.kind, Kind::Code(_) | Kind::Hidden).then(|| self.row_in(it, a))
        };
        let starts: BTreeSet<u64> = f.blocks.iter().map(|b| b.start).collect();
        let mut out: Vec<Jump> = Vec::new();
        for b in f.blocks.iter().filter(|_| !self.folded(f.addr)) {
            let run = self.a.insns(b);
            let Some(last) = run.last() else { continue };
            let Some(t) = last.target.filter(|t| starts.contains(t)) else {
                continue;
            };
            if !matches!(last.flow, Flow::Jump | Flow::Branch) {
                continue;
            }
            if let (Some(from), Some(to)) = (row(last.addr), row(t)) {
                let kind = match last.flow {
                    _ if to <= from => "l",
                    Flow::Jump => "j",
                    _ => "c",
                };
                out.push(Jump {
                    from,
                    to,
                    lane: 0,
                    kind,
                });
            }
        }
        out.sort_by_key(|j| (j.from.abs_diff(j.to), j.from));
        // What each lane holds, by first row: lanes never hold two jumps on
        // one row, so the last to start before a jump ends is the one to ask.
        let mut held: Vec<BTreeMap<u64, u64>> = vec![BTreeMap::new(); LANES];
        out.retain_mut(|j| {
            let (lo, hi) = (j.from.min(j.to), j.from.max(j.to));
            let free = held.iter().position(|l| {
                let last = l.range(..=hi).next_back();
                last.map_or(true, |(_, end)| *end < lo)
            });
            if let Some(k) = free {
                held[k].insert(lo, hi);
                j.lane = k as u8;
            }
            free.is_some()
        });
        let out = Arc::new(out);
        if let Ok(mut m) = p.jumps.lock() {
            m.insert(f.addr, out.clone());
        }
        out
    }

    /// `{"do":"row-at","addr":…}`: the row that shows an address, and the
    /// first row that belongs with it (a function's header, a label).
    pub(super) fn row_at(&mut self, r: &Json) -> Reply {
        let a = addr(r, "addr")?;
        let p = self.program();
        let i = p
            .at(a)
            .ok_or_else(|| format!("nothing is mapped at 0x{a:x}"))?;
        let it = &p.items[i];
        Ok(obj(vec![
            ("addr", hex(a)),
            ("row", Json::U64(self.row_in(it, a))),
            ("head", Json::U64(p.items[p.head(i)].first)),
            ("total", Json::U64(p.rows)),
        ]))
    }

    /// The row of an item that shows an address in it.
    fn row_in(&self, it: &Item, a: u64) -> u64 {
        let k = match it.kind {
            Kind::Code(_) | Kind::Loose => {
                let run = decode_range(&self.a.image, it.at, it.end);
                run.partition_point(|i| i.next() <= a) as u64
            }
            Kind::Bytes => a / WIDTH - it.at / WIDTH,
            Kind::Data if it.rows > 1 => self.a.types.data.get(&it.at).map_or(0, |t| {
                let m = self.members(t);
                let k = m.partition_point(|f| it.at + f.2 <= a) as u64;
                if a == it.at {
                    0
                } else {
                    k
                }
            }),
            _ => 0,
        };
        it.first + k.min(u64::from(it.rows).saturating_sub(1))
    }

    /// `{"do":"rows-of","addrs":[…]}`: which row shows each address (null
    /// where nothing is mapped), for marks beside the listing.
    pub(super) fn rows_of(&mut self, r: &Json) -> Reply {
        let p = self.program();
        let list = r.get("addrs").and_then(Json::as_array).unwrap_or(&[]);
        let rows = list
            .iter()
            .take(20_000)
            .map(|v| {
                let a = v
                    .as_u64()
                    .or_else(|| super::more::number(v.as_str()?))
                    .and_then(|a| p.at(a).map(|i| self.row_in(&p.items[i], a)));
                a.map_or(Json::Null, Json::U64)
            })
            .collect();
        Ok(obj(vec![
            ("total", Json::U64(p.rows)),
            ("rows", Json::Array(rows)),
        ]))
    }

    /// `{"do":"fold","addr":…,"on":true}`: open or close a structure, an
    /// array or a function's code in the listing; without `on` the other way
    /// from now, and with `"all":"functions"` or `"all":"data"` every one.
    /// This is how the listing looks, not an edit.
    pub(super) fn fold(&mut self, r: &Json) -> Reply {
        let on = r.get("on").and_then(Json::as_bool);
        match text(r, "all") {
            "functions" => {
                self.fold_all = on.unwrap_or(!self.fold_all);
                self.folds.clear();
            }
            "data" => {
                if on.unwrap_or(!self.opened.is_empty()) {
                    self.opened.clear();
                } else {
                    let open = |t: &Type| !self.members(t).is_empty();
                    self.opened = self
                        .a
                        .types
                        .data
                        .iter()
                        .filter(|(_, t)| open(t))
                        .map(|(a, _)| *a)
                        .collect();
                }
            }
            "" => {
                let a = addr(r, "addr")?;
                if self.a.types.data.contains_key(&a) {
                    let open = on.map_or(!self.opened.contains(&a), |c| !c);
                    if open {
                        let some = self
                            .a
                            .types
                            .data
                            .get(&a)
                            .is_some_and(|t| !self.members(t).is_empty());
                        if !some {
                            return Err(format!("the data at 0x{a:x} has no parts to open"));
                        }
                        self.opened.insert(a);
                    } else {
                        self.opened.remove(&a);
                    }
                } else {
                    let f = self.func_of(a)?;
                    let close = on.unwrap_or(!self.folded(f));
                    if close == self.fold_all {
                        self.folds.remove(&f);
                    } else {
                        self.folds.insert(f);
                    }
                }
            }
            k => return Err(format!("can't fold every {k:?}: functions or data")),
        }
        self.listing = None;
        let p = self.program();
        Ok(obj(vec![("total", Json::U64(p.rows))]))
    }

    /// `{"do":"overview","bins":600}`: what each part of the listing holds,
    /// top to bottom, for the strip beside it: `f` functions, `i` import
    /// stubs, `c` other code, `d` data, `s` strings, `p` pointers, `u`
    /// bytes nothing explains and `z` runs of one value or nothing stored.
    /// With them, where each section starts, and the rows bookmarked.
    pub(super) fn overview(&mut self, r: &Json) -> Reply {
        let p = self.program();
        let bins = r
            .get("bins")
            .and_then(Json::as_u64)
            .unwrap_or(600)
            .clamp(16, 4096);
        let mut cells = String::new();
        if p.rows > 0 {
            for b in 0..bins {
                // The item in the middle of the bin says what it is.
                let row = (p.rows * (2 * b + 1) / (2 * bins)).min(p.rows - 1);
                let mut i = p.item(row).unwrap_or(0);
                while i + 1 < p.items.len() && !p.items[i].kind.solid() {
                    i += 1;
                }
                cells.push(match p.items[i].kind {
                    Kind::Code(f) | Kind::Folded(f) => {
                        if self.a.functions.get(&f).is_some_and(|f| f.thunk.is_some()) {
                            'i'
                        } else {
                            'f'
                        }
                    }
                    Kind::Loose => 'c',
                    Kind::Text(_) => 's',
                    Kind::Pointer => 'p',
                    Kind::Data => 'd',
                    Kind::Bytes | Kind::Align | Kind::Hidden => 'u',
                    _ => 'z',
                });
            }
        }
        let sections = p
            .items
            .iter()
            .filter_map(|i| match i.kind {
                Kind::Section(n) => {
                    let g = &self.a.image.regions[n as usize];
                    Some(obj(vec![
                        ("name", Json::str(g.name.clone())),
                        ("addr", hex(i.at)),
                        ("row", Json::U64(i.first)),
                        ("size", Json::U64(g.size)),
                        ("off", hex(g.off as u64)),
                        ("len", num(g.len)),
                    ]))
                }
                _ => None,
            })
            .collect();
        let marks = |m: &BTreeMap<u64, String>| {
            let row = |a: &u64| p.at(*a).map(|i| Json::U64(self.row_in(&p.items[i], *a)));
            Json::Array(m.keys().filter_map(row).take(5000).collect())
        };
        Ok(obj(vec![
            ("total", Json::U64(p.rows)),
            ("cells", Json::str(cells)),
            ("sections", Json::Array(sections)),
            ("bookmarks", marks(&self.project.bookmarks)),
        ]))
    }

    /// A function's prototype as the pseudo-C writes it, or its name where
    /// working it out would keep the listing waiting.
    fn proto(&self, p: &Program, f: &Function) -> String {
        if let Some(t) = p.known_proto(f.addr) {
            return t;
        }
        let t = proto_of(&self.a, f);
        if let Ok(mut m) = p.protos.lock() {
            m.insert(f.addr, t.clone());
        }
        t
    }

    /// Work out the prototypes of functions that nobody asked for yet, on
    /// every CPU, for about `patience`: how many are left.
    pub(super) fn protos(&self, p: &Program, of: &BTreeSet<u64>, patience: Duration) -> usize {
        let todo: Vec<&Function> = match p.protos.lock() {
            Ok(m) => of
                .iter()
                .filter(|f| !m.contains_key(f))
                .filter_map(|f| self.a.functions.get(f))
                .collect(),
            Err(_) => return 0,
        };
        // A page in a browser has one thread, and no clock here: it does a
        // few at a time.
        let alone = cfg!(target_family = "wasm");
        let begun = (!alone).then(Instant::now);
        let enough = |n: usize| begun.map_or(n >= 8, |b| b.elapsed() >= patience);
        let (a, next, done) = (&self.a, AtomicUsize::new(0), AtomicUsize::new(0));
        let work = || {
            while !enough(done.load(Ordering::Relaxed)) {
                let Some(f) = todo.get(next.fetch_add(1, Ordering::Relaxed)) else {
                    break;
                };
                let t = proto_of(a, f);
                if let Ok(mut m) = p.protos.lock() {
                    m.insert(f.addr, t);
                }
                done.fetch_add(1, Ordering::Relaxed);
            }
        };
        let cpus = std::thread::available_parallelism().map_or(1, |n| n.get());
        if alone || cpus.min(todo.len()) < 2 {
            work();
        } else {
            std::thread::scope(|s| {
                for _ in 0..cpus.min(8).min(todo.len()) {
                    s.spawn(work);
                }
            });
        }
        todo.len() - done.into_inner()
    }

    /// What showing a function's instructions needs, kept for the few
    /// functions last on screen.
    fn kept_shown(&self, p: &Program, f: &Function, r: &Json) -> Arc<Shown> {
        let Ok(mut kept) = p.shown.lock() else {
            return Arc::new(self.shown(f, r));
        };
        if let Some(k) = kept.iter().find(|k| k.0 == f.addr && k.1.same_look(r)) {
            return k.1.clone();
        }
        let s = Arc::new(self.shown(f, r));
        if kept.len() >= 32 {
            kept.remove(0);
        }
        kept.push((f.addr, s.clone()));
        s
    }

    /// Who refers to an address: how many, and the first few with where they
    /// are; `jumps` adds the function's own jumps, which analysis doesn't
    /// count as references.
    fn referrers(&self, a: u64, inside: Option<&Function>) -> (usize, Json) {
        let mut from: Vec<(u64, &str)> = self
            .a
            .xrefs_to(a)
            .iter()
            .map(|x| (x.from, x.kind.label()))
            .collect();
        if let Some(f) = inside {
            for b in &f.blocks {
                let lands = b.succ.iter().any(|(t, k)| {
                    *t == a && !matches!(k, EdgeKind::Fallthrough | EdgeKind::BranchNotTaken)
                });
                if lands {
                    if let Some(i) = self.a.insns(b).last() {
                        from.push((i.addr, "jump"));
                    }
                }
            }
        }
        from.sort_unstable();
        from.dedup();
        let n = from.len();
        let rows = from
            .into_iter()
            .take(6)
            .map(|(x, k)| {
                obj(vec![
                    ("a", hex(x)),
                    ("where", Json::str(self.place(x))),
                    ("kind", Json::str(k)),
                ])
            })
            .collect();
        (n, Json::Array(rows))
    }

    /// Rows `[skip, skip + take)` of an item.
    fn show_item(
        &self,
        p: &Program,
        it: &Item,
        skip: usize,
        take: usize,
        r: &Json,
        out: &mut Vec<Json>,
    ) {
        let im = &self.a.image;
        let from = out.len();
        let stored = |at: u64, n: usize| {
            let b = im.bytes(at);
            bytes_hex(&b[..n.min(b.len())])
        };
        let size = it.end.saturating_sub(it.at);
        match it.kind {
            Kind::Section(n) => {
                let g = &im.regions[n as usize];
                out.push(obj(vec![
                    ("w", Json::str("sec")),
                    ("a", hex(g.va)),
                    ("name", Json::str(g.name.clone())),
                    ("size", Json::U64(g.size)),
                    ("perms", Json::str(g.perms.to_string())),
                    ("off", hex(g.off as u64)),
                    ("len", num(g.len)),
                    ("code", Json::Bool(g.code)),
                ]));
            }
            Kind::Function => {
                let Some(f) = self.a.functions.get(&it.at) else {
                    return;
                };
                let (refs, who) = self.referrers(f.addr, None);
                let mut head = vec![
                    ("w", Json::str("fn")),
                    ("a", hex(f.addr)),
                    ("name", Json::str(f.name.clone())),
                    ("proto", Json::str(self.proto(p, f))),
                    ("folded", Json::Bool(self.folded(f.addr))),
                ];
                if f.thunk.is_some() {
                    head.push(("thunk", Json::Bool(true)));
                }
                if let Some(c) = self.project.fcolors.get(&f.addr) {
                    head.push(("col", Json::str(c.clone())));
                }
                if let Some(t) = self.project.tags.get(&f.addr) {
                    let all = t.iter().map(|x| Json::str(x.clone())).collect();
                    head.push(("tags", Json::Array(all)));
                }
                let more = vec![
                    ("w", Json::str("fnx")),
                    ("a", hex(f.addr)),
                    ("refs", num(refs)),
                    ("from", who),
                    ("size", Json::U64(f.size())),
                    ("insns", num(f.insn_count())),
                    ("blocks", num(f.blocks.len())),
                    ("noreturn", Json::Bool(f.noreturn)),
                ];
                out.extend([obj(head), obj(more)].into_iter().skip(skip).take(take));
            }
            Kind::Label => {
                let inside = im.is_code(it.at).then(|| self.owner(it.at)).flatten();
                let (refs, who) = self.referrers(it.at, inside);
                out.push(obj(vec![
                    ("w", Json::str("label")),
                    ("a", hex(it.at)),
                    ("name", Json::str(self.label(it.at))),
                    ("named", Json::Bool(self.a.name_of(it.at).is_some())),
                    ("refs", num(refs)),
                    ("from", who),
                ]));
            }
            Kind::Note(k) => {
                let kind = NOTES[k as usize];
                let t = self.project.notes.get(kind).and_then(|m| m.get(&it.at));
                out.extend(t.into_iter().flat_map(|t| {
                    t.lines().skip(skip).take(take).map(|l| {
                        obj(vec![
                            ("w", Json::str("note")),
                            ("a", hex(it.at)),
                            ("kind", Json::str(kind)),
                            ("text", Json::str(l)),
                        ])
                    })
                }));
            }
            Kind::Code(fa) => {
                let Some(f) = self.a.functions.get(&fa) else {
                    return;
                };
                let cx = self.kept_shown(p, f, r);
                let run = decode_range(im, it.at, it.end);
                for i in run.iter().skip(skip).take(take) {
                    let mut j = self.insn(f, i, &cx);
                    if let Json::Object(v) = &mut j {
                        v.push(("w".into(), Json::str("insn")));
                        v.push(("fn".into(), hex(fa)));
                    }
                    out.push(j);
                }
            }
            Kind::Loose => {
                let f = Function {
                    addr: it.at,
                    name: String::new(),
                    named: false,
                    blocks: vec![Block {
                        start: it.at,
                        end: it.end,
                        insns: it.rows,
                        succ: Vec::new(),
                    }],
                    refs: Vec::new(),
                    indirect_calls: 0,
                    unresolved_jumps: 0,
                    switches: Vec::new(),
                    noreturn: false,
                    thunk: None,
                    bad: None,
                };
                let cx = self.shown(&f, r);
                let run = decode_range(im, it.at, it.end);
                for i in run.iter().skip(skip).take(take) {
                    let mut j = self.insn(&f, i, &cx);
                    if let Json::Object(v) = &mut j {
                        v.push(("w".into(), Json::str("insn")));
                    }
                    out.push(j);
                }
            }
            Kind::Folded(f) => out.push(obj(vec![
                ("w", Json::str("folded")),
                ("a", hex(it.at)),
                ("end", hex(it.end)),
                ("fn", hex(f)),
                ("size", Json::U64(size)),
            ])),
            Kind::Data => self.show_data(it, skip, take, out),
            Kind::Text(wide) => {
                let b = im.bytes(it.at);
                let b = &b[..(size as usize).min(b.len())];
                let v = if wide {
                    let units: Vec<u16> = b
                        .chunks_exact(2)
                        .map(|c| u16::from_le_bytes([c[0], c[1]]))
                        .take_while(|c| *c != 0)
                        .collect();
                    String::from_utf16_lossy(&units)
                } else {
                    let n = b.iter().position(|c| *c == 0).unwrap_or(b.len());
                    String::from_utf8_lossy(&b[..n]).into_owned()
                };
                let shown: String = v.chars().take(400).collect();
                out.push(obj(vec![
                    ("w", Json::str("str")),
                    ("a", hex(it.at)),
                    ("b", Json::str(stored(it.at, WIDTH as usize))),
                    ("size", Json::U64(size)),
                    ("chars", num(v.chars().count())),
                    ("v", Json::str(format!("{shown:?}"))),
                    ("ty", Json::str(if wide { "utf-16" } else { "string" })),
                ]));
            }
            Kind::Pointer => {
                let (to, v) = self.leads(it.at);
                let mut row = vec![
                    ("w", Json::str("ptr")),
                    ("a", hex(it.at)),
                    ("b", Json::str(stored(it.at, size as usize))),
                    ("size", Json::U64(size)),
                    ("v", Json::str(v)),
                    ("ty", Json::str("pointer")),
                ];
                row.extend(to.map(|t| ("to", hex(t))));
                out.push(obj(row));
            }
            Kind::Bytes => {
                let first = it.at / WIDTH + skip as u64;
                for k in first..first + take as u64 {
                    let a = (k * WIDTH).max(it.at);
                    let e = ((k + 1) * WIDTH).min(it.end);
                    out.push(obj(vec![
                        ("w", Json::str("bytes")),
                        ("a", hex(a)),
                        ("b", Json::str(stored(a, (e - a) as usize))),
                    ]));
                }
            }
            Kind::Align | Kind::Fill(_) | Kind::Bare | Kind::Hidden => {
                let w = match it.kind {
                    Kind::Align => "align",
                    Kind::Fill(_) => "fill",
                    Kind::Bare => "bss",
                    _ => "hidden",
                };
                let mut v = vec![
                    ("w", Json::str(w)),
                    ("a", hex(it.at)),
                    ("end", hex(it.end)),
                    ("size", Json::U64(size)),
                ];
                if let Kind::Fill(b) = it.kind {
                    v.push(("v", Json::str(format!("{b:02x}"))));
                }
                out.push(obj(v));
            }
        }
        // What every kind of row can carry: a bookmark, a colour, a comment.
        for j in &mut out[from..] {
            let Json::Object(v) = j else { continue };
            let Some(a) = v
                .iter()
                .find(|x| x.0 == "a")
                .and_then(|x| x.1.as_str())
                .and_then(super::more::number)
            else {
                continue;
            };
            let has = |k: &str| v.iter().any(|x| x.0 == k);
            let head = has("proto") || !it.kind.solid();
            let mut extra: Vec<(String, Json)> = Vec::new();
            if !head {
                if let Some(t) = self.project.bookmarks.get(&a) {
                    extra.push(("mark".into(), Json::str(t.clone())));
                }
                if !has("n") {
                    if let Some(c) = self.project.comments.get(&a) {
                        extra.push(("n".into(), Json::str(c.clone())));
                    }
                }
                if !has("r") {
                    let rep = self.project.notes.get("repeatable");
                    if let Some(c) = rep.and_then(|m| m.get(&a)) {
                        extra.push(("r".into(), Json::str(c.clone())));
                    }
                }
                if !has("col") {
                    if let Some(c) = self.project.colors.get(&a) {
                        extra.push(("col".into(), Json::str(c.clone())));
                    }
                }
            }
            v.extend(extra);
        }
    }

    /// Where the pointer at an address leads, and what is there. The slot of
    /// an import leads out of the file, whatever the file has in it.
    pub(super) fn leads(&self, at: u64) -> (Option<u64>, String) {
        let im = &self.a.image;
        if let Some(n) = im.imports.get(&at) {
            return (None, n.clone());
        }
        let to = im.ptr(at).unwrap_or(0);
        (Some(to), self.pointed(to))
    }

    /// What a pointer leads to: a name, a string's text, or its address.
    pub(super) fn pointed(&self, to: u64) -> String {
        if let Some(n) = self.a.name_of(to) {
            return n.to_string();
        }
        if !self.a.image.is_code(to) {
            if let Some(s) = self.a.image.string(to).filter(|s| s.len() > 2) {
                let s: String = s.chars().take(80).collect();
                return format!("{s:?}");
            }
        }
        self.label(to)
    }

    /// Typed data, and its fields or elements where it is open.
    fn show_data(&self, it: &Item, skip: usize, take: usize, out: &mut Vec<Json>) {
        let im = &self.a.image;
        let lib = &self.a.types.lib;
        let Some(ty) = self.a.types.data.get(&it.at) else {
            return;
        };
        let value = |ty: &Type, at: u64| {
            let size = lib.size_of(ty).unwrap_or(0).min(4096) as usize;
            let b = im.bytes(at);
            let mut b = b[..size.min(b.len())].to_vec();
            b.resize(size, 0);
            let v = lib.format_value(ty, &b);
            let v = if v.chars().count() > 160 {
                v.chars().take(157).collect::<String>() + "…"
            } else {
                v
            };
            let to = lib.is_pointer(ty).then(|| im.ptr(at)).flatten();
            let to = to.filter(|t| *t != 0 && im.region(*t).is_some());
            let raw = im.bytes(at);
            let raw = bytes_hex(&raw[..size.min(WIDTH as usize).min(raw.len())]);
            (v, to, raw, size)
        };
        let parts = self.members(ty);
        if skip == 0 {
            let (v, to, raw, size) = value(ty, it.at);
            let mut row = vec![
                ("w", Json::str("data")),
                ("a", hex(it.at)),
                ("b", Json::str(raw)),
                ("size", num(size)),
                ("ty", Json::str(lib.name(ty))),
                ("v", Json::str(to.map_or(v, |t| self.pointed(t)))),
            ];
            if let Some(t) = to {
                row.push(("to", hex(t)));
            }
            if !parts.is_empty() {
                row.push(("parts", num(parts.len())));
                row.push(("open", Json::Bool(it.rows > 1)));
            }
            out.push(obj(row));
        }
        let from = skip.saturating_sub(1);
        let n = take - usize::from(skip == 0).min(take);
        for (name, t, off) in parts.iter().skip(from).take(n) {
            let at = it.at + off;
            let (v, to, raw, size) = value(t, at);
            let mut row = vec![
                ("w", Json::str("field")),
                ("a", hex(at)),
                ("b", Json::str(raw)),
                ("size", num(size)),
                ("name", Json::str(name.clone())),
                ("ty", Json::str(lib.name(t))),
                ("v", Json::str(to.map_or(v, |t| self.pointed(t)))),
            ];
            if let Some(t) = to {
                row.push(("to", hex(t)));
            }
            out.push(obj(row));
        }
    }
}

/// The walk through a program that makes the index.
struct Walk<'a> {
    wb: &'a Workbench,
    labels: &'a BTreeSet<u64>,
    landings: &'a BTreeSet<u64>,
    stops: &'a BTreeSet<u64>,
    low: bool,
    items: Vec<Item>,
}

impl Walk<'_> {
    fn push(&mut self, at: u64, end: u64, rows: u32, kind: Kind) {
        if rows > 0 {
            self.items.push(Item {
                at,
                end,
                first: 0,
                rows,
                kind,
            });
        }
    }

    fn note(&mut self, k: usize, at: u64) {
        let m = self.wb.project.notes.get(NOTES[k]);
        let n = m.and_then(|m| m.get(&at)).map_or(0, |t| t.lines().count());
        self.push(at, at, n as u32, Kind::Note(k as u8));
    }

    /// What shows above an address: a plate, a function's header or a label,
    /// and a comment before.
    fn above(&mut self, at: u64) {
        self.note(0, at);
        let f = self.wb.a.functions.get(&at);
        if f.is_some_and(|f| f.blocks.iter().any(|b| b.start == at)) {
            self.push(at, at, 2, Kind::Function);
            self.note(3, at);
        } else if self.labels.contains(&at) || self.landings.contains(&at) {
            self.push(at, at, 1, Kind::Label);
        }
        self.note(1, at);
    }

    fn below(&mut self, at: u64) {
        self.note(2, at);
    }

    /// A block of a function, cut where something shows between its
    /// instructions.
    fn code(&mut self, f: u64, at: u64, end: u64, insns: u32) {
        self.above(at);
        if self.wb.folded(f) {
            // One row for all of the function that lies together.
            match self.items.last_mut() {
                Some(l) if l.kind == Kind::Folded(f) && l.end == at => l.end = end,
                _ => self.push(at, end, 1, Kind::Folded(f)),
            }
            return;
        }
        let cut = |a: &u64| *a > at && *a < end;
        let inner =
            self.labels.range(at..end).any(cut) || self.stops.range(at..end).next().is_some();
        if !inner {
            self.push(at, end, insns, Kind::Code(f));
            return;
        }
        let (mut from, mut n) = (at, 0u32);
        let run = decode_range(&self.wb.a.image, at, end);
        for i in &run {
            if i.addr != at && (self.labels.contains(&i.addr) || self.stops.contains(&i.addr)) {
                self.push(from, i.addr, n, Kind::Code(f));
                (from, n) = (i.addr, 0);
                self.above(i.addr);
            }
            n += 1;
            let post = self.wb.project.notes.get("post");
            if post.is_some_and(|m| m.contains_key(&i.addr)) {
                self.push(from, i.next(), n, Kind::Code(f));
                (from, n) = (i.next(), 0);
                self.below(i.addr);
            }
        }
        self.push(from, end, n, Kind::Code(f));
    }

    /// Memory between what is explained: split where something is named or
    /// referred to, then read for text, pointers and long runs.
    fn gap(&mut self, r: &Region, from: u64, to: u64) {
        if from >= to {
            return;
        }
        if r.code && self.padding(r, from, to) {
            return;
        }
        let mut at = from;
        let mut cuts: BTreeSet<u64> = self.labels.range(from..to).copied().collect();
        cuts.extend(self.stops.range(from..to));
        // Where the file's bytes end and zeros begin.
        let backed = r.va.saturating_add(r.len as u64);
        if backed > from && backed < to {
            cuts.insert(backed);
        }
        cuts.insert(to);
        for c in cuts {
            if c > at {
                self.above(at);
                if at >= backed {
                    self.push(at, c, 1, Kind::Bare);
                } else {
                    self.run(r, at, c);
                }
                self.below(at);
                at = c;
            }
        }
    }

    /// Code sections pad functions to an alignment: one row says so.
    fn padding(&mut self, r: &Region, from: u64, to: u64) -> bool {
        let backed = r.va.saturating_add(r.len as u64);
        let size = to - from;
        if to > backed || size >= 64 || self.labels.range(from..to).next().is_some() {
            return false;
        }
        let round = to == backed || [16, 8, 4].iter().any(|n| to % n == 0 && size < *n * 4);
        let b = self.wb.a.image.bytes(from);
        let b = &b[..(size as usize).min(b.len())];
        let same = b.iter().all(|c| *c == b[0]) && matches!(b.first(), Some(0 | 0x90 | 0xcc));
        let quiet = || {
            let run = decode_range(&self.wb.a.image, from, to);
            run.last().is_some_and(|i| i.next() == to)
                && run
                    .iter()
                    .all(|i| matches!(&*i.mnemonic, "nop" | "int3" | "endbr64") || is_nop(i))
        };
        if round && (same || quiet()) {
            self.note(1, from);
            self.push(from, to, 1, Kind::Align);
            self.below(from);
            return true;
        }
        false
    }

    /// Bytes nothing explains, read for what they look like.
    fn run(&mut self, r: &Region, from: u64, to: u64) {
        let im = &self.wb.a.image;
        let b = im.bytes(from);
        let b = &b[..((to - from) as usize).min(b.len())];
        let ptr = im.ptr_size();
        let big = im.program.endianness == repx_core::arch::Endianness::Big;
        let least = if only_text(&r.name) { 1 } else { MIN_TEXT };
        let (mut i, mut plain) = (0usize, 0usize);
        let mut out: Vec<(usize, usize, Kind)> = Vec::new();
        while i < b.len() {
            let here = from + i as u64;
            let fresh = i == plain || b[i - 1] == 0;
            let found = if !r.code && here % ptr as u64 == 0 && i + ptr <= b.len() {
                let word = &b[i..i + ptr];
                let v = word.iter().enumerate().fold(0u64, |v, (k, c)| {
                    let at = if big { ptr - 1 - k } else { k };
                    v | u64::from(*c) << (8 * at)
                });
                self.wb
                    .points(v, self.low, self.labels)
                    .then_some((ptr, Kind::Pointer))
            } else {
                None
            };
            let found = found.or_else(|| {
                if b[i] == 0 || !fresh {
                    return None;
                }
                if let Some(n) = text_len(&b[i..]).filter(|n| *n >= least) {
                    return Some((n + 1, Kind::Text(false)));
                }
                if here % 2 == 0 && b.get(i + 1) == Some(&0) {
                    if let Some(n) = wide_len(&b[i..]).filter(|n| *n >= MIN_TEXT) {
                        return Some((n * 2 + 2, Kind::Text(true)));
                    }
                }
                None
            });
            let found = found.or_else(|| {
                if i != plain && b[i - 1] == b[i] {
                    return None; // the run was measured where it began
                }
                let n = b[i..].iter().take_while(|c| **c == b[i]).count();
                (n >= LONG_RUN).then_some((n, Kind::Fill(b[i])))
            });
            match found {
                Some((n, k)) => {
                    if plain < i {
                        out.push((plain, i, Kind::Bytes));
                    }
                    out.push((i, i + n, k));
                    i += n;
                    plain = i;
                }
                None => i += 1,
            }
        }
        if plain < b.len() {
            out.push((plain, b.len(), Kind::Bytes));
        }
        for (s, e, k) in out {
            let (s, e) = (from + s as u64, from + e as u64);
            let rows = if k == Kind::Bytes { byte_rows(s, e) } else { 1 };
            self.push(s, e, rows, k);
        }
    }
}

/// An x86 instruction that does nothing, in its longer spellings.
fn is_nop(i: &repx_core::disasm::Insn) -> bool {
    i.flow == Flow::Next && (i.mnemonic.contains("nop") || i.to_string() == "xchg ax, ax")
}

/// Runs of addresses, as `[start, end)` pairs, joined where they touch.
pub(super) fn joined(mut v: Vec<(u64, u64)>) -> Vec<(u64, u64)> {
    v.retain(|x| x.0 < x.1);
    v.sort_unstable();
    let mut out: Vec<(u64, u64)> = Vec::with_capacity(v.len());
    for (s, e) in v {
        match out.last_mut() {
            Some(l) if s <= l.1 => l.1 = l.1.max(e),
            _ => out.push((s, e)),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::super::Workbench;
    use super::*;

    const X64: &[u8] = include_bytes!("../../../repx-core/tests/fixtures/mind_x64.o");
    const A64: &[u8] = include_bytes!("../../../repx-core/tests/fixtures/mind_a64.o");
    const DLL: &[u8] = include_bytes!("../../../repx-core/tests/fixtures/zoo_x64.dll");
    const SO: &[u8] = include_bytes!("../../../repx-core/tests/fixtures/libflow_x64.so");
    const TYPES: &[u8] = include_bytes!("../../../repx-core/tests/fixtures/types_x64.o");

    fn ask(w: &mut Workbench, r: &str) -> Json {
        let j = Json::parse(&w.call_text(r)).unwrap();
        assert!(j.get("error").is_none(), "{r}: {j}");
        j
    }

    fn s<'j>(j: &'j Json, k: &str) -> &'j str {
        j.get(k).and_then(Json::as_str).unwrap_or("")
    }

    fn n(j: &Json, k: &str) -> u64 {
        j.get(k).and_then(Json::as_u64).unwrap_or(u64::MAX)
    }

    /// Every row, asked for `step` at a time.
    fn all(w: &mut Workbench, step: u64) -> Vec<Json> {
        let mut out = Vec::new();
        loop {
            let r = ask(
                w,
                &format!(r#"{{"do":"rows","from":{},"count":{step}}}"#, out.len()),
            );
            let rows = r.get("rows").and_then(Json::as_array).unwrap();
            if rows.is_empty() {
                assert_eq!(out.len() as u64, n(&r, "total"));
                return out;
            }
            out.extend(rows.iter().cloned());
        }
    }

    /// The index counts exactly the rows it shows, every stored byte of
    /// every section is in one row and only one, and each address finds its
    /// own row.
    #[test]
    fn every_byte_is_on_one_row_of_the_whole_program() {
        for (name, file) in [("x64", X64), ("a64", A64), ("dll", DLL), ("so", SO)] {
            let mut w = Workbench::open(name, file, None).unwrap();
            let p = w.program();
            let mut end = 0;
            for i in p.items.iter().filter(|i| i.kind.solid()) {
                assert!(i.at >= end && i.end > i.at, "{name}: {i:x?} after {end:x}");
                end = i.end;
            }
            let covered: u64 = p
                .items
                .iter()
                .filter(|i| i.kind.solid())
                .map(|i| i.end - i.at)
                .sum();
            let size: u64 = w.a.image.regions.iter().map(|r| r.size).sum();
            assert_eq!(covered, size, "{name}");

            // Asked for whole or in uneven parts, the rows are the same.
            let rows = all(&mut w, 500);
            assert_eq!(rows.len() as u64, p.rows, "{name}");
            let text = |v: &[Json]| v.iter().map(Json::to_string).collect::<Vec<_>>();
            assert_eq!(text(&all(&mut w, 37)), text(&rows), "{name}");

            for (i, r) in rows.iter().enumerate() {
                if matches!(s(r, "w"), "sec" | "fn" | "fnx" | "label" | "note") {
                    continue;
                }
                let at = ask(
                    &mut w,
                    &format!(r#"{{"do":"row-at","addr":"{}"}}"#, s(r, "a")),
                );
                assert_eq!(n(&at, "row"), i as u64, "{name}: {r}");
                assert!(n(&at, "head") <= i as u64);
            }
        }
    }

    #[test]
    fn functions_labels_strings_and_padding_are_told_apart() {
        let mut w = Workbench::open("mind", X64, None).unwrap();
        let rows = all(&mut w, 600);
        let count = |k: &str| rows.iter().filter(|r| s(r, "w") == k).count();
        // Every function has its header and its prototype.
        assert_eq!(
            count("fn"),
            w.a.functions
                .values()
                .filter(|f| !f.blocks.is_empty())
                .count()
        );
        let sum = rows
            .iter()
            .position(|r| s(r, "w") == "fn" && s(r, "name") == "tree_sum")
            .unwrap();
        assert!(
            s(&rows[sum], "proto").contains("tree_sum("),
            "{}",
            rows[sum]
        );
        assert_eq!(s(&rows[sum + 1], "w"), "fnx");
        assert_eq!(s(&rows[sum + 2], "w"), "insn");
        assert_eq!(s(&rows[sum + 2], "fn"), s(&rows[sum], "a"));
        // Text reads as text, with who uses it on its label.
        let text = rows
            .iter()
            .position(|r| s(r, "w") == "str" && s(r, "v").contains("usage: demo"))
            .unwrap();
        assert_eq!(s(&rows[text - 1], "w"), "label");
        assert!(n(&rows[text - 1], "refs") >= 1);
        // A jump inside a function names where it comes from.
        let l = rows
            .iter()
            .find(|r| s(r, "w") == "label" && s(r, "name").starts_with("loc_"))
            .unwrap();
        let from = l.get("from").and_then(Json::as_array).unwrap();
        assert!(!from.is_empty(), "{l}");
        assert_eq!(s(&from[0], "kind"), "jump");
        assert!(count("align") > 0, "padding between functions");
    }

    #[test]
    fn pointers_in_data_lead_somewhere() {
        // The DLL's import table and unwind data hold addresses.
        let mut w = Workbench::open("zoo", DLL, None).unwrap();
        let rows = all(&mut w, 600);
        let ptrs: Vec<&Json> = rows.iter().filter(|r| s(r, "w") == "ptr").collect();
        assert!(!ptrs.is_empty());
        for p in ptrs {
            let to = super::super::more::number(s(p, "to")).unwrap();
            assert!(w.a.image.region(to).is_some(), "{p}");
        }
    }

    #[test]
    fn comments_folds_and_opened_data_change_the_rows() {
        let mut w = Workbench::open("mind", X64, None).unwrap();
        let f = w.a.find("tree_sum").unwrap().clone();
        let second = w.a.insns(&f.blocks[0])[1].addr;
        let before = n(&ask(&mut w, r#"{"do":"rows","count":1}"#), "total");

        // A comment of two lines before an instruction takes two rows.
        ask(
            &mut w,
            &format!(r#"{{"do":"note","kind":"pre","addr":"0x{second:x}","text":"one\ntwo"}}"#),
        );
        ask(
            &mut w,
            &format!(r#"{{"do":"note","kind":"post","addr":"0x{second:x}","text":"after"}}"#),
        );
        let rows = all(&mut w, 600);
        assert_eq!(rows.len() as u64, before + 3);
        let at = n(
            &ask(
                &mut w,
                &format!(r#"{{"do":"row-at","addr":"0x{second:x}"}}"#),
            ),
            "row",
        ) as usize;
        let texts: Vec<&str> = rows[at - 2..=at + 1].iter().map(|r| s(r, "text")).collect();
        assert_eq!(texts, ["one", "two", "", "after"]);
        ask(&mut w, r#"{"do":"edit-undo"}"#);
        ask(&mut w, r#"{"do":"edit-undo"}"#);

        // Folding a function leaves its header and one row for each part.
        ask(
            &mut w,
            &format!(r#"{{"do":"fold","addr":"0x{:x}"}}"#, f.addr),
        );
        let rows = all(&mut w, 600);
        assert!(rows.len() as u64 <= before - f.insn_count() as u64 + 2);
        assert!(rows.iter().any(|r| s(r, "w") == "folded"));
        assert_eq!(
            s(rows.iter().find(|r| s(r, "w") == "folded").unwrap(), "fn"),
            format!("0x{:x}", f.addr)
        );
        // An address inside is on that row.
        ask(
            &mut w,
            &format!(r#"{{"do":"row-at","addr":"0x{second:x}"}}"#),
        );
        ask(
            &mut w,
            &format!(r#"{{"do":"fold","addr":"0x{:x}"}}"#, f.addr),
        );
        assert_eq!(all(&mut w, 600).len() as u64, before);
        ask(&mut w, r#"{"do":"fold","all":"functions","on":true}"#);
        let closed = all(&mut w, 600);
        assert!(!closed.iter().any(|r| s(r, "w") == "insn"));
        ask(&mut w, r#"{"do":"fold","all":"functions","on":false}"#);

        // A folded range is one row, and comes back.
        let (a, e) = (f.blocks[0].start, f.blocks[0].end);
        ask(
            &mut w,
            &format!(r#"{{"do":"hide","addr":"0x{a:x}","end":"0x{e:x}"}}"#),
        );
        let hidden = all(&mut w, 600);
        assert!(hidden
            .iter()
            .any(|r| s(r, "w") == "hidden" && s(r, "a") == format!("0x{a:x}")));
        ask(&mut w, &format!(r#"{{"do":"unhide","addr":"0x{a:x}"}}"#));
        assert_eq!(all(&mut w, 600).len() as u64, before);
    }

    /// Every jump drawn leaves a jump's row and lands on its target's, no two
    /// share a lane on any row, and each page carries the jumps that touch it.
    #[test]
    fn jumps_keep_their_own_lanes_on_every_page() {
        for (name, file) in [("x64", X64), ("a64", A64), ("dll", DLL)] {
            let mut w = Workbench::open(name, file, None).unwrap();
            let rows = all(&mut w, 600);
            let of = |j: &Json| -> (u64, u64, u64, String) {
                let v = j.as_array().unwrap();
                let u = |k: usize| v[k].as_u64().unwrap();
                (u(0), u(1), u(2), v[3].as_str().unwrap().to_string())
            };
            let page = |w: &mut Workbench, from: u64, count: u64| -> Vec<(u64, u64, u64, String)> {
                let r = ask(
                    w,
                    &format!(r#"{{"do":"rows","from":{from},"count":{count}}}"#),
                );
                r.get("jumps")
                    .and_then(Json::as_array)
                    .unwrap()
                    .iter()
                    .map(of)
                    .collect()
            };
            let mut every = BTreeSet::new();
            let mut from = 0;
            while from < rows.len() as u64 {
                every.extend(page(&mut w, from, 600));
                from += 600;
            }
            assert!(every.len() > 3, "{name}: {}", every.len());
            for (a, b, lane, kind) in &every {
                let (r, t) = (&rows[*a as usize], &rows[*b as usize]);
                assert!(matches!(s(r, "f"), "jump" | "branch"), "{name}: {r}");
                assert_eq!(s(r, "t"), s(t, "a"), "{name}: {r}");
                assert_eq!(kind == "l", b <= a, "{name}");
                assert!(*lane < LANES as u64);
            }
            let v: Vec<_> = every.iter().collect();
            for (i, x) in v.iter().enumerate() {
                for y in &v[i + 1..] {
                    let apart = x.0.max(x.1) < y.0.min(y.1) || y.0.max(y.1) < x.0.min(x.1);
                    assert!(x.2 != y.2 || apart, "{name}: {x:?} and {y:?}");
                }
            }
            // One row's page has every jump that passes it, in the same lane.
            for row in (0..rows.len() as u64).step_by(7) {
                let here = page(&mut w, row, 1);
                for j in &here {
                    assert!(every.contains(j), "{name}: {j:?}");
                }
                if s(&rows[row as usize], "w") == "insn" {
                    let past =
                        |j: &&&(u64, u64, u64, String)| j.0.min(j.1) <= row && j.0.max(j.1) >= row;
                    assert_eq!(here.len(), v.iter().filter(past).count(), "{name}: {row}");
                }
            }
        }
        // The names of the functions the rows are in come with them, and what
        // the listing calls a place finds it.
        let mut w = Workbench::open("mind", X64, None).unwrap();
        let f = w.a.find("tree_sum").unwrap().clone();
        let at = ask(
            &mut w,
            &format!(r#"{{"do":"row-at","addr":"0x{:x}"}}"#, f.addr),
        );
        let r = ask(
            &mut w,
            &format!(r#"{{"do":"rows","from":{},"count":1}}"#, n(&at, "row")),
        );
        let names = r.get("fns").unwrap();
        assert_eq!(s(names, &format!("0x{:x}", f.addr)), "tree_sum");
        let b = f.blocks[1].start;
        for q in [format!("loc_{b:x}"), format!("0x{b:x}"), format!("{b:x}")] {
            let j = ask(&mut w, &format!(r#"{{"do":"locate","q":"{q}"}}"#));
            assert_eq!(s(&j, "addr"), format!("0x{b:x}"), "{q}");
        }
    }

    #[test]
    fn a_name_taken_back_leaves_the_files_own() {
        let mut w = Workbench::open("types", TYPES, None).unwrap();
        let labels = |w: &mut Workbench| -> Vec<(String, String)> {
            all(w, 600)
                .iter()
                .filter(|r| s(r, "w") == "label")
                .map(|r| (s(r, "a").to_string(), s(r, "name").to_string()))
                .collect()
        };
        let first = labels(&mut w);
        // One place the file names, and one it doesn't.
        let named = first.iter().find(|(_, n)| !n.starts_with("loc_")).unwrap();
        let plain = first.iter().find(|(_, n)| n.starts_with("loc_")).unwrap();
        for (a, was) in [named, plain] {
            for back in [
                r#"{"do":"edit-undo"}"#.to_string(),
                format!(r#"{{"do":"rename","addr":"{a}","name":""}}"#),
            ] {
                for n in ["mine", "again"] {
                    let q = format!(r#"{{"do":"rename","addr":"{a}","name":"{n}"}}"#);
                    ask(&mut w, &q);
                    assert!(labels(&mut w).contains(&(a.clone(), n.to_string())));
                    if n == "mine" {
                        // An analysis in between keeps the name, and what it was.
                        ask(&mut w, r#"{"do":"reanalyze"}"#);
                        assert!(labels(&mut w).contains(&(a.clone(), n.to_string())));
                    }
                }
                ask(&mut w, &back);
                if back.contains("undo") {
                    assert!(labels(&mut w).contains(&(a.clone(), "mine".to_string())));
                    ask(&mut w, &back);
                }
                assert_eq!(labels(&mut w), first, "{a} is {was} again");
            }
        }
    }

    #[test]
    fn a_structure_opens_into_its_fields() {
        let mut w = Workbench::open("types", TYPES, None).unwrap();
        ask(
            &mut w,
            r#"{"do":"declare","c":"struct pair { int a; int b; char c[4]; };"}"#,
        );
        let g =
            w.a.image
                .regions
                .iter()
                .find(|r| !r.code && r.size >= 16)
                .unwrap()
                .va;
        ask(
            &mut w,
            &format!(r#"{{"do":"data","addr":"0x{g:x}","type":"struct pair"}}"#),
        );
        let closed = n(&ask(&mut w, r#"{"do":"rows","count":1}"#), "total");
        ask(
            &mut w,
            &format!(r#"{{"do":"fold","addr":"0x{g:x}","on":false}}"#),
        );
        let rows = all(&mut w, 600);
        assert_eq!(rows.len() as u64, closed + 3);
        let at = rows.iter().position(|r| s(r, "w") == "data").unwrap();
        assert_eq!(s(&rows[at], "ty"), "struct pair");
        let names: Vec<&str> = rows[at + 1..at + 4].iter().map(|r| s(r, "name")).collect();
        assert_eq!(names, ["a", "b", "c"]);
        // Each field finds its own row.
        let b = ask(
            &mut w,
            &format!(r#"{{"do":"row-at","addr":"0x{:x}"}}"#, g + 4),
        );
        assert_eq!(n(&b, "row"), at as u64 + 2);
        // Asking again closes it; plain data has nothing to open.
        ask(&mut w, &format!(r#"{{"do":"fold","addr":"0x{g:x}"}}"#));
        assert_eq!(
            n(&ask(&mut w, r#"{"do":"rows","count":1}"#), "total"),
            closed
        );
        let o = ask(&mut w, r#"{"do":"overview","bins":64}"#);
        assert_eq!(s(&o, "cells").len(), 64);
        assert!(s(&o, "cells").contains('f'), "{o}");
    }

    #[test]
    fn hostile_requests_for_rows_are_answered() {
        let mut w = Workbench::open("mind", X64, None).unwrap();
        for r in [
            r#"{"do":"rows","from":18446744073709551615,"count":600}"#,
            r#"{"do":"rows","from":999999999}"#,
            r#"{"do":"rows-of","addrs":["0x1","nope",-1,18446744073709551615]}"#,
            r#"{"do":"overview","bins":0}"#,
        ] {
            let j = Json::parse(&w.call_text(r)).unwrap();
            assert!(j.get("error").is_none(), "{r}: {j}");
        }
        for r in [
            r#"{"do":"row-at","addr":"0xffffffffffffffff"}"#,
            r#"{"do":"row-at"}"#,
            r#"{"do":"fold","addr":"0x1"}"#,
            r#"{"do":"fold","all":"everything"}"#,
        ] {
            let j = Json::parse(&w.call_text(r)).unwrap();
            assert!(j.get("error").is_some(), "{r}: {j}");
        }
        // Headerless code, and a file with nothing in it but one byte.
        for (b, base) in [(&[0x90u8][..], 0u64), (&[0; 300][..], u64::MAX - 400)] {
            let mut w = Workbench::open_raw("raw", b, repx_core::Arch::X86_64, base).unwrap();
            let rows = all(&mut w, 600);
            assert!(rows.len() >= 2);
        }
    }
}
