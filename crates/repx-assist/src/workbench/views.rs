//! Windows and searches of phase 1: the stack frame, problems, the program
//! and symbol trees, equates, string references and calls into other
//! modules, call and cross-reference graphs, the "next" jumps of IDA's Jump
//! menu, and searches by regular expression, for scalars, address tables,
//! direct references, encoded strings, matching instructions, code outside
//! functions, and suspicious and erroneous operands.

use super::{addr, hex, num, obj, text, Reply, Workbench};
use crate::operand::Ctx;
use repx_core::analysis::{Function, RefKind};
use repx_core::disasm::{Flow, Insn, Mode, Operand, Reg, RegClass};
use repx_core::regex::Regex;
use repx_core::{decompile, Arch, Json};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

/// The most nodes a graph is drawn with.
const MAX_NODES: usize = 400;

/// Where a memory operand points in the frame: the instruction, the offset
/// from the stack pointer on entry, and how many bytes.
pub(super) struct FrameUse {
    pub insn: u64,
    pub offset: i64,
    pub size: u8,
    pub write: bool,
    /// Made by `push`: a register saved, not a variable.
    pub push: bool,
}

fn is_sp(r: Reg, arch: Arch) -> bool {
    match arch {
        Arch::AArch64 => r.class == RegClass::X && r.num == 32,
        _ => matches!(r.class, RegClass::Gp64 | RegClass::Gp32) && r.num == 4,
    }
}

fn is_fp(r: Reg, arch: Arch) -> bool {
    match arch {
        Arch::AArch64 => r.class == RegClass::X && r.num == 29,
        _ => matches!(r.class, RegClass::Gp64 | RegClass::Gp32) && r.num == 5,
    }
}

/// How an instruction moves the stack pointer and sets the frame pointer,
/// given both before it: (stack pointer after, frame pointer after).
fn sp_step(i: &Insn, arch: Arch, word: i64, sp: i64, fp: Option<i64>) -> (i64, Option<i64>) {
    let m = &*i.mnemonic;
    let reg = |k: usize| match i.ops.get(k) {
        Some(Operand::Reg(r)) => Some(*r),
        _ => None,
    };
    let imm = |k: usize| match i.ops.get(k) {
        Some(Operand::Imm(v) | Operand::Dec(v)) => Some(*v),
        Some(Operand::Bits(v)) => Some(*v as i64),
        _ => None,
    };
    if arch == Arch::AArch64 {
        // Pre- and post-indexed accesses through sp move it.
        for o in &i.ops {
            if let Operand::Mem(x) = o {
                if x.base.is_some_and(|b| is_sp(b, arch)) && x.mode != Mode::Offset {
                    return (sp + x.disp, fp);
                }
            }
        }
        let d = reg(0);
        let s = reg(1);
        let shift = matches!(i.ops.get(3), Some(Operand::Shift("lsl", Some(12))));
        let n = imm(2).map(|n| if shift { n << 12 } else { n });
        return match (m, d, s, n) {
            ("sub", Some(d), Some(s), Some(n)) if is_sp(d, arch) && is_sp(s, arch) => (sp - n, fp),
            ("add", Some(d), Some(s), Some(n)) if is_sp(d, arch) && is_sp(s, arch) => (sp + n, fp),
            ("add", Some(d), Some(s), Some(n)) if is_fp(d, arch) && is_sp(s, arch) => {
                (sp, Some(sp + n))
            }
            ("sub", Some(d), Some(s), Some(n)) if is_sp(d, arch) && is_fp(s, arch) => {
                (fp.map_or(sp, |f| f - n), fp)
            }
            ("mov", Some(d), Some(s), None) if is_fp(d, arch) && is_sp(s, arch) => (sp, Some(sp)),
            ("mov", Some(d), Some(s), None) if is_sp(d, arch) && is_fp(s, arch) => {
                (fp.unwrap_or(sp), fp)
            }
            _ => (sp, fp),
        };
    }
    match m {
        "push" | "pushfq" | "pushfd" | "pushf" => (sp - word, fp),
        "pop" | "popfq" | "popfd" | "popf" => {
            let fp = if reg(0).is_some_and(|r| is_fp(r, arch)) {
                None
            } else {
                fp
            };
            (sp + word, fp)
        }
        "leave" => (fp.map_or(sp, |f| f + word), None),
        "ret" | "retn" => (sp + word + imm(0).unwrap_or(0), fp),
        "sub" | "add" if reg(0).is_some_and(|r| is_sp(r, arch)) => match imm(1) {
            Some(n) => (if m == "sub" { sp - n } else { sp + n }, fp),
            None => (sp, fp),
        },
        "mov" => match (reg(0), reg(1)) {
            (Some(d), Some(s)) if is_fp(d, arch) && is_sp(s, arch) => (sp, Some(sp)),
            (Some(d), Some(s)) if is_sp(d, arch) && is_fp(s, arch) => (fp.unwrap_or(sp), fp),
            _ => (sp, fp),
        },
        "lea" => match (reg(0), i.ops.get(1)) {
            (Some(d), Some(Operand::Mem(x))) if is_sp(d, arch) && x.index.is_none() => match x.base
            {
                Some(b) if is_sp(b, arch) => (sp + x.disp, fp),
                Some(b) if is_fp(b, arch) => (fp.map_or(sp, |f| f + x.disp), fp),
                _ => (sp, fp),
            },
            (Some(d), Some(Operand::Mem(x)))
                if is_fp(d, arch) && x.base.is_some_and(|b| is_sp(b, arch)) =>
            {
                (sp, Some(sp + x.disp))
            }
            _ => (sp, fp),
        },
        _ => (sp, fp),
    }
}

impl Workbench {
    /// Requests of phase 1 for windows and jumps.
    pub(super) fn view_call(&mut self, what: &str, r: &Json) -> Option<Reply> {
        Some(match what {
            "frame" => self.frame(r),
            "problems" => Ok(self.problems(r)),
            "tree" => Ok(self.program_tree()),
            "symbol-tree" => Ok(self.symbol_tree()),
            "graph" => self.graph(r),
            "next" => self.next(r),
            "file-offset" => self.at_offset(r),
            "field-refs" => self.field_refs(r),
            _ => return None,
        })
    }

    /// The stack pointer before each instruction of a function, as an offset
    /// from where it was on entry, with the analyst's corrections.
    pub(super) fn sp_map(&self, f: &Function) -> BTreeMap<u64, i64> {
        self.sp_fp(f)
            .into_iter()
            .map(|(a, (s, _))| (a, s))
            .collect()
    }

    /// The stack and frame pointers before each instruction.
    fn sp_fp(&self, f: &Function) -> BTreeMap<u64, (i64, Option<i64>)> {
        let arch = self.a.image.arch();
        let word = self.a.image.ptr_size() as i64;
        let mut out = BTreeMap::new();
        let mut at_start: BTreeMap<u64, (i64, Option<i64>)> = BTreeMap::new();
        at_start.insert(f.addr, (0, None));
        let mut work = VecDeque::from([f.addr]);
        let blocks: BTreeMap<u64, &repx_core::analysis::Block> =
            f.blocks.iter().map(|b| (b.start, b)).collect();
        let mut seen = BTreeSet::new();
        while let Some(start) = work.pop_front() {
            if !seen.insert(start) {
                continue;
            }
            let Some(b) = blocks.get(&start) else {
                continue;
            };
            let (mut sp, mut fp) = at_start[&start];
            for i in self.a.insns(b) {
                out.insert(i.addr, (sp, fp));
                let before = sp;
                (sp, fp) = sp_step(&i, arch, word, sp, fp);
                if i.flow == Flow::Call {
                    sp = before;
                }
                if let Some(d) = self.project.sp.get(&i.addr) {
                    sp = before + d;
                }
            }
            for (t, _) in &b.succ {
                at_start.entry(*t).or_insert((sp, fp));
                work.push_back(*t);
            }
        }
        // Blocks reached by nothing above, such as tails, start at zero.
        for b in &f.blocks {
            if !seen.contains(&b.start) {
                let (mut sp, mut fp) = (0, None);
                for i in self.a.insns(b) {
                    out.insert(i.addr, (sp, fp));
                    (sp, fp) = sp_step(&i, arch, word, sp, fp);
                }
            }
        }
        out
    }

    /// Every access to the stack frame in a function.
    pub(super) fn frame_uses(&self, f: &Function) -> Vec<FrameUse> {
        let arch = self.a.image.arch();
        let word = self.a.image.ptr_size() as i64;
        let sp = self.sp_fp(f);
        let mut out = Vec::new();
        for b in &f.blocks {
            for i in self.a.insns(b) {
                let (s, fp) = sp.get(&i.addr).copied().unwrap_or((0, None));
                for (k, o) in i.ops.iter().enumerate() {
                    let Operand::Mem(x) = o else { continue };
                    if x.index.is_some() {
                        continue;
                    }
                    let base = match x.base {
                        Some(r) if is_sp(r, arch) => Some(s),
                        Some(r) if is_fp(r, arch) => fp,
                        _ => None,
                    };
                    let Some(base) = base else { continue };
                    // Pre-indexed moves the base first; post-indexed after.
                    let off = match x.mode {
                        Mode::Post => base,
                        _ => base + x.disp,
                    };
                    let write = i.mnemonic.starts_with("st")
                        || (k == 0 && !matches!(&*i.mnemonic, "cmp" | "test" | "lea" | "push"));
                    if i.mnemonic == "lea" {
                        continue;
                    }
                    let size = if x.size == 0 { word as u8 } else { x.size };
                    out.push(FrameUse {
                        insn: i.addr,
                        offset: off,
                        size,
                        write,
                        push: false,
                    });
                    if i.mnemonic.starts_with("stp") || i.mnemonic.starts_with("ldp") {
                        out.push(FrameUse {
                            insn: i.addr,
                            offset: off + size as i64,
                            size,
                            write,
                            push: false,
                        });
                    }
                }
                if matches!(&*i.mnemonic, "push") && arch != Arch::AArch64 {
                    out.push(FrameUse {
                        insn: i.addr,
                        offset: s - word,
                        size: word as u8,
                        write: true,
                        push: true,
                    });
                }
            }
        }
        out
    }

    /// `{"do":"frame","addr":…}`: the function's stack frame as IDA's Ctrl K
    /// shows it: each slot's offset from the stack pointer on entry, its
    /// size, its name and type as the pseudo-C has them, and where it is used.
    fn frame(&mut self, r: &Json) -> Reply {
        let fa = self.func_of(addr(r, "addr")?)?;
        let f = self.a.functions[&fa].clone();
        let uses = self.frame_uses(&f);
        let word = self.a.image.ptr_size() as i64;
        let d = decompile::decompile(&self.a, &f);
        // Size, where used, and whether only pushes use it.
        let mut slots: BTreeMap<i64, (u8, Vec<u64>, bool, bool)> = BTreeMap::new();
        for u in &uses {
            let e = slots
                .entry(u.offset)
                .or_insert((u.size, Vec::new(), true, false));
            e.0 = e.0.max(u.size);
            if !e.1.contains(&u.insn) {
                e.1.push(u.insn);
            }
            e.2 &= u.push;
            e.3 |= u.write;
        }
        let x86 = self.a.image.arch() != Arch::AArch64;
        let rows: Vec<Json> = slots
            .iter()
            .map(|(&o, (size, at, pushed, written))| {
                let key = if o < 0 {
                    format!("var_{:x}", -o)
                } else {
                    format!("arg_{o:x}")
                };
                let v = d.vars.iter().find(|v| v.key == key);
                let given = self
                    .project
                    .locals
                    .get(&fa)
                    .and_then(|m| m.get(&key))
                    .filter(|g| !g.name.is_empty())
                    .map(|g| g.name.clone());
                let kind = if x86 && o == 0 {
                    "return address"
                } else if *pushed {
                    "saved register"
                } else if o >= 0 {
                    "argument"
                } else {
                    "local"
                };
                obj(vec![
                    ("offset", Json::I64(o)),
                    ("size", Json::U64(u64::from(*size))),
                    ("key", Json::str(key.clone())),
                    (
                        "name",
                        Json::str(
                            given.unwrap_or_else(|| v.map_or(key.clone(), |v| v.name.clone())),
                        ),
                    ),
                    (
                        "type",
                        Json::str(v.map_or_else(String::new, |v| v.ty.clone())),
                    ),
                    ("kind", Json::str(kind)),
                    ("written", Json::Bool(*written)),
                    ("uses", Json::Array(at.iter().map(|a| hex(*a)).collect())),
                ])
            })
            .collect();
        let sp = self.sp_map(&f);
        let deepest = sp.values().copied().min().unwrap_or(0).min(0);
        Ok(obj(vec![
            ("addr", hex(fa)),
            ("name", Json::str(f.name.clone())),
            ("size", Json::U64(deepest.unsigned_abs())),
            ("word", Json::U64(word as u64)),
            ("rows", Json::Array(rows)),
        ]))
    }

    /// The name of the frame slot an instruction's memory operand uses.
    pub(super) fn stack_names(&self, f: &Function) -> BTreeMap<u64, String> {
        let mut names = BTreeMap::new();
        let given = self.project.locals.get(&f.addr);
        for u in self.frame_uses(f) {
            let key = if u.offset < 0 {
                format!("var_{:x}", -u.offset)
            } else {
                format!("arg_{:x}", u.offset)
            };
            let name = given
                .and_then(|m| m.get(&key))
                .filter(|g| !g.name.is_empty())
                .map_or(key.clone(), |g| g.name.clone());
            names.entry(u.insn).or_insert(name);
        }
        names
    }

    /// The context numbers are shown in: names and equates.
    pub(super) fn with_ctx<T>(&self, f: impl FnOnce(&Ctx) -> T) -> T {
        let name = |a: u64| {
            self.a
                .name_of(a)
                .map(str::to_string)
                .or_else(|| self.a.image.region(a).map(|_| self.place(a)))
        };
        let equate = |n: &str| self.project.equates.get(n).copied();
        f(&Ctx {
            lib: &self.a.types.lib,
            name: &name,
            equate: &equate,
        })
    }

    pub(super) fn show_number(&self, v: u64, how: &str) -> Result<String, String> {
        self.with_ctx(|cx| crate::operand::number_in(v, how, cx))
    }

    // ---- problems ----

    /// IDA's Problems window: what analysis couldn't do, by address.
    pub(super) fn problems(&self, r: &Json) -> Json {
        let limit = r.get("decompile").and_then(Json::as_u64).unwrap_or(1500) as usize;
        let (rows, more) = self.found_problems(limit);
        obj(vec![
            (
                "rows",
                Json::Array(
                    rows.into_iter()
                        .map(|(a, k, t)| {
                            obj(vec![
                                ("addr", hex(a)),
                                ("kind", Json::str(k)),
                                ("text", Json::str(t)),
                                ("where", Json::str(self.place(a))),
                            ])
                        })
                        .collect(),
                ),
            ),
            ("more", Json::Bool(more)),
        ])
    }

    /// Problems by address, with the decompiler's notes on the first `limit`
    /// functions, and whether there were more functions than that.
    pub(super) fn found_problems(&self, limit: usize) -> (Vec<(u64, &'static str, String)>, bool) {
        let mut rows: Vec<(u64, &'static str, String)> = Vec::new();
        for f in self.a.functions.values() {
            if let Some(b) = f.bad {
                rows.push((
                    b,
                    "decoding",
                    format!("bytes at 0x{b:x} don't decode, so {} ends early", f.name),
                ));
            }
            if f.unresolved_jumps > 0 {
                for b in &f.blocks {
                    let Some(i) = self.a.insns(b).pop() else {
                        continue;
                    };
                    let tail = f.refs.iter().any(|x| x.from == i.addr);
                    let table = f.switches.iter().any(|s| s.0 == i.addr);
                    if i.flow == Flow::Jump && i.target.is_none() && !tail && !table {
                        rows.push((i.addr, "jump", format!("where `{i}` goes isn't known")));
                    }
                }
            }
            for x in f.refs.iter().filter(|x| x.kind == RefKind::Call) {
                if self.a.image.region(x.to).is_none() && !self.a.image.imports.contains_key(&x.to)
                {
                    rows.push((
                        x.from,
                        "call",
                        format!("calls 0x{:x}, outside the file", x.to),
                    ));
                }
            }
        }
        for (&at, how) in &self.project.formats {
            let shown = self.insn_at(at).ok().map(|i| i.to_string());
            let ops = shown
                .as_deref()
                .and_then(|s| s.split_once(' '))
                .map_or("", |x| x.1);
            let bad = if how == "stack" {
                None
            } else {
                self.with_ctx(|cx| crate::operand::show_in(ops, how, cx))
                    .err()
            };
            if let Some(e) = bad {
                rows.push((at, "operand", format!("shown as {how}, but {e}")));
            }
        }
        let mut more = false;
        for (n, f) in self
            .a
            .functions
            .values()
            .filter(|f| f.thunk.is_none())
            .enumerate()
        {
            if n >= limit {
                more = true;
                break;
            }
            if f.blocks.len() > 400 {
                continue;
            }
            for note in decompile::decompile(&self.a, f).notes {
                rows.push((f.addr, "decompiler", note));
            }
        }
        rows.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(b.1)));
        (rows, more)
    }

    // ---- trees ----

    /// Ghidra's Program Trees: each segment, then what is in it.
    fn program_tree(&self) -> Json {
        let im = &self.a.image;
        let rows = im
            .regions
            .iter()
            .map(|g| {
                let end = g.va + g.size;
                let mut kids: Vec<Json> = self
                    .a
                    .functions
                    .range(g.va..end)
                    .take(5000)
                    .map(|(a, f)| {
                        obj(vec![
                            ("addr", hex(*a)),
                            ("name", Json::str(f.name.clone())),
                            ("kind", Json::str("function")),
                        ])
                    })
                    .collect();
                kids.extend(self.a.types.data.range(g.va..end).take(5000).map(|(a, t)| {
                    obj(vec![
                        ("addr", hex(*a)),
                        ("name", Json::str(self.name(*a))),
                        ("kind", Json::str("data")),
                        ("type", Json::str(self.a.types.lib.name(t))),
                    ])
                }));
                obj(vec![
                    ("name", Json::str(g.name.clone())),
                    ("addr", hex(g.va)),
                    ("size", Json::U64(g.size)),
                    ("perms", Json::str(g.perms.to_string())),
                    ("code", Json::Bool(g.code)),
                    ("items", Json::Array(kids)),
                ])
            })
            .collect();
        obj(vec![("rows", Json::Array(rows))])
    }

    /// Ghidra's Symbol Tree: imports, exports, functions, labels, and names
    /// grouped by namespace.
    fn symbol_tree(&self) -> Json {
        let im = &self.a.image;
        let row = |a: u64, n: &str| obj(vec![("addr", hex(a)), ("name", Json::str(n))]);
        let mut imports: BTreeMap<&str, u64> = BTreeMap::new();
        for (a, n) in &im.imports {
            imports.entry(n).or_insert(*a);
        }
        let keep = |_: &str| true;
        let exports = self.more_list("exports", &keep).unwrap_or_default();
        let functions: Vec<Json> = self
            .a
            .functions
            .values()
            .filter(|f| f.thunk.is_none())
            .map(|f| row(f.addr, &f.name))
            .collect();
        let labels: Vec<Json> = im
            .names
            .iter()
            .filter(|(a, _)| !self.a.functions.contains_key(a))
            .map(|(a, n)| row(*a, n))
            .chain(
                self.project
                    .names
                    .iter()
                    .filter(|(a, _)| !self.a.functions.contains_key(a))
                    .map(|(a, n)| row(*a, n)),
            )
            .collect();
        let mut spaces: BTreeMap<String, Vec<Json>> = BTreeMap::new();
        for f in self.a.functions.values() {
            if let Some((ns, last)) = f.name.rsplit_once("::") {
                spaces
                    .entry(ns.to_string())
                    .or_default()
                    .push(row(f.addr, last));
            }
        }
        let group = |name: &str, rows: Vec<Json>| {
            obj(vec![("name", Json::str(name)), ("rows", Json::Array(rows))])
        };
        obj(vec![(
            "groups",
            Json::Array(vec![
                group("Imports", imports.iter().map(|(n, a)| row(*a, n)).collect()),
                group("Exports", exports),
                group("Functions", functions),
                group("Labels", labels),
                group(
                    "Namespaces",
                    spaces
                        .into_iter()
                        .map(|(ns, rows)| {
                            obj(vec![("name", Json::str(ns)), ("rows", Json::Array(rows))])
                        })
                        .collect(),
                ),
            ]),
        )])
    }

    // ---- lists ----

    /// Lists of phase 1: string references, calls into other modules,
    /// equates, and the analyst's patches.
    pub(super) fn views_list(&self, what: &str, keep: &dyn Fn(&str) -> bool) -> Option<Vec<Json>> {
        Some(match what {
            "strrefs" => {
                let mut out = Vec::new();
                for f in self.a.functions.values() {
                    for x in f
                        .refs
                        .iter()
                        .filter(|x| !matches!(x.kind, RefKind::Call | RefKind::TailCall))
                    {
                        let Some(s) = self.a.image.string(x.to).filter(|s| s.chars().count() >= 2)
                        else {
                            continue;
                        };
                        if self.a.image.is_code(x.to) || !(keep(&s) || keep(&f.name)) {
                            continue;
                        }
                        out.push(obj(vec![
                            ("addr", hex(x.from)),
                            ("name", Json::str(s)),
                            ("where", Json::str(self.place(x.from))),
                            ("to", hex(x.to)),
                        ]));
                    }
                }
                out
            }
            "intercalls" => {
                let mut out = Vec::new();
                for f in self.a.functions.values().filter(|f| f.thunk.is_none()) {
                    for x in f
                        .refs
                        .iter()
                        .filter(|x| matches!(x.kind, RefKind::Call | RefKind::TailCall))
                    {
                        let target =
                            self.a.image.imports.get(&x.to).cloned().or_else(|| {
                                self.a.functions.get(&x.to).and_then(|g| g.thunk.clone())
                            });
                        let Some(t) = target else { continue };
                        if !(keep(&t) || keep(&f.name)) {
                            continue;
                        }
                        out.push(obj(vec![
                            ("addr", hex(x.from)),
                            ("name", Json::str(t)),
                            ("where", Json::str(self.place(x.from))),
                            ("to", hex(x.to)),
                        ]));
                    }
                }
                out
            }
            "equates" => self
                .project
                .equates
                .iter()
                .filter(|(n, _)| keep(n))
                .map(|(n, v)| {
                    let tag = format!("equ:{n}");
                    let uses: Vec<Json> = self
                        .project
                        .formats
                        .iter()
                        .filter(|(_, f)| **f == tag)
                        .map(|(a, _)| hex(*a))
                        .collect();
                    obj(vec![
                        ("addr", uses.first().cloned().unwrap_or_else(|| hex(0))),
                        ("name", Json::str(n.clone())),
                        ("value", Json::str(format!("0x{v:x}"))),
                        ("refs", num(uses.len())),
                        ("uses", Json::Array(uses)),
                    ])
                })
                .collect(),
            "patches" => self
                .patches
                .iter()
                .enumerate()
                .map(|(i, p)| {
                    obj(vec![
                        ("addr", hex(p.addr)),
                        (
                            "name",
                            Json::str(format!(
                                "{} → {}",
                                super::bytes_hex(&p.old),
                                super::bytes_hex(&p.new)
                            )),
                        ),
                        ("where", Json::str(self.place(p.addr))),
                        ("index", num(i)),
                        ("size", num(p.new.len())),
                    ])
                })
                .collect(),
            _ => return None,
        })
    }

    // ---- graphs ----

    /// `{"do":"graph","what":…,"addr":…,"depth":2}`: `calls` (the whole call
    /// graph, its best connected functions), `proximity` (callers and
    /// callees around one), `xrefs-to` and `xrefs-from`.
    fn graph(&self, r: &Json) -> Reply {
        let depth = r
            .get("depth")
            .and_then(Json::as_u64)
            .unwrap_or(2)
            .clamp(1, 4) as u32;
        let what = text(r, "what");
        let calls = |k: RefKind| matches!(k, RefKind::Call | RefKind::TailCall);
        let mut nodes: BTreeSet<u64> = BTreeSet::new();
        let mut edges: BTreeSet<(u64, u64)> = BTreeSet::new();
        let root = match what {
            "calls" => {
                let mut degree: BTreeMap<u64, usize> = BTreeMap::new();
                for f in self.a.functions.values() {
                    for x in f.refs.iter().filter(|x| calls(x.kind)) {
                        edges.insert((f.addr, x.to));
                        *degree.entry(f.addr).or_default() += 1;
                        *degree.entry(x.to).or_default() += 1;
                    }
                }
                let mut best: Vec<(usize, u64)> = degree.into_iter().map(|(a, d)| (d, a)).collect();
                best.sort_by(|a, b| b.cmp(a));
                nodes = best.into_iter().take(MAX_NODES).map(|x| x.1).collect();
                None
            }
            "proximity" | "xrefs-to" | "xrefs-from" => {
                let at = addr(r, "addr")?;
                let start = if what == "xrefs-to" {
                    at
                } else {
                    self.func_of(at)?
                };
                nodes.insert(start);
                let mut frontier = vec![start];
                for _ in 0..depth {
                    let mut next = Vec::new();
                    for &n in &frontier {
                        let up = what != "xrefs-from";
                        let down = what != "xrefs-to";
                        if up {
                            for x in self.a.xrefs_to(n) {
                                if what == "proximity" && !calls(x.kind) {
                                    continue;
                                }
                                edges.insert((x.func, n));
                                if nodes.insert(x.func) {
                                    next.push(x.func);
                                }
                            }
                        }
                        if down {
                            if let Some(f) = self.a.functions.get(&n) {
                                for x in &f.refs {
                                    if what == "proximity" && !calls(x.kind) {
                                        continue;
                                    }
                                    edges.insert((n, x.to));
                                    if nodes.insert(x.to) {
                                        next.push(x.to);
                                    }
                                }
                            }
                        }
                        if nodes.len() >= MAX_NODES {
                            break;
                        }
                    }
                    frontier = next;
                }
                Some(start)
            }
            w => {
                return Err(format!(
                    "no graph {w:?}: calls, proximity, xrefs-to or xrefs-from"
                ))
            }
        };
        edges.retain(|(a, b)| nodes.contains(a) && nodes.contains(b) && a != b);
        let kind = |a: u64| {
            if self.a.image.imports.contains_key(&a)
                || self.a.functions.get(&a).is_some_and(|f| f.thunk.is_some())
            {
                "import"
            } else if self.a.functions.contains_key(&a) {
                "function"
            } else if self.a.image.string(a).is_some_and(|s| s.len() >= 3) {
                "string"
            } else {
                "data"
            }
        };
        Ok(obj(vec![
            ("root", root.map_or(Json::Null, hex)),
            (
                "nodes",
                Json::Array(
                    nodes
                        .iter()
                        .map(|&a| {
                            obj(vec![
                                ("a", hex(a)),
                                ("name", Json::str(self.place(a))),
                                ("kind", Json::str(kind(a))),
                            ])
                        })
                        .collect(),
                ),
            ),
            (
                "edges",
                Json::Array(
                    edges
                        .iter()
                        .map(|(a, b)| Json::Array(vec![hex(*a), hex(*b)]))
                        .collect(),
                ),
            ),
        ]))
    }

    // ---- the next thing of a kind ----

    /// Code and defined data as intervals, sorted.
    fn explored(&self) -> Vec<(u64, u64)> {
        let mut v: Vec<(u64, u64)> = self
            .a
            .functions
            .values()
            .flat_map(|f| f.blocks.iter().map(|b| (b.start, b.end)))
            .collect();
        let lib = &self.a.types.lib;
        v.extend(
            self.a
                .types
                .data
                .iter()
                .map(|(a, t)| (*a, a + lib.size_of(t).unwrap_or(1).max(1))),
        );
        v.extend(
            self.project
                .aligns
                .iter()
                .map(|(a, n)| (*a, a + (n - a % n))),
        );
        v.sort_unstable();
        let mut out: Vec<(u64, u64)> = Vec::new();
        for (s, e) in v {
            match out.last_mut() {
                Some(l) if s <= l.1 => l.1 = l.1.max(e),
                _ => out.push((s, e)),
            }
        }
        out
    }

    /// `{"do":"next","what":…,"addr":…}`: where the next code, data,
    /// unexplored or explored bytes, void operand, use of an immediate
    /// `value`, or problem is after an address, as IDA's Jump menu finds.
    fn next(&self, r: &Json) -> Reply {
        let at = addr(r, "addr")?;
        let what = text(r, "what");
        let found = match what {
            "code" => {
                let in_block = self.a.function_at(at).and_then(|f| {
                    let b = f.blocks.iter().find(|b| b.start <= at && at < b.end)?;
                    self.a
                        .insns(b)
                        .into_iter()
                        .find(|i| i.addr > at)
                        .map(|i| i.addr)
                });
                in_block.or_else(|| {
                    self.a
                        .functions
                        .values()
                        .flat_map(|f| f.blocks.iter().map(|b| b.start))
                        .filter(|&s| s > at)
                        .min()
                })
            }
            "data" => {
                let im = &self.a.image;
                let named = im
                    .names
                    .range(at + 1..)
                    .map(|(a, _)| *a)
                    .find(|a| !im.is_code(*a));
                let typed = self.a.types.data.range(at + 1..).next().map(|x| *x.0);
                let aligned = self.project.aligns.range(at + 1..).next().map(|x| *x.0);
                [named, typed, aligned].into_iter().flatten().min()
            }
            "unexplored" | "explored" => {
                let iv = self.explored();
                let inside = |a: u64| {
                    let i = iv.partition_point(|x| x.0 <= a);
                    i > 0 && a < iv[i - 1].1
                };
                let want = what == "explored";
                let mut a = at;
                // Leave the run the address is in, then find the next of the kind.
                let mapped = |a: u64| {
                    self.a
                        .image
                        .region(a)
                        .is_some_and(|g| a - g.va < g.len as u64)
                };
                let next_edge = |a: u64| -> Option<u64> {
                    let i = iv.partition_point(|x| x.0 <= a);
                    if i > 0 && a < iv[i - 1].1 {
                        Some(iv[i - 1].1)
                    } else {
                        iv.get(i).map(|x| x.0)
                    }
                };
                let region_end = |a: u64| self.a.image.region(a).map(|g| g.va + g.len as u64);
                let mut found = None;
                for _ in 0..100_000 {
                    if inside(a) == want && a != at && mapped(a) {
                        found = Some(a);
                        break;
                    }
                    let step = match (next_edge(a), region_end(a)) {
                        (Some(e), Some(r)) => e.min(r),
                        (Some(e), None) => e,
                        (None, Some(r)) => r,
                        (None, None) => break,
                    };
                    let step = if step <= a { a + 1 } else { step };
                    // Between regions, jump to the next one.
                    a = if mapped(step) {
                        step
                    } else {
                        match self
                            .a
                            .image
                            .regions
                            .iter()
                            .filter(|g| g.va >= step && g.len > 0)
                            .map(|g| g.va)
                            .min()
                        {
                            Some(n) => n,
                            None => break,
                        }
                    };
                }
                found
            }
            "void" | "imm" => {
                let value = if what == "imm" {
                    Some(
                        super::more::number(text(r, "value"))
                            .ok_or("give the value, in hex (0x…) or decimal")?,
                    )
                } else {
                    None
                };
                let im = &self.a.image;
                let mut best: Option<u64> = None;
                for f in self.a.functions.values() {
                    for b in f.blocks.iter().filter(|b| b.end > at) {
                        for i in self.a.insns(b).into_iter().filter(|i| i.addr > at) {
                            if best.is_some_and(|x| i.addr >= x) {
                                break;
                            }
                            let hit = i.ops.iter().any(|o| match o {
                                Operand::Imm(v) | Operand::Dec(v) => match value {
                                    Some(want) => *v as u64 == want,
                                    None => {
                                        *v as u64 >= 0x1000
                                            && im.region(*v as u64).is_some()
                                            && !self.project.formats.contains_key(&i.addr)
                                    }
                                },
                                _ => false,
                            });
                            if hit {
                                best = Some(i.addr);
                            }
                        }
                    }
                }
                best
            }
            "problem" => {
                let p = self.problems(&obj(vec![("decompile", Json::U64(300))]));
                p.get("rows")
                    .and_then(Json::as_array)
                    .unwrap_or(&[])
                    .iter()
                    .filter_map(|x| addr(x, "addr").ok())
                    .find(|&a| a > at)
            }
            w => {
                return Err(format!(
                    "no next {w:?}: code, data, unexplored, explored, void, imm or problem"
                ))
            }
        };
        let a = found.ok_or_else(|| format!("nothing of that kind after 0x{at:x}"))?;
        Ok(obj(vec![
            ("addr", hex(a)),
            ("where", Json::str(self.place(a))),
        ]))
    }

    /// `{"do":"file-offset","offset":"0x400"}`: the address of a byte of the
    /// file.
    fn at_offset(&self, r: &Json) -> Reply {
        let off = addr(r, "offset")?;
        let a = usize::try_from(off)
            .ok()
            .and_then(|o| self.a.image.va_of(o))
            .ok_or_else(|| format!("offset 0x{off:x} isn't loaded at any address"))?;
        Ok(obj(vec![
            ("addr", hex(a)),
            ("where", Json::str(self.place(a))),
        ]))
    }

    /// `{"do":"field-refs","type":"struct conn","field":"next"}`: every line
    /// of pseudo-C that uses a field, as IDA's Ctrl X on a field does. The
    /// first 2000 functions are read.
    fn field_refs(&self, r: &Json) -> Reply {
        let ty = text(r, "type").trim();
        let field = text(r, "field").trim();
        let tag = ty
            .trim_start_matches("struct ")
            .trim_start_matches("union ")
            .trim();
        let t = self.a.types.lib.parse_type(ty)?;
        if !matches!(
            self.a.types.lib.resolve(&t),
            repx_core::types::Type::Record(_)
        ) {
            return Err(format!("{ty} isn't a structure or union"));
        }
        let mut out = Vec::new();
        for f in self
            .a
            .functions
            .values()
            .filter(|f| f.thunk.is_none() && f.blocks.len() <= 400)
            .take(2000)
        {
            let d = decompile::decompile(&self.a, f);
            for u in &d.fields {
                if u.record == tag && u.field == field {
                    let l = &d.lines[u.line];
                    let at = l.addr.unwrap_or(f.addr);
                    out.push(obj(vec![
                        ("addr", hex(at)),
                        ("where", Json::str(self.place(at))),
                        ("text", Json::str(l.text.trim().to_string())),
                        ("code", Json::Bool(true)),
                    ]));
                }
            }
        }
        Ok(obj(vec![
            ("rows", Json::Array(out)),
            ("more", Json::Bool(false)),
        ]))
    }

    // ---- searches ----

    /// Searches beyond bytes, text, numbers and instruction text.
    pub(super) fn search_more(
        &self,
        what: &str,
        r: &Json,
        limit: usize,
    ) -> Result<Vec<Json>, String> {
        let im = &self.a.image;
        let q = text(r, "q");
        let hit = |a: u64, what: String| {
            obj(vec![
                ("addr", hex(a)),
                ("where", Json::str(self.place(a))),
                ("text", Json::str(what)),
                ("code", Json::Bool(im.is_code(a))),
            ])
        };
        let insns = || {
            self.a.functions.values().flat_map(move |f| {
                f.blocks
                    .iter()
                    .flat_map(move |b| self.a.insns(b).into_iter().map(move |i| (f, i)))
            })
        };
        let mut out = Vec::new();
        match what {
            // Text that matches a pattern: in strings, the listing, the
            // pseudo-C, or names.
            "regex" => {
                let re = Regex::new(q, !matches!(r.get("case"), Some(Json::Bool(true))))?;
                match text(r, "in") {
                    "" | "strings" => {
                        for g in &im.regions {
                            let data = im.data.get(g.off..g.off + g.len).unwrap_or(&[]);
                            for s in repx_core::strings::extract(data, 3) {
                                if out.len() >= limit {
                                    break;
                                }
                                if re.is_match(&s.text) {
                                    out.push(hit(g.va + s.offset as u64, format!("{:?}", s.text)));
                                }
                            }
                        }
                    }
                    "insn" => {
                        for (f, i) in insns() {
                            if out.len() >= limit {
                                break;
                            }
                            let s = match self.a.comment(f, &i) {
                                Some(c) => format!("{i}  ; {c}"),
                                None => i.to_string(),
                            };
                            if re.is_match(&s) {
                                out.push(hit(i.addr, s));
                            }
                        }
                    }
                    "pseudo" => {
                        'p: for f in self.a.functions.values().filter(|f| f.thunk.is_none()).take(2000) {
                            for l in decompile::decompile(&self.a, f).lines {
                                if re.is_match(&l.text) {
                                    out.push(hit(l.addr.unwrap_or(f.addr), l.text.trim().to_string()));
                                    if out.len() >= limit {
                                        break 'p;
                                    }
                                }
                            }
                        }
                    }
                    "names" => {
                        let keep = |_: &str| true;
                        for row in self.named_list("names", &keep) {
                            let n = text(&row, "name").to_string();
                            if re.is_match(&n) {
                                out.push(hit(addr(&row, "addr").unwrap_or(0), n));
                                if out.len() >= limit {
                                    break;
                                }
                            }
                        }
                    }
                    w => return Err(format!("search {w:?}? strings, insn, pseudo or names")),
                }
            }
            // Ghidra's For Scalars: constants in code within a range.
            "scalars" => {
                let lo = super::more::number(text(r, "min")).ok_or("give the smallest value")?;
                let hi = super::more::number(text(r, "max")).ok_or("give the largest value")?;
                for (_, i) in insns() {
                    if out.len() >= limit {
                        break;
                    }
                    let v = i.ops.iter().find_map(|o| {
                        let v = match o {
                            Operand::Imm(v) | Operand::Dec(v) => *v as u64,
                            Operand::Mem(m) if m.disp != 0 && m.addr.is_none() => m.disp as u64,
                            _ => return None,
                        };
                        (lo..=hi).contains(&v).then_some(v)
                    });
                    if let Some(v) = v {
                        out.push(hit(i.addr, format!("{i}   ; 0x{v:x}")));
                    }
                }
            }
            // Ghidra's For Address Tables: runs of pointers into the file.
            "tables" => {
                let w = im.ptr_size();
                let least = r.get("min").and_then(Json::as_u64).unwrap_or(3).max(2) as usize;
                for g in im.regions.iter().filter(|g| !g.code) {
                    let data = im.data.get(g.off..g.off + g.len).unwrap_or(&[]);
                    let mut k = 0;
                    while k + w <= data.len() && out.len() < limit {
                        let ptr = |k: usize| {
                            let b = data.get(k..k + w)?;
                            let v = if w == 8 {
                                u64::from_le_bytes(b.try_into().ok()?)
                            } else {
                                u64::from(u32::from_le_bytes(b.try_into().ok()?))
                            };
                            (v >= 0x1000 && im.region(v).is_some()).then_some(v)
                        };
                        let mut n = 0;
                        while ptr(k + n * w).is_some() {
                            n += 1;
                        }
                        if n >= least {
                            out.push(hit(g.va + k as u64, format!("{n} pointers")));
                            k += n * w;
                        } else {
                            k += w;
                        }
                    }
                }
            }
            // Ghidra's For Direct References: where an address is stored
            // as a pointer, and code that uses it.
            "direct" => {
                let target = super::more::number(q).ok_or("give the address")?;
                for x in self.a.xrefs_to(target).iter().take(limit) {
                    out.push(hit(x.from, format!("{} from code", x.kind.label())));
                }
                let w = im.ptr_size() as u8;
                for (a, size) in repx_core::search::value(im, target, limit.saturating_sub(out.len())) {
                    if size == w && !im.is_code(a) {
                        out.push(hit(a, format!("stored as a {w}-byte pointer")));
                    }
                }
            }
            // Ghidra's For Encoded Strings: text that isn't ASCII bytes.
            "encoded" => {
                let least = r.get("min").and_then(Json::as_u64).unwrap_or(5).max(3) as usize;
                for g in &im.regions {
                    let data = im.data.get(g.off..g.off + g.len).unwrap_or(&[]);
                    for (enc, unit) in [("UTF-16LE", 2usize), ("UTF-16BE", 2), ("UTF-32LE", 4)] {
                        let mut k = 0;
                        while k + unit <= data.len() && out.len() < limit {
                            let ch = |k: usize| -> Option<char> {
                                let b = data.get(k..k + unit)?;
                                let v = match enc {
                                    "UTF-16LE" => u32::from(u16::from_le_bytes([b[0], b[1]])),
                                    "UTF-16BE" => u32::from(u16::from_be_bytes([b[0], b[1]])),
                                    _ => u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
                                };
                                char::from_u32(v).filter(|c| (' '..='~').contains(c) || matches!(c, '\t' | '\n'))
                            };
                            let mut s = String::new();
                            while let Some(c) = ch(k + s.len() * unit) {
                                s.push(c);
                                if s.len() > 400 {
                                    break;
                                }
                            }
                            if s.len() >= least {
                                out.push(hit(g.va + k as u64, format!("{enc} {s:?}")));
                                k += s.len() * unit;
                            } else {
                                k += unit;
                            }
                        }
                    }
                }
            }
            // Ghidra's For Matching Instructions: the same operation on
            // operands of the same kinds, whatever the constants.
            "like" => {
                let at = addr(r, "addr")?;
                let model = self.insn_at(at)?;
                let shape = |i: &Insn| -> Vec<String> {
                    i.ops
                        .iter()
                        .map(|o| match o {
                            Operand::Reg(r) => r.to_string(),
                            Operand::Mem(m) => format!("mem{}:{:?}", m.size, m.base.map(|b| b.to_string())),
                            Operand::Imm(_) | Operand::Dec(_) | Operand::Bits(_) => "imm".into(),
                            Operand::Target(_) | Operand::Addr(_) => "addr".into(),
                            o => o.to_string(),
                        })
                        .collect()
                };
                let want = (model.mnemonic.clone(), shape(&model));
                for (_, i) in insns() {
                    if out.len() >= limit {
                        break;
                    }
                    if i.mnemonic == want.0 && shape(&i) == want.1 {
                        out.push(hit(i.addr, i.to_string()));
                    }
                }
            }
            // IDA's Search ▸ Not function: code no function covers.
            "notfunc" => {
                let covered: BTreeSet<(u64, u64)> = self.explored().into_iter().collect();
                let covered: Vec<(u64, u64)> = covered.into_iter().collect();
                let inside = |a: u64| {
                    let i = covered.partition_point(|x| x.0 <= a);
                    i > 0 && a < covered[i - 1].1
                };
                for g in im.regions.iter().filter(|g| g.code) {
                    let mut a = g.va;
                    let end = g.va + g.len as u64;
                    while a < end && out.len() < limit {
                        if inside(a) {
                            let i = covered.partition_point(|x| x.0 <= a);
                            a = covered[i - 1].1;
                            continue;
                        }
                        let b = im.bytes(a);
                        // Padding is not forgotten code.
                        if b.first().is_some_and(|x| matches!(x, 0 | 0xcc | 0x90)) {
                            a += 1;
                            continue;
                        }
                        match repx_core::disasm::decode(im.arch(), b, a) {
                            Some(i) => {
                                out.push(hit(a, i.to_string()));
                                let next = covered.iter().map(|x| x.0).find(|&s| s > a).unwrap_or(end);
                                a = next;
                            }
                            None => a += 1,
                        }
                    }
                }
            }
            // IDA's suspicious operands: constants that look like addresses
            // in the file, not marked as anything.
            "suspicious" => {
                for (_, i) in insns() {
                    if out.len() >= limit {
                        break;
                    }
                    if self.project.formats.contains_key(&i.addr) {
                        continue;
                    }
                    let sus = i.ops.iter().find_map(|o| match o {
                        Operand::Imm(v) | Operand::Dec(v) if *v as u64 >= 0x1000 && im.region(*v as u64).is_some() => Some(*v as u64),
                        _ => None,
                    });
                    if let Some(v) = sus {
                        out.push(hit(i.addr, format!("{i}   ; 0x{v:x} is in {}", self.place(v))));
                    }
                }
            }
            // IDA's error operands: a chosen way of showing that no longer
            // applies.
            "errors" => {
                for row in self.problems(&obj(vec![("decompile", Json::U64(0))])).get("rows").and_then(Json::as_array).unwrap_or(&[]) {
                    if text(row, "kind") == "operand" {
                        out.push(hit(addr(row, "addr").unwrap_or(0), text(row, "text").to_string()));
                    }
                }
            }
            // IDA's Find all occurrences: text anywhere in the listing.
            "all" => {
                let want = q.trim().to_lowercase();
                if want.is_empty() {
                    return Err("search for some text".into());
                }
                for (f, i) in insns() {
                    if out.len() >= limit {
                        break;
                    }
                    let mut line = format!("{} {}", self.place(i.addr), i);
                    if let Some(c) = self.a.comment(f, &i) {
                        line.push_str(&format!("  ; {c}"));
                    }
                    if let Some(c) = self.project.comments.get(&i.addr) {
                        line.push_str(&format!("  ; {c}"));
                    }
                    if line.to_lowercase().contains(&want) {
                        out.push(hit(i.addr, line));
                    }
                }
            }
            w => {
                return Err(format!(
                    "can't search for {w:?}: bytes, text, value, insn, pseudo, regex, scalars, tables, direct, encoded, like, notfunc, suspicious, errors or all"
                ))
            }
        }
        out.truncate(limit);
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::super::Workbench;
    use repx_core::Json;

    const TYPES: &[u8] = include_bytes!("../../../repx-core/tests/fixtures/types_x64.o");
    const MIND: &[u8] = include_bytes!("../../../repx-core/tests/fixtures/mind_x64.o");

    fn ask(w: &mut Workbench, r: &str) -> Json {
        let t = w.call_text(r);
        let j = Json::parse(&t).unwrap_or_else(|e| panic!("{e}: {t}"));
        assert!(j.get("error").is_none(), "{r} -> {j}");
        j
    }

    fn rows(j: &Json) -> &[Json] {
        j.get("rows")
            .and_then(Json::as_array)
            .unwrap_or_else(|| panic!("{j}"))
    }

    fn s<'j>(j: &'j Json, k: &str) -> &'j str {
        j.get(k)
            .and_then(Json::as_str)
            .unwrap_or_else(|| panic!("{k} in {j}"))
    }

    fn at(w: &mut Workbench, name: &str) -> String {
        s(
            &ask(w, &format!(r#"{{"do":"locate","q":"{name}"}}"#)),
            "addr",
        )
        .to_string()
    }

    #[test]
    fn stack_frames_and_the_stack_pointer() {
        let hello = include_bytes!("../../../repx-core/tests/fixtures/hello_x64.o");
        let mut w = Workbench::open("hello", hello, None).unwrap();
        let f = at(&mut w, "main");
        let fr = ask(&mut w, &format!(r#"{{"do":"frame","addr":"{f}"}}"#));
        assert!(fr.get("size").and_then(Json::as_u64) > Some(0), "{fr}");
        let locals: Vec<&Json> = rows(&fr)
            .iter()
            .filter(|r| s(r, "kind") == "local")
            .collect();
        assert!(!locals.is_empty(), "{fr}");
        let first = locals[0];
        assert!(s(first, "key").starts_with("var_"));
        // Renamed in the frame, renamed in the pseudo-C.
        let key = s(first, "key").to_string();
        ask(
            &mut w,
            &format!(r#"{{"do":"local","func":"{f}","var":"{key}","name":"addr_buf"}}"#),
        );
        let fr = ask(&mut w, &format!(r#"{{"do":"frame","addr":"{f}"}}"#));
        assert!(rows(&fr).iter().any(|r| s(r, "name") == "addr_buf"), "{fr}");
        // Each instruction has the stack pointer before it.
        let j = ask(&mut w, &format!(r#"{{"do":"function","addr":"{f}"}}"#));
        let insns: Vec<Json> = j
            .get("blocks")
            .and_then(Json::as_array)
            .unwrap()
            .iter()
            .flat_map(|b| b.get("insns").and_then(Json::as_array).unwrap().to_vec())
            .collect();
        let sp = |i: &Json| match i.get("sp") {
            Some(Json::I64(v)) => Some(*v),
            Some(Json::U64(v)) => Some(*v as i64),
            _ => None,
        };
        assert_eq!(sp(&insns[0]), Some(0));
        assert!(insns.iter().any(|i| sp(i) < Some(0)), "{j}");
        // K shows the slot's name in the operand.
        let uses = rows(&fr)
            .iter()
            .find(|r| s(r, "name") == "addr_buf")
            .unwrap()
            .get("uses")
            .and_then(Json::as_array)
            .unwrap()[0]
            .as_str()
            .unwrap()
            .to_string();
        ask(
            &mut w,
            &format!(r#"{{"do":"operand","addr":"{uses}","as":"stack"}}"#),
        );
        let j = ask(&mut w, &format!(r#"{{"do":"function","addr":"{f}"}}"#));
        assert!(j.to_string().contains("{addr_buf}"), "{j}");
    }

    #[test]
    fn problems_trees_and_lists() {
        let mut w = Workbench::open("types", TYPES, None).unwrap();
        let p = ask(&mut w, r#"{"do":"problems"}"#);
        assert!(p.get("rows").is_some());
        let t = ask(&mut w, r#"{"do":"tree"}"#);
        let text = rows(&t)
            .iter()
            .find(|r| s(r, "name") == ".text")
            .unwrap_or_else(|| panic!("{t}"));
        assert!(text
            .get("items")
            .and_then(Json::as_array)
            .unwrap()
            .iter()
            .any(|i| s(i, "name") == "conn_fd"));
        let st = ask(&mut w, r#"{"do":"symbol-tree"}"#);
        assert!(st.to_string().contains("\"Functions\"") && st.to_string().contains("count_busy"));
        let mut m = Workbench::open("mind", MIND, None).unwrap();
        let calls = ask(&mut m, r#"{"do":"list","what":"intercalls"}"#);
        assert!(
            rows(&calls).iter().any(|r| s(r, "name") == "socket"),
            "{calls}"
        );
        let hello = include_bytes!("../../../repx-core/tests/fixtures/hello_x64.o");
        let mut h = Workbench::open("hello", hello, None).unwrap();
        let refs = ask(&mut h, r#"{"do":"list","what":"strrefs"}"#);
        assert!(
            rows(&refs)
                .iter()
                .any(|r| s(r, "name").contains("elf probe") && s(r, "where").starts_with("main")),
            "{refs}"
        );
        let o = ask(&mut h, r#"{"do":"file-offset","offset":"0x40"}"#);
        assert!(s(&o, "addr").starts_with("0x"));
        assert!(h
            .call_text(r#"{"do":"file-offset","offset":"0xffffffff"}"#)
            .contains("error"));
    }

    #[test]
    fn graphs_of_calls_and_references() {
        let mut w = Workbench::open("types", TYPES, None).unwrap();
        let a = at(&mut w, "announce");
        let g = ask(
            &mut w,
            &format!(r#"{{"do":"graph","what":"proximity","addr":"{a}"}}"#),
        );
        let names: Vec<&str> = g
            .get("nodes")
            .and_then(Json::as_array)
            .unwrap()
            .iter()
            .map(|n| s(n, "name"))
            .collect();
        assert!(
            names.contains(&"announce") && names.contains(&"send_hdr"),
            "{g}"
        );
        assert!(!g.get("edges").and_then(Json::as_array).unwrap().is_empty());
        let send = at(&mut w, "send_hdr");
        let to = ask(
            &mut w,
            &format!(r#"{{"do":"graph","what":"xrefs-to","addr":"{send}"}}"#),
        );
        assert!(to.to_string().contains("announce"), "{to}");
        let from = ask(
            &mut w,
            &format!(r#"{{"do":"graph","what":"xrefs-from","addr":"{a}"}}"#),
        );
        assert!(from.to_string().contains("send_hdr"));
        let all = ask(&mut w, r#"{"do":"graph","what":"calls"}"#);
        assert!(all.get("nodes").and_then(Json::as_array).unwrap().len() >= 2);
        assert!(w
            .call_text(r#"{"do":"graph","what":"nope"}"#)
            .contains("error"));
    }

    #[test]
    fn next_code_data_unexplored_and_immediates() {
        let hello = include_bytes!("../../../repx-core/tests/fixtures/hello_x64.o");
        let mut w = Workbench::open("hello", hello, None).unwrap();
        let main = at(&mut w, "main");
        let n = ask(
            &mut w,
            &format!(r#"{{"do":"next","what":"code","addr":"{main}"}}"#),
        );
        assert_ne!(s(&n, "addr"), main);
        let d = ask(
            &mut w,
            &format!(r#"{{"do":"next","what":"data","addr":"{main}"}}"#),
        );
        assert!(s(&d, "addr").starts_with("0x"));
        let u = ask(
            &mut w,
            &format!(r#"{{"do":"next","what":"unexplored","addr":"{main}"}}"#),
        );
        let ua = s(&u, "addr").to_string();
        let e = ask(
            &mut w,
            &format!(r#"{{"do":"next","what":"explored","addr":"{ua}"}}"#),
        );
        assert_ne!(s(&e, "addr"), ua);
        // `elf probe %d` takes one argument, so main moves some constant.
        let start = format!("0x{:x}", u64::from_str_radix(&main[2..], 16).unwrap() - 1);
        let any = ask(
            &mut w,
            r#"{"do":"search","what":"scalars","min":"0","max":"0xffff"}"#,
        );
        let first = rows(&any)
            .first()
            .map(|r| s(r, "text").to_string())
            .unwrap_or_default();
        let v = first.rsplit("0x").next().unwrap_or("0");
        let i = ask(
            &mut w,
            &format!(r#"{{"do":"next","what":"imm","addr":"{start}","value":"0x{v}"}}"#),
        );
        assert!(s(&i, "addr").starts_with("0x"));
        assert!(w
            .call_text(&format!(r#"{{"do":"next","what":"imm","addr":"{main}"}}"#))
            .contains("error"));
    }

    #[test]
    fn void_operands_and_problems_are_found_next() {
        // mov eax, 0x1010 (an address in the file, shown as a number); then
        // jmp [rax*8 + 0x2000], through a table that isn't there.
        let mut code = vec![
            0x90u8, 0xb8, 0x10, 0x10, 0, 0, 0x90, 0xff, 0x24, 0xc5, 0, 0x20, 0, 0,
        ];
        code.resize(0x20, 0xcc);
        let mut w = Workbench::open_raw("raw", &code, repx_core::Arch::X86_64, 0x1000).unwrap();
        let v = ask(&mut w, r#"{"do":"next","what":"void","addr":"0x1000"}"#);
        assert_eq!(s(&v, "addr"), "0x1001");
        // Once shown as something, it is void no more.
        ask(&mut w, r#"{"do":"operand","addr":"0x1001","as":"hex"}"#);
        assert!(w
            .call_text(r#"{"do":"next","what":"void","addr":"0x1000"}"#)
            .contains("nothing of that kind"));
        let p = ask(&mut w, r#"{"do":"next","what":"problem","addr":"0x1000"}"#);
        assert_eq!(s(&p, "addr"), "0x1007", "{p}");
        let probs = ask(&mut w, r#"{"do":"problems"}"#);
        assert!(
            rows(&probs).iter().any(|r| s(r, "kind") == "jump"),
            "{probs}"
        );
    }

    #[test]
    fn structural_searches_find_what_they_name() {
        // ret; then, in no function: nop padding, mov eax, 0x1004 (an address
        // in the file, unmarked), ret.
        let mut code = vec![0xc3u8, 0x90, 0x90, 0xb8, 0x04, 0x10, 0, 0, 0xc3];
        code.resize(0x20, 0);
        let mut r = Workbench::open_raw("raw", &code, repx_core::Arch::X86_64, 0x1000).unwrap();
        let nf = ask(&mut r, r#"{"do":"search","what":"notfunc"}"#);
        assert_eq!(s(&rows(&nf)[0], "addr"), "0x1003", "{nf}");
        assert!(s(&rows(&nf)[0], "text").starts_with("mov eax"), "{nf}");
        // An immediate that points into the file, in a function's code.
        ask(&mut r, r#"{"do":"make-function","addr":"0x1003"}"#);
        let sus = ask(&mut r, r#"{"do":"search","what":"suspicious"}"#);
        assert_eq!(s(&rows(&sus)[0], "addr"), "0x1003", "{sus}");
        // Shown as an enum's member, then the enum is gone: an error operand.
        ask(&mut r, r#"{"do":"declare","c":"enum e { E4 = 0x1004 };"}"#);
        ask(
            &mut r,
            r#"{"do":"operand","addr":"0x1003","as":"enum:enum e"}"#,
        );
        assert!(rows(&ask(&mut r, r#"{"do":"search","what":"errors"}"#)).is_empty());
        ask(&mut r, r#"{"do":"undeclare","name":"enum e"}"#);
        let err = ask(&mut r, r#"{"do":"search","what":"errors"}"#);
        assert_eq!(s(&rows(&err)[0], "addr"), "0x1003", "{err}");
        // Big-endian UTF-16 text after the code.
        let e = ask(
            &mut r,
            r#"{"do":"patch","addr":"0x1010","bytes":"0048 0065 006c 006c 006f 0021"}"#,
        );
        assert!(e.get("rows").is_some());
        let e = ask(&mut r, r#"{"do":"search","what":"encoded"}"#);
        assert!(
            rows(&e)
                .iter()
                .any(|h| s(h, "addr") == "0x1010" && s(h, "text") == "UTF-16BE \"Hello!\""),
            "{e}"
        );
        // Two pointers in a row in data.
        let hello = include_bytes!("../../../repx-core/tests/fixtures/hello_x64.o");
        let mut w = Workbench::open("hello", hello, None).unwrap();
        let data = ask(&mut w, r#"{"do":"list","what":"strings"}"#);
        let at = s(&rows(&data)[0], "addr").to_string();
        ask(
            &mut w,
            &format!(
                r#"{{"do":"patch","addr":"{at}","bytes":"0000400000000000 4000400000000000"}}"#
            ),
        );
        let t = ask(&mut w, r#"{"do":"search","what":"tables","min":2}"#);
        assert!(
            rows(&t)
                .iter()
                .any(|h| s(h, "addr") == at && s(h, "text") == "2 pointers"),
            "{t}"
        );
        assert!(!rows(&ask(&mut w, r#"{"do":"search","what":"tables"}"#))
            .iter()
            .any(|h| s(h, "addr") == at));
    }

    #[test]
    fn searches_by_pattern_range_and_shape() {
        let mut w = Workbench::open("types", TYPES, None).unwrap();
        let r = ask(
            &mut w,
            r#"{"do":"search","what":"regex","in":"insn","q":"^mov\\s+eax, dword ptr \\[rdi\\]"}"#,
        );
        assert!(rows(&r).iter().any(|h| s(h, "where") == "conn_fd"), "{r}");
        let r = ask(
            &mut w,
            r#"{"do":"search","what":"regex","in":"names","q":"^count_"}"#,
        );
        assert!(rows(&r).iter().any(|h| s(h, "text") == "count_busy"));
        let r = ask(
            &mut w,
            r#"{"do":"search","what":"regex","in":"pseudo","q":"^return \\*\\(u32 \\*\\)a1;"}"#,
        );
        assert!(
            rows(&r)
                .iter()
                .any(|h| s(h, "where").starts_with("conn_fd")),
            "{r}"
        );
        assert!(w
            .call_text(r#"{"do":"search","what":"regex","q":"("}"#)
            .contains("error"));
        // Within a selection: conn_fd's bytes only.
        let fd = at(&mut w, "conn_fd");
        let a = u64::from_str_radix(&fd[2..], 16).unwrap();
        let inside = ask(
            &mut w,
            &format!(
                r#"{{"do":"search","what":"insn","q":"ret","from":"{fd}","to":"0x{:x}"}}"#,
                a + 4
            ),
        );
        assert_eq!(rows(&inside).len(), 1, "{inside}");
        // A selection of several pieces: conn_fd's, and the bytes after it,
        // but not what lies between two pieces.
        let pieces =
            |list: &str| format!(r#"{{"do":"search","what":"insn","q":"ret","ranges":[{list}]}}"#);
        let all = ask(&mut w, r#"{"do":"search","what":"insn","q":"ret"}"#);
        let both = ask(
            &mut w,
            &pieces(&format!(
                r#"["{fd}","0x{:x}"],["0x{:x}","0xffffffff"]"#,
                a + 4,
                a + 46
            )),
        );
        let near = |r: &Json| {
            let v = rows(r).iter().map(|h| s(h, "addr").to_string());
            v.collect::<Vec<_>>()
        };
        let want: Vec<String> = near(&all)
            .into_iter()
            .filter(|x| {
                let x = u64::from_str_radix(&x[2..], 16).unwrap();
                (a..a + 4).contains(&x) || (a + 46..0xffff_ffff).contains(&x)
            })
            .collect();
        assert!(want.len() > 1 && want.len() < near(&all).len(), "{all}");
        assert_eq!(near(&both), want);
        assert!(rows(&ask(&mut w, &pieces(""))).is_empty());
        // The same instruction, whatever the constant.
        let like = ask(
            &mut w,
            &format!(r#"{{"do":"search","what":"like","addr":"{fd}"}}"#),
        );
        assert!(
            rows(&like)
                .iter()
                .all(|h| s(h, "text").starts_with("mov eax, dword ptr [rdi")),
            "{like}"
        );
        let sc = ask(
            &mut w,
            r#"{"do":"search","what":"scalars","min":"3","max":"3"}"#,
        );
        assert!(
            rows(&sc)
                .iter()
                .any(|h| s(h, "where").starts_with("count_busy")),
            "{sc}"
        );
        for what in ["tables", "encoded", "notfunc", "suspicious", "errors"] {
            ask(&mut w, &format!(r#"{{"do":"search","what":"{what}"}}"#));
        }
        let all = ask(&mut w, r#"{"do":"search","what":"all","q":"conn_fd"}"#);
        assert!(!rows(&all).is_empty());
        let send = at(&mut w, "send_hdr");
        let direct = ask(
            &mut w,
            &format!(r#"{{"do":"search","what":"direct","q":"{send}"}}"#),
        );
        assert!(
            rows(&direct)
                .iter()
                .any(|h| s(h, "where").starts_with("announce")),
            "{direct}"
        );
    }
}
/// The decompiler's phase 1 features, as the workbench asks for them.
#[cfg(test)]
mod pseudo_tests {
    use super::super::Workbench;
    use repx_core::Json;

    fn ok(w: &mut Workbench, r: &str) -> Json {
        let t = w.call_text(r);
        let j = Json::parse(&t).unwrap_or_else(|e| panic!("{e}: {t}"));
        assert!(j.get("error").is_none(), "{r} -> {j}");
        j
    }

    fn pseudo(w: &mut Workbench, f: &str) -> String {
        let j = ok(w, &format!(r#"{{"do":"function","addr":"{f}"}}"#));
        j.get("pseudo")
            .and_then(Json::as_array)
            .unwrap()
            .iter()
            .map(|x| format!("{}\n", x.get("t").and_then(Json::as_str).unwrap_or("")))
            .collect()
    }

    /// `start(a, b)` keeps `a` and `b` in two stack slots whose address it
    /// passes on, then sets the first to 5 and returns their sum.
    fn pair() -> Workbench {
        let mut code: Vec<u8> = vec![
            0x55, 0x48, 0x89, 0xe5, 0x48, 0x83, 0xec,
            0x10, // push rbp; mov rbp, rsp; sub rsp, 0x10
            0x89, 0x7d, 0xf0, 0x89, 0x75, 0xf4, // mov [rbp-0x10], edi; mov [rbp-0xc], esi
            0x48, 0x8d, 0x7d, 0xf0, 0xe8, 0x19, 0, 0, 0, // lea rdi, [rbp-0x10]; call 0x1030
            0xc7, 0x45, 0xf0, 5, 0, 0, 0, // mov dword ptr [rbp-0x10], 5
            0x8b, 0x45, 0xf0, 0x03, 0x45, 0xf4, 0xc9,
            0xc3, // mov eax, [rbp-0x10]; add eax, [rbp-0xc]; leave; ret
        ];
        code.resize(0x30, 0xcc);
        code.extend_from_slice(&[0x8b, 0x07, 0xc3]);
        Workbench::open_raw("pair", &code, repx_core::Arch::X86_64, 0x1000).unwrap()
    }

    #[test]
    fn structures_on_the_stack() {
        let mut w = pair();
        assert!(pseudo(&mut w, "0x1000").contains("i32 var_18, var_14;"));
        ok(
            &mut w,
            r#"{"do":"declare","c":"struct pair { int a; int b; };"}"#,
        );
        ok(
            &mut w,
            r#"{"do":"local","func":"0x1000","var":"var_18","type":"struct pair"}"#,
        );
        let t = pseudo(&mut w, "0x1000");
        for line in [
            "struct pair var_18;",
            "var_18.a = a1;",
            "var_18.b = a2;",
            "sub_1030(&var_18);",
            "return var_18.a + var_18.b;",
        ] {
            assert!(t.contains(line), "{line} in\n{t}");
        }
        assert!(!t.contains("var_14"), "{t}");
    }

    #[test]
    fn variables_split_and_mapped_by_hand() {
        let mut w = pair();
        // The 5 written after the call is a value of its own.
        ok(&mut w, r#"{"do":"split","func":"0x1000","addr":"0x1017"}"#);
        let t = pseudo(&mut w, "0x1000");
        assert!(
            t.contains("v2 = 5;") && t.contains("return v2 + var_14;"),
            "{t}"
        );
        let e = w.call_text(r#"{"do":"split","func":"0x1000","addr":"0x1025"}"#);
        assert!(e.contains("nothing is set"), "{e}");
        ok(
            &mut w,
            r#"{"do":"split","func":"0x1000","addr":"0x1017","on":false}"#,
        );
        // Two slots said to be one variable: shown by one name, declared once.
        ok(
            &mut w,
            r#"{"do":"map-var","func":"0x1000","var":"var_14","to":"var_18"}"#,
        );
        let t = pseudo(&mut w, "0x1000");
        assert!(
            t.contains("i32 var_18;") && t.contains("return var_18 + var_18;"),
            "{t}"
        );
        assert!(w
            .call_text(r#"{"do":"map-var","func":"0x1000","var":"a1","to":"var_18"}"#)
            .contains("error"));
        ok(
            &mut w,
            r#"{"do":"map-var","func":"0x1000","var":"var_14","to":""}"#,
        );
        assert!(pseudo(&mut w, "0x1000").contains("var_14"));
    }

    #[test]
    fn floating_point_return_values() {
        // start: call add2; mulsd xmm0, xmm0; ret. add2: addsd xmm0, xmm1; ret.
        let mut code = vec![0xe8u8, 0x0b, 0, 0, 0, 0xf2, 0x0f, 0x59, 0xc0, 0xc3];
        code.resize(0x10, 0x90);
        code.extend_from_slice(&[0xf2, 0x0f, 0x58, 0xc1, 0xc3]);
        let mut w = Workbench::open_raw("fp", &code, repx_core::Arch::X86_64, 0x1000).unwrap();
        ok(&mut w, r#"{"do":"rename","addr":"0x1010","name":"add2"}"#);
        ok(
            &mut w,
            r#"{"do":"signature","addr":"0x1010","text":"double add2(double a, double b)"}"#,
        );
        ok(
            &mut w,
            r#"{"do":"signature","addr":"0x1000","text":"double square_sum(double a, double b)"}"#,
        );
        assert!(pseudo(&mut w, "0x1010").contains("return a + b;"));
        let t = pseudo(&mut w, "0x1000");
        assert!(
            t.contains("f64 v1;")
                && t.contains("v1 = add2(a, b);")
                && t.contains("return v1 * v1;"),
            "{t}"
        );
        let f = ok(&mut w, r#"{"do":"function","addr":"0x1000"}"#);
        assert!(!f.to_string().contains("aren't modelled"), "{f}");
    }

    #[test]
    fn calls_decompile_typed_from_type_libraries() {
        let mind = include_bytes!("../../../repx-core/tests/fixtures/mind_x64.o");
        let mut w = Workbench::open("mind", mind, None).unwrap();
        let at = ok(&mut w, r#"{"do":"locate","q":"call_home"}"#);
        let at = at.get("addr").and_then(Json::as_str).unwrap().to_string();
        // POSIX's connect takes a const struct sockaddr *: so does call_home's
        // argument, which it passes on.
        let t = pseudo(&mut w, &at);
        assert!(t.starts_with("i64 call_home(struct sockaddr *a1)"), "{t}");
        let l = ok(&mut w, r#"{"do":"libraries"}"#);
        assert!(l.to_string().contains("\"connect\""), "{l}");
        // The Types panel lists the analyst's own declarations, not these.
        assert!(ok(&mut w, r#"{"do":"types"}"#)
            .get("declared")
            .and_then(Json::as_array)
            .unwrap()
            .is_empty());
        ok(&mut w, r#"{"do":"libraries","use":[]}"#);
        assert!(pseudo(&mut w, &at).starts_with("i64 call_home(i64 a1)"));
    }

    #[test]
    fn field_references_block_comments_and_numbers_in_pseudo_c() {
        let types = include_bytes!("../../../repx-core/tests/fixtures/types_x64.o");
        let mut w = Workbench::open("types", types, None).unwrap();
        ok(
            &mut w,
            r#"{"do":"declare","c":"struct conn { int fd; int state; char pad[8]; long sent[4]; struct conn *next; }; int count_busy(struct conn *c); int conn_fd(struct conn *c);"}"#,
        );
        let r = ok(
            &mut w,
            r#"{"do":"field-refs","type":"struct conn","field":"next"}"#,
        );
        let rows = r.get("rows").and_then(Json::as_array).unwrap();
        assert!(
            rows.iter().any(|x| x
                .get("where")
                .and_then(Json::as_str)
                .unwrap()
                .starts_with("count_busy")),
            "{r}"
        );
        assert!(rows.iter().all(|x| x
            .get("text")
            .and_then(Json::as_str)
            .unwrap()
            .contains("next")));
        let fd = ok(
            &mut w,
            r#"{"do":"field-refs","type":"struct conn","field":"fd"}"#,
        );
        assert!(fd.to_string().contains("conn_fd"), "{fd}");
        // A block comment above a statement, and its number in hex.
        let f = ok(&mut w, r#"{"do":"locate","q":"count_busy"}"#);
        let fa = f.get("addr").and_then(Json::as_str).unwrap().to_string();
        let j = ok(&mut w, &format!(r#"{{"do":"function","addr":"{fa}"}}"#));
        let line = j
            .get("pseudo")
            .and_then(Json::as_array)
            .unwrap()
            .iter()
            .find(|l| l.get("t").and_then(Json::as_str).unwrap().contains("== 3"))
            .unwrap_or_else(|| panic!("{j}"))
            .clone();
        let la = line.get("a").and_then(Json::as_str).unwrap();
        ok(
            &mut w,
            &format!(r#"{{"do":"note","kind":"pseudo","addr":"{la}","text":"busy ones only"}}"#),
        );
        ok(
            &mut w,
            &format!(r#"{{"do":"pnum","addr":"{la}","number":"3","as":"bin"}}"#),
        );
        let t = pseudo(&mut w, &fa);
        assert!(
            t.contains("// busy ones only\n") && t.contains("== 0b11"),
            "{t}"
        );
        assert!(w
            .call_text(&format!(
                r#"{{"do":"pnum","addr":"{la}","number":"77","as":"hex"}}"#
            ))
            .contains("error"));
        ok(
            &mut w,
            &format!(
                r#"{{"do":"note","kind":"function","addr":"{fa}","text":"counts busy connections"}}"#
            ),
        );
        assert!(pseudo(&mut w, &fa).starts_with("// counts busy connections\n"));
    }
}
