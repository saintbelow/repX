//! How a function is shown: each instruction with its stack pointer, the
//! analyst's comments of every kind, colours, renamed registers, operands
//! shown another way or written by hand, AT&T syntax and IDA's automatic
//! comments; the pseudo-C with block comments and numbers shown another way;
//! code made outside any function; and more columns for the lists.

use super::{bytes_hex, hex, num, obj, text, Workbench};
use repx_core::analysis::{Block, Function};
use repx_core::decompile::{Decompiled, Line};
use repx_core::disasm::{Flow, Insn};
use repx_core::Json;
use std::collections::BTreeMap;

/// What showing one function's instructions needs, worked out once.
pub(super) struct Shown {
    sp: BTreeMap<u64, i64>,
    stack: BTreeMap<u64, String>,
    regs: Vec<(String, String)>,
    att: bool,
    auto: bool,
    /// Source statements in this function: address -> "file:line".
    lines: BTreeMap<u64, String>,
}

/// `text` with each whole word `from` replaced by `to`.
fn replace_word(text: &str, from: &str, to: &str) -> String {
    let mut out = String::new();
    let mut word = String::new();
    let flush = |w: &mut String, out: &mut String| {
        out.push_str(if *w == from { to } else { w });
        w.clear();
    };
    for c in text.chars() {
        if c.is_ascii_alphanumeric() || c == '_' {
            word.push(c);
        } else {
            flush(&mut word, &mut out);
            out.push(c);
        }
    }
    flush(&mut word, &mut out);
    out
}

impl Shown {
    /// Worked out for the same syntax and comments a request asks for.
    pub(super) fn same_look(&self, r: &Json) -> bool {
        self.att == (text(r, "syntax") == "att")
            && self.auto == matches!(r.get("auto"), Some(Json::Bool(true)))
    }
}

/// What an instruction does to the flow, as the page colours it: nothing for
/// most.
pub(super) fn flow_name(i: &Insn) -> &'static str {
    match i.flow {
        Flow::Next => "",
        Flow::Jump => "jump",
        Flow::Branch => "branch",
        Flow::Call => "call",
        Flow::Return => "return",
        Flow::Stop => "stop",
    }
}

impl Workbench {
    pub(super) fn shown(&self, f: &Function, r: &Json) -> Shown {
        let stack = if self
            .project
            .formats
            .iter()
            .any(|(a, h)| h == "stack" && f.contains(*a))
        {
            self.stack_names(f)
        } else {
            BTreeMap::new()
        };
        Shown {
            sp: self.sp_map(f),
            stack,
            regs: self
                .project
                .regs
                .get(&f.addr)
                .map(|m| m.iter().map(|(a, b)| (a.clone(), b.clone())).collect())
                .unwrap_or_default(),
            att: text(r, "syntax") == "att",
            auto: matches!(r.get("auto"), Some(Json::Bool(true))),
            lines: self.source_lines(f),
        }
    }

    /// The statements debug information places in `f`, as "file:line".
    fn source_lines(&self, f: &Function) -> BTreeMap<u64, String> {
        let Some(d) = &self.a.debug else {
            // Without debug information, Rust's panic locations still say
            // where the code that can panic is.
            return repx_core::panics::uses(&self.a, &self.a.panics)
                .into_iter()
                .filter(|u| u.1 == f.addr)
                .map(|(at, _, l)| {
                    (
                        at,
                        format!(
                            "{}:{}",
                            l.file.rsplit(['/', '\\']).next().unwrap_or(&l.file),
                            l.line
                        ),
                    )
                })
                .collect();
        };
        let (lo, hi) = (
            f.addr,
            f.blocks.iter().map(|b| b.end).max().unwrap_or(f.addr),
        );
        let start = d.lines.partition_point(|l| l.addr < lo);
        let mut out = BTreeMap::new();
        for l in d.lines[start..]
            .iter()
            .take_while(|l| l.addr < hi)
            .filter(|l| l.stmt && l.line > 0)
        {
            let file = d
                .files
                .get(l.file as usize)
                .map_or("", |f| f.rsplit(['/', '\\']).next().unwrap_or(f));
            out.entry(l.addr).or_insert(format!("{file}:{}", l.line));
        }
        out
    }

    pub(super) fn insn(&self, f: &Function, i: &Insn, cx: &Shown) -> Json {
        let (m, ops) = if cx.att {
            crate::att::format(i)
        } else {
            let shown = i.to_string();
            let (m, o) = shown.split_once(' ').unwrap_or((&shown, ""));
            (m.to_string(), o.to_string())
        };
        let flow = flow_name(i);
        let target = i
            .target
            .or_else(|| f.refs.iter().find(|r| r.from == i.addr).map(|r| r.to));
        let raw = self
            .a
            .image
            .bytes(i.addr)
            .get(..i.len as usize)
            .unwrap_or(&[]);
        // The operands as the analyst chose to see them.
        let manual = self.project.manual.get(&i.addr);
        let how = self.project.formats.get(&i.addr);
        let ops = match (manual, how) {
            (Some(t), _) => t.clone(),
            (None, Some(h)) if h == "stack" => match (cx.stack.get(&i.addr), ops.find(']')) {
                (Some(n), Some(close)) => format!("{} {{{n}}}{}", &ops[..close], &ops[close..]),
                _ => ops,
            },
            (None, Some(h)) => self
                .with_ctx(|c| crate::operand::show_in(&ops, h, c))
                .unwrap_or(ops),
            (None, None) => ops,
        };
        let ops = if manual.is_none() {
            cx.regs
                .iter()
                .fold(ops, |o, (from, to)| replace_word(&o, from, to))
        } else {
            ops
        };
        let mut v = vec![
            ("a", hex(i.addr)),
            ("b", Json::str(bytes_hex(raw))),
            ("m", Json::str(m.clone())),
            ("o", Json::str(ops)),
        ];
        if manual.is_some() {
            v.push(("k", Json::str("manual")));
        } else if let Some(h) = how {
            v.push(("k", Json::str(h.clone())));
        }
        if !flow.is_empty() {
            v.push(("f", Json::str(flow)));
        }
        if let Some(t) = target {
            v.push(("t", hex(t)));
        }
        if let Some(c) = self.a.comment(f, i) {
            v.push(("c", Json::str(c)));
        }
        if let Some(c) = self.project.comments.get(&i.addr) {
            v.push(("n", Json::str(c.clone())));
        }
        // Where a source statement starts, from the debug information.
        if let Some(src) = cx.lines.get(&i.addr) {
            v.push(("src", Json::str(src.clone())));
        }
        if let Some(s) = cx.sp.get(&i.addr) {
            v.push(("sp", Json::I64(*s)));
        }
        let note = |k: &str, at: u64| self.project.notes.get(k).and_then(|m| m.get(&at)).cloned();
        for (k, field) in [("pre", "pre"), ("post", "post"), ("plate", "plate")] {
            if let Some(t) = note(k, i.addr) {
                v.push((field, Json::str(t)));
            }
        }
        // A repeatable comment shows where it is made, and wherever what it
        // is on is used.
        let repeat = note("repeatable", i.addr).or_else(|| {
            f.refs
                .iter()
                .filter(|r| r.from == i.addr)
                .find_map(|r| note("repeatable", r.to))
        });
        if let Some(t) = repeat {
            v.push(("r", Json::str(t)));
        }
        if let Some(c) = self.project.colors.get(&i.addr) {
            v.push(("col", Json::str(c.clone())));
        }
        if cx.auto {
            if let Some(d) = crate::autocomment::describe(self.a.image.arch(), &i.mnemonic) {
                v.push(("ac", Json::str(d)));
            }
        }
        obj(v)
    }

    /// The pseudo-C with the function's comment above it, block comments
    /// above their statements, and numbers shown as the analyst chose.
    pub(super) fn pseudo_lines(&self, f: &Function, d: &Decompiled) -> Vec<Line> {
        let mut out = Vec::new();
        if let Some(c) = self
            .project
            .notes
            .get("function")
            .and_then(|m| m.get(&f.addr))
        {
            for l in c.lines() {
                out.push(Line {
                    addr: None,
                    indent: 0,
                    text: format!("// {l}"),
                });
            }
        }
        let block = self.project.notes.get("pseudo");
        let mut said = std::collections::BTreeSet::new();
        for l in &d.lines {
            if let Some(c) = l.addr.and_then(|a| block.and_then(|m| m.get(&a))) {
                if said.insert(l.addr) {
                    for t in c.lines() {
                        out.push(Line {
                            addr: None,
                            indent: l.indent,
                            text: format!("// {t}"),
                        });
                    }
                }
            }
            let mut line = l.clone();
            if let Some(m) = l.addr.and_then(|a| self.project.pnums.get(&a)) {
                let mut text = String::new();
                let mut last = 0;
                for (at, tok) in crate::operand::tokens(&l.text) {
                    let shown = m.get(&tok).and_then(|how| {
                        let v = super::more::number(&tok)?;
                        self.show_number(v, how).ok()
                    });
                    if let Some(s) = shown {
                        text.push_str(&l.text[last..at.start]);
                        text.push_str(&s);
                        last = at.end;
                    }
                }
                text.push_str(&l.text[last..]);
                line.text = text;
            }
            out.push(line);
        }
        out
    }

    /// What a function carries besides its code.
    pub(super) fn function_extra(&self, f: &Function) -> Vec<(&'static str, Json)> {
        let mut v = Vec::new();
        if let Some(c) = self
            .project
            .notes
            .get("function")
            .and_then(|m| m.get(&f.addr))
        {
            v.push(("comment", Json::str(c.clone())));
        }
        if let Some(c) = self.project.fcolors.get(&f.addr) {
            v.push(("color", Json::str(c.clone())));
        }
        if let Some(t) = self.project.tags.get(&f.addr) {
            v.push((
                "tags",
                Json::Array(t.iter().map(|x| Json::str(x.clone())).collect()),
            ));
        }
        let hidden: Vec<Json> = self
            .project
            .hidden
            .iter()
            .filter(|(&s, &e)| f.blocks.iter().any(|b| b.start < e && s < b.end))
            .map(|(&s, &e)| obj(vec![("addr", hex(s)), ("end", hex(e))]))
            .collect();
        if !hidden.is_empty() {
            v.push(("hidden", Json::Array(hidden)));
        }
        if let Some(m) = self.project.regs.get(&f.addr) {
            v.push((
                "regs",
                Json::Object(
                    m.iter()
                        .map(|(a, b)| (a.clone(), Json::str(b.clone())))
                        .collect(),
                ),
            ));
        }
        v
    }

    /// Code the analyst made outside any function, shown as a listing
    /// without pseudo-C.
    pub(super) fn loose_function(&self, at: u64, r: &Json) -> Option<Json> {
        let (&c, insns) = self
            .project
            .code
            .range(..=at)
            .rev()
            .take(64)
            .map(|c| (c, self.loose_code(*c)))
            .find(|(_, run)| {
                run.first().is_some_and(|i| i.addr <= at)
                    && run.last().is_some_and(|i| at < i.next())
            })?;
        let end = insns.last().map_or(c, |i| i.next());
        let f = Function {
            addr: c,
            name: self
                .a
                .name_of(c)
                .map_or_else(|| format!("code_{c:x}"), str::to_string),
            named: false,
            blocks: vec![Block {
                start: c,
                end,
                insns: insns.len() as u32,
                succ: vec![],
            }],
            refs: vec![],
            indirect_calls: 0,
            unresolved_jumps: 0,
            switches: vec![],
            noreturn: false,
            thunk: None,
            bad: None,
        };
        let cx = self.shown(&f, r);
        let rows: Vec<Json> = insns.iter().map(|i| self.insn(&f, i, &cx)).collect();
        Some(obj(vec![
            ("addr", hex(c)),
            ("name", Json::str(f.name.clone())),
            ("named", Json::Bool(false)),
            ("size", Json::U64(end - c)),
            ("complexity", Json::U64(1)),
            ("refs", num(self.a.xrefs_to(c).len())),
            ("noreturn", Json::Bool(false)),
            (
                "blocks",
                Json::Array(vec![obj(vec![
                    ("a", hex(c)),
                    ("insns", Json::Array(rows)),
                    ("succ", Json::Array(vec![])),
                ])]),
            ),
            ("pseudo", Json::Array(vec![])),
            ("names", Json::Object(vec![])),
            (
                "notes",
                Json::Array(vec![Json::str(
                    "code made by hand, in no function: make a function here (P) to decompile it",
                )]),
            ),
            ("vars", Json::Array(vec![])),
            ("sig", Json::Null),
            ("marks", Json::Object(vec![])),
            ("loose", Json::Bool(true)),
        ]))
    }

    /// IDA's Functions window columns: the frame's size, how many arguments
    /// the pseudo-C reads, and flags (`N` never returns, `T` thunk, `S`
    /// switch, `B` undecodable bytes, `I` indirect calls, `L` library).
    pub(super) fn function_columns(
        &self,
        f: &Function,
        cols: &[&str],
        n: usize,
    ) -> Vec<(&'static str, Json)> {
        let mut v = Vec::new();
        if cols.contains(&"locals") {
            let deepest = self.sp_map(f).values().copied().min().unwrap_or(0).min(0);
            v.push(("locals", Json::U64(deepest.unsigned_abs())));
        }
        if cols.contains(&"args") {
            // Reading arguments decompiles; past a few thousand it waits.
            let args = (n < 3000 && f.thunk.is_none() && f.blocks.len() <= 400)
                .then(|| repx_core::decompile::decompile(&self.a, f).params);
            v.push(("args", args.map_or(Json::Null, num)));
        }
        if cols.contains(&"flags") {
            let mut s = String::new();
            for (on, c) in [
                (f.noreturn, 'N'),
                (f.thunk.is_some(), 'T'),
                (!f.switches.is_empty(), 'S'),
                (f.bad.is_some(), 'B'),
                (f.indirect_calls > 0, 'I'),
                (
                    self.a.types.library.functions.iter().any(|x| x.0 == f.name),
                    'L',
                ),
            ] {
                if on {
                    s.push(c);
                }
            }
            v.push(("flags", Json::str(s)));
        }
        v
    }

    /// IDA's Strings window setup: `min` characters, `wide` strings too, and
    /// `all` strings in data, not only those the code refers to.
    pub(super) fn strings_list(&self, r: &Json, keep: &dyn Fn(&str) -> bool) -> Vec<Json> {
        let min = r
            .get("min")
            .and_then(Json::as_u64)
            .unwrap_or(3)
            .clamp(1, 1000) as usize;
        let on = |k: &str| r.get(k).and_then(Json::as_bool).unwrap_or(false);
        self.found_strings(min, on("all"), on("wide"))
            .into_iter()
            .filter(|(_, (s, _))| keep(s))
            .map(|(a, (s, k))| {
                obj(vec![
                    ("addr", hex(a)),
                    ("name", Json::str(s)),
                    ("refs", num(self.a.xrefs_to(a).len())),
                    ("kind", Json::str(k)),
                ])
            })
            .collect()
    }

    /// Strings by address, each with its kind: `C` or `UTF-16`.
    /// A run of characters that may be several texts, one after another with
    /// nothing between, as Rust and Go keep them.
    fn split_text(
        &self,
        at: u64,
        run: &str,
        min: usize,
        found: &mut BTreeMap<u64, (String, &'static str)>,
    ) {
        let im = &self.a.image;
        let end = at + run.len() as u64;
        let mut rest = |from: u64, to: u64| {
            let s = run.get((from - at) as usize..(to.min(end) - at) as usize);
            if let Some(s) = s.filter(|s| s.chars().count() >= min) {
                found.insert(from, (s.to_string(), "C"));
            }
        };
        let mut next = at;
        let mut whole = Vec::new();
        for (&a, t) in im.texts.range(at..end) {
            if a > next {
                rest(next, a);
            }
            if let Some(s) = im.string(a).filter(|s| s.chars().count() >= min) {
                whole.push((a, s));
            }
            next = next.max(a + u64::from(t.len));
        }
        if next < end {
            rest(next, end);
        }
        found.extend(whole.into_iter().map(|(a, s)| (a, (s, "C"))));
    }

    pub(super) fn found_strings(
        &self,
        min: usize,
        all: bool,
        wide: bool,
    ) -> BTreeMap<u64, (String, &'static str)> {
        let im = &self.a.image;
        let mut found: BTreeMap<u64, (String, &'static str)> = BTreeMap::new();
        if all {
            for g in im.regions.iter().filter(|g| !g.code) {
                let data = im.data.get(g.off..g.off + g.len).unwrap_or(&[]);
                for s in repx_core::strings::extract(data, min) {
                    let kind = if s.encoding == "ascii" { "C" } else { "UTF-16" };
                    let at = g.va + s.offset as u64;
                    if kind == "C" && !im.texts.is_empty() {
                        self.split_text(at, &s.text, min, &mut found);
                    } else if kind == "C" || wide {
                        found.insert(at, (s.text, kind));
                    }
                }
            }
        } else {
            for &x in self.a.xrefs.keys().filter(|x| !im.is_code(**x)) {
                if let Some(s) = im.string(x).filter(|s| s.chars().count() >= min) {
                    found.insert(x, (s, "C"));
                } else if wide {
                    let b = im.bytes(x);
                    let units: Vec<u16> = b
                        .chunks_exact(2)
                        .take(400)
                        .map(|c| u16::from_le_bytes([c[0], c[1]]))
                        .take_while(|&u| u != 0)
                        .collect();
                    let s = String::from_utf16_lossy(&units);
                    if units.len() >= min
                        && s.chars().all(|c| !c.is_control() || c == '\n' || c == '\t')
                    {
                        found.insert(x, (s, "UTF-16"));
                    }
                }
            }
        }
        found
    }
}
