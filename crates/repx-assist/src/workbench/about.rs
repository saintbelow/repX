//! One place in full: the instruction or the data at an address, how it reads,
//! what it touches and what leads there. The Details panel shows it, as
//! Ghidra's Instruction Info window and a hex editor's data inspector would.

use super::program::Kind;
use super::{addr, bytes_hex, hex, num, obj, Reply, Workbench};
use repx_core::analysis::RefKind;
use repx_core::disasm::{Flow, Insn, Operand};
use repx_core::image::Image;
use repx_core::pcode::{Opcode, Varnode};
use repx_core::{Endianness, Json};
use std::collections::BTreeSet;

/// Bytes of a place shown and read as numbers.
const SEEN: usize = 32;
/// References listed one by one.
const MOST: usize = 200;

/// Operands apart, at the commas outside brackets.
fn apart(ops: &str) -> Vec<&str> {
    let (mut out, mut depth, mut from) = (Vec::new(), 0i32, 0);
    for (i, c) in ops.char_indices() {
        match c {
            '[' | '{' | '(' => depth += 1,
            ']' | '}' | ')' => depth -= 1,
            ',' if depth <= 0 => {
                out.push(ops[from..i].trim());
                from = i + 1;
            }
            _ => {}
        }
    }
    out.push(ops[from..].trim());
    out.retain(|s| !s.is_empty());
    out
}

/// What kind of thing an operand is, in a word or two.
fn sort_of(o: &Operand) -> &'static str {
    match o {
        Operand::Reg(_) => "register",
        Operand::Mem(_) => "memory",
        Operand::Imm(_) | Operand::Bits(_) | Operand::Dec(_) | Operand::Float(_) => "number",
        Operand::Target(_) | Operand::Far(..) => "code address",
        Operand::Addr(_) => "data address",
        Operand::Shift(..) => "shift",
        Operand::Vec(..) | Operand::List(..) => "vector",
        Operand::Name(_) => "name",
    }
}

/// The bytes at the start of `b`, read as the numbers they could be.
fn readings(im: &Image, b: &[u8]) -> Vec<Json> {
    let big = im.program.endianness == Endianness::Big;
    let word = |n: usize| -> Option<u64> {
        let b = b.get(..n)?;
        let fold = |v: u64, x: &u8| v << 8 | u64::from(*x);
        Some(if big {
            b.iter().fold(0, fold)
        } else {
            b.iter().rev().fold(0, fold)
        })
    };
    let mut out = Vec::new();
    for n in [1usize, 2, 4, 8] {
        let Some(v) = word(n) else { break };
        let shift = 64 - 8 * n as u32;
        let signed = (v << shift) as i64 >> shift;
        let mut row = vec![
            ("bits", num(n * 8)),
            ("hex", Json::str(format!("0x{v:0w$x}", w = n * 2))),
            ("unsigned", Json::str(v.to_string())),
        ];
        if signed < 0 {
            row.push(("signed", Json::str(signed.to_string())));
        }
        // Only numbers somebody would write down.
        let real = match n {
            4 => Some(f64::from(f32::from_bits(v as u32))),
            8 => Some(f64::from_bits(v)),
            _ => None,
        };
        if let Some(x) = real.filter(|x| x.is_normal() && (1e-9..1e15).contains(&x.abs())) {
            let short = if n == 4 {
                (x as f32).to_string()
            } else {
                x.to_string()
            };
            row.push(("float", Json::str(short)));
        }
        if n == 1 && (0x20..0x7f).contains(&v) {
            row.push(("char", Json::str((v as u8 as char).to_string())));
        }
        out.push(obj(row));
    }
    out
}

impl Workbench {
    /// `{"do":"about","addr":"0x…"}`: the instruction or data that includes an
    /// address. For code: its operands, where it leads, and what its p-code
    /// reads and writes. For data: its type and value, and the bytes read as
    /// numbers. For both: its name, its section, its comments and who refers
    /// to it.
    pub(super) fn about(&mut self, r: &Json) -> Reply {
        let at = addr(r, "addr")?;
        let p = self.program();
        let im = &self.a.image;
        let g = im
            .region(at)
            .ok_or_else(|| format!("nothing is mapped at 0x{at:x}"))?;
        let item = p.at(at).map(|i| p.items[i]);
        let insn = item
            .filter(|i| i.kind.code())
            .and_then(|i| self.insn_over(&i.kind, i.at, i.end, at));
        let (start, end, kind) = match (&insn, item) {
            (Some(i), _) => (i.addr, i.next(), "insn"),
            (None, Some(i)) => match i.kind {
                Kind::Text(_) => (i.at, i.end, "text"),
                Kind::Pointer => (i.at, i.end, "pointer"),
                Kind::Data => (i.at, i.end, "data"),
                Kind::Align => (i.at, i.end, "padding"),
                Kind::Hidden => (i.at, i.end, "hidden"),
                Kind::Fill(_) => (i.at, i.end, "fill"),
                Kind::Bare => (i.at, i.end, "bss"),
                // Bytes nothing explains are each a place of their own.
                _ => (at, at.saturating_add(1), "bytes"),
            },
            (None, None) => (at, at.saturating_add(1), "bytes"),
        };
        let size = end.saturating_sub(start);
        let all = im.bytes(start);
        let own = &all[..all.len().min(size as usize)];
        let mut v = vec![
            ("addr", hex(at)),
            ("start", hex(start)),
            ("end", hex(end)),
            ("size", Json::U64(size)),
            ("kind", Json::str(kind)),
            ("bytes", Json::str(bytes_hex(&own[..own.len().min(SEEN)]))),
            ("place", Json::str(self.place(at))),
            (
                "section",
                obj(vec![
                    ("name", Json::str(g.name.clone())),
                    ("addr", hex(g.va)),
                    ("perms", Json::str(g.perms.to_string())),
                    ("code", Json::Bool(g.code)),
                ]),
            ),
            (
                "offset",
                im.file_offset(start).map_or(Json::Null, |o| hex(o as u64)),
            ),
        ];
        if let Some(n) = self.a.name_of(start) {
            v.push(("name", Json::str(n)));
        }
        if let Some(f) = self.owner(at) {
            v.push((
                "fn",
                obj(vec![
                    ("addr", hex(f.addr)),
                    ("name", Json::str(f.name.clone())),
                ]),
            ));
        }
        match &insn {
            Some(i) => v.extend(self.about_insn(i)),
            None => {
                if kind == "pointer" {
                    if let Some(t) = im.ptr(start) {
                        v.push(("to", hex(t)));
                        v.push(("toName", Json::str(self.pointed(t))));
                    }
                }
                // Bytes read as numbers from the address itself, even inside.
                let here = im.bytes(at);
                v.push((
                    "reads",
                    Json::Array(readings(im, &here[..here.len().min(8)])),
                ));
                if let Json::Object(d) = self.data(&obj(vec![("addr", hex(start))]))? {
                    for (k, j) in d {
                        match k.as_str() {
                            "type" => v.push(("type", j)),
                            "decl" => v.push(("decl", j)),
                            "value" => v.push(("value", j)),
                            _ => {}
                        }
                    }
                }
                if kind == "text" {
                    let s = self.a.image.string(start);
                    v.extend(s.map(|s| ("text", Json::str(s))));
                }
            }
        }
        v.extend(self.who(start, end));
        v.extend(self.said(start));
        Ok(obj(v))
    }

    /// The instruction of a run of code whose bytes include `at`.
    fn insn_over(&self, kind: &Kind, from: u64, to: u64, at: u64) -> Option<Insn> {
        // Functions are decoded block by block, as the listing does.
        let (from, to) = match kind {
            Kind::Code(f) | Kind::Folded(f) => {
                let f = self.a.functions.get(f)?;
                let b = f.blocks.iter().find(|b| b.start <= at && at < b.end);
                b.map_or((from, to), |b| (b.start, b.end))
            }
            _ => (from, to),
        };
        repx_core::analysis::decode_range(&self.a.image, from, to)
            .into_iter()
            .find(|i| i.addr <= at && at < i.next())
    }

    /// An instruction taken apart.
    fn about_insn(&self, i: &Insn) -> Vec<(&'static str, Json)> {
        let shown = i.to_string();
        let (m, ops) = shown.split_once(' ').unwrap_or((&shown, ""));
        let mut v = vec![
            ("text", Json::str(shown.clone())),
            ("mnemonic", Json::str(m)),
        ];
        if let Some(d) = crate::autocomment::describe(self.a.image.arch(), &i.mnemonic) {
            v.push(("does", Json::str(d)));
        }
        let texts = apart(ops);
        let ops = texts
            .iter()
            .enumerate()
            .map(|(k, t)| {
                let mut o = vec![("text", Json::str(*t))];
                // The two agree on where one operand ends, or say nothing.
                if let Some(x) = i.ops.get(k).filter(|_| i.ops.len() == texts.len()) {
                    o.push(("kind", Json::str(sort_of(x))));
                    let to = match x {
                        Operand::Mem(m) => m.addr,
                        Operand::Target(a) | Operand::Addr(a) => Some(*a),
                        _ => None,
                    };
                    if let Some(a) = to {
                        o.push(("to", hex(a)));
                        o.push(("name", Json::str(self.pointed(a))));
                    }
                }
                obj(o)
            })
            .collect();
        v.push(("ops", Json::Array(ops)));
        let flow = match i.flow {
            Flow::Next => "next",
            Flow::Jump => "jump",
            Flow::Branch => "branch",
            Flow::Call => "call",
            Flow::Return => "return",
            Flow::Stop => "stop",
        };
        v.push(("flow", Json::str(flow)));
        // Where it leads: its target, or a table's targets.
        let mut to: Vec<u64> = i.target.into_iter().collect();
        if let Some(f) = self.owner(i.addr) {
            let cases = f.switches.iter().filter(|s| s.0 == i.addr);
            to.extend(cases.flat_map(|s| s.1.iter().copied()));
            if to.is_empty() && i.flow != Flow::Next {
                to.extend(f.refs.iter().filter(|x| x.from == i.addr).map(|x| x.to));
            }
        }
        to.sort_unstable();
        to.dedup();
        let named = |a: &u64| {
            obj(vec![
                ("addr", hex(*a)),
                ("name", Json::str(self.pointed(*a))),
            ])
        };
        v.push(("total", num(to.len())));
        v.push((
            "targets",
            Json::Array(to.iter().take(MOST).map(named).collect()),
        ));
        let falls = match i.flow {
            Flow::Next | Flow::Branch => true,
            Flow::Call => !to
                .iter()
                .any(|t| self.a.functions.get(t).is_some_and(|f| f.noreturn)),
            _ => false,
        };
        if falls {
            v.push(("next", hex(i.next())));
        }
        if i.delay > 0 {
            v.push(("delay", Json::U64(u64::from(i.delay))));
        }
        v.extend(self.touches(i.addr));
        v
    }

    /// The registers whose earlier values an instruction uses, those it sets,
    /// and whether it reads or writes memory: from its p-code.
    fn touches(&self, at: u64) -> Vec<(&'static str, Json)> {
        let Some((lang, rows)) = repx_core::sleigh::pcode_rows(&self.a.image, at, 1) else {
            return Vec::new();
        };
        let Some(row) = rows.first().filter(|r| r.fail.is_none()) else {
            return Vec::new();
        };
        let spaces = lang.spaces();
        let kept = |v: &Varnode| {
            let s = spaces.get(v.space)?;
            (s.kind == repx_core::pcode::SpaceKind::Processor).then_some(s.name.as_str())
        };
        let (mut reads, mut writes) = (Vec::<&str>::new(), Vec::<&str>::new());
        let (mut loads, mut stores) = (false, false);
        let mut set: Vec<Varnode> = Vec::new();
        for o in &row.ops {
            loads |= o.code == Opcode::Load;
            stores |= o.code == Opcode::Store;
            for (k, x) in o.ins.iter().enumerate() {
                // A branch's first input is where it goes, not a value.
                let place = matches!(o.code, Opcode::Branch | Opcode::CBranch | Opcode::Call);
                if place && k == 0 {
                    continue;
                }
                match kept(x) {
                    Some("register") => {}
                    Some(_) => {
                        loads = true;
                        continue;
                    }
                    None => continue,
                }
                let made = set.iter().any(|w| {
                    w.space == x.space
                        && w.offset <= x.offset
                        && x.offset.saturating_add(u64::from(x.size))
                            <= w.offset.saturating_add(u64::from(w.size))
                });
                if let Some(n) = lang.register_name(x.space, x.offset, x.size) {
                    if !made && !reads.contains(&n) {
                        reads.push(n);
                    }
                }
            }
            if let Some(w) = &o.out {
                match kept(w) {
                    Some("register") => {
                        set.push(*w);
                        if let Some(n) = lang.register_name(w.space, w.offset, w.size) {
                            if !writes.contains(&n) {
                                writes.push(n);
                            }
                        }
                    }
                    Some(_) => stores = true,
                    None => {}
                }
            }
        }
        let list = |v: Vec<&str>| Json::Array(v.into_iter().map(Json::str).collect());
        vec![
            ("uses", list(reads)),
            ("sets", list(writes)),
            ("loads", Json::Bool(loads)),
            ("stores", Json::Bool(stores)),
            ("language", Json::str(lang.def.id)),
        ]
    }

    /// Who refers to a place, and how many refer into its middle, which
    /// Ghidra calls offcut.
    fn who(&self, start: u64, end: u64) -> Vec<(&'static str, Json)> {
        let to = self.a.xrefs_to(start);
        let rows = to
            .iter()
            .take(MOST)
            .map(|x| {
                obj(vec![
                    ("from", hex(x.from)),
                    ("name", Json::str(self.place(x.from))),
                    ("kind", Json::str(x.kind.label())),
                ])
            })
            .collect();
        // Few places are long: look at each address of those that are not,
        // and at each reference otherwise.
        let inside: usize = if end - start <= 4096 {
            (start + 1..end).map(|a| self.a.xrefs_to(a).len()).sum()
        } else {
            let within = |a: &u64| *a > start && *a < end;
            let hits = self.a.xrefs.iter().filter(|(a, _)| within(a));
            hits.map(|(_, x)| x.len()).sum()
        };
        let out: BTreeSet<(u64, &str)> = self
            .owner(start)
            .map(|f| {
                f.refs
                    .iter()
                    .filter(|x| x.from >= start && x.from < end)
                    .filter(|x| !matches!(x.kind, RefKind::Call | RefKind::TailCall))
                    .map(|x| (x.to, x.kind.label()))
                    .collect()
            })
            .unwrap_or_default();
        let mut v = vec![
            ("refs", num(to.len())),
            ("from", Json::Array(rows)),
            ("inside", num(inside)),
        ];
        if !out.is_empty() {
            let row = |(a, k): &(u64, &str)| {
                obj(vec![
                    ("to", hex(*a)),
                    ("name", Json::str(self.pointed(*a))),
                    ("kind", Json::str(*k)),
                ])
            };
            v.push(("uses_data", Json::Array(out.iter().map(row).collect())));
        }
        v
    }

    /// What the analyst wrote at a place: every kind of comment, a bookmark
    /// and a colour.
    fn said(&self, at: u64) -> Vec<(&'static str, Json)> {
        let p = &self.project;
        let mut notes: Vec<Json> = Vec::new();
        let mut note = |kind: &str, t: &str| {
            notes.push(obj(vec![("kind", Json::str(kind)), ("text", Json::str(t))]));
        };
        if let Some(t) = p.comments.get(&at) {
            note("comment", t);
        }
        for (kind, m) in &p.notes {
            if let Some(t) = m.get(&at) {
                note(kind, t);
            }
        }
        let mut v = Vec::new();
        if !notes.is_empty() {
            v.push(("notes", Json::Array(notes)));
        }
        if let Some(t) = p.bookmarks.get(&at) {
            v.push(("bookmark", Json::str(t.clone())));
        }
        if let Some(c) = p.colors.get(&at) {
            v.push(("color", Json::str(c.clone())));
        }
        v
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ELF: &[u8] = include_bytes!("../../../repx-core/tests/fixtures/hello_x64.o");
    const FLOW: &[u8] = include_bytes!("../../../repx-core/tests/fixtures/flow_x64.o");

    fn ask(w: &mut Workbench, r: &str) -> Json {
        let j = w.call(&Json::parse(r).unwrap());
        assert!(j.get("error").is_none(), "{r}: {j}");
        j
    }

    fn s<'j>(j: &'j Json, k: &str) -> &'j str {
        j.get(k).and_then(Json::as_str).unwrap_or("")
    }

    fn list<'j>(j: &'j Json, k: &str) -> Vec<&'j str> {
        let v = j.get(k).and_then(Json::as_array).unwrap_or(&[]);
        v.iter().filter_map(Json::as_str).collect()
    }

    #[test]
    fn operands_come_apart_at_their_own_commas() {
        assert_eq!(
            apart("eax, dword ptr [rdi + 4]"),
            ["eax", "dword ptr [rdi + 4]"]
        );
        assert_eq!(apart("x0, [x1, #0x10]!"), ["x0", "[x1, #0x10]!"]);
        assert_eq!(
            apart("{ v0.4s, v1.4s }, [x0]"),
            ["{ v0.4s, v1.4s }", "[x0]"]
        );
        assert!(apart("").is_empty());
    }

    #[test]
    fn an_instruction_says_what_it_uses_and_sets() {
        let mut w = Workbench::open("hello_x64.o", ELF, None).unwrap();
        // main: push rbp; mov rbp, rsp; sub rsp, …
        let j = ask(&mut w, r#"{"do":"about","addr":"0x400000"}"#);
        assert_eq!(s(&j, "kind"), "insn");
        assert_eq!(s(&j, "mnemonic"), "push");
        assert_eq!(list(&j, "uses"), ["RBP", "RSP"]);
        assert_eq!(list(&j, "sets"), ["RSP"]);
        assert_eq!(j.get("stores").and_then(Json::as_bool), Some(true));
        assert_eq!(j.get("loads").and_then(Json::as_bool), Some(false));
        assert_eq!(s(&j, "next"), "0x400001");
        // Its second byte belongs to the next one; the third is inside it.
        let j = ask(&mut w, r#"{"do":"about","addr":"0x400002"}"#);
        assert_eq!((s(&j, "start"), s(&j, "end")), ("0x400001", "0x400004"));
        assert_eq!(s(&j, "text"), "mov rbp, rsp");
        assert_eq!(
            (list(&j, "uses"), list(&j, "sets")),
            (vec!["RSP"], vec!["RBP"])
        );
        let ops = j.get("ops").and_then(Json::as_array).unwrap();
        assert_eq!(ops.len(), 2);
        assert!(ops.iter().all(|o| s(o, "kind") == "register"));
    }

    #[test]
    fn flow_leads_to_its_targets() {
        let mut w = Workbench::open("flow_x64.o", FLOW, None).unwrap();
        let seen: Vec<Insn> =
            w.a.functions
                .values()
                .flat_map(|f| f.blocks.iter().flat_map(|b| w.a.insns(b)))
                .collect();
        let switch =
            w.a.functions
                .values()
                .find_map(|f| f.switches.first().cloned());
        let (mut branches, mut calls) = (0, 0);
        for i in &seen {
            let j = ask(
                &mut w,
                &format!(r#"{{"do":"about","addr":"0x{:x}"}}"#, i.addr),
            );
            let to = j.get("targets").and_then(Json::as_array).unwrap();
            match i.flow {
                Flow::Branch => {
                    branches += 1;
                    assert_eq!(to.len(), 1, "{j}");
                    assert_eq!(s(&j, "next"), format!("0x{:x}", i.next()));
                }
                Flow::Call => calls += to.len(),
                Flow::Return => assert_eq!(s(&j, "next"), "", "a return goes nowhere: {j}"),
                _ => {}
            }
        }
        assert!(
            branches > 3 && calls > 0,
            "{branches} branches, {calls} calls"
        );
        // A jump through a table has every case as a target.
        let (at, cases) = switch.expect("the fixture has a switch");
        let cases: BTreeSet<u64> = cases.into_iter().collect();
        let j = ask(&mut w, &format!(r#"{{"do":"about","addr":"0x{at:x}"}}"#));
        assert_eq!(
            j.get("total").and_then(Json::as_u64),
            Some(cases.len() as u64)
        );
    }

    #[test]
    fn data_says_its_type_its_value_and_who_uses_it() {
        let mut w = Workbench::open("hello_x64.o", ELF, None).unwrap();
        let g = s(
            &ask(&mut w, r#"{"do":"locate","q":"global_counter"}"#),
            "addr",
        )
        .to_string();
        ask(
            &mut w,
            &format!(r#"{{"do":"data","addr":"{g}","type":"int"}}"#),
        );
        ask(
            &mut w,
            &format!(r#"{{"do":"comment","addr":"{g}","text":"how often"}}"#),
        );
        let j = ask(&mut w, &format!(r#"{{"do":"about","addr":"{g}"}}"#));
        assert_eq!((s(&j, "kind"), s(&j, "name")), ("data", "global_counter"));
        assert_eq!((s(&j, "decl"), s(&j, "value")), ("int global_counter", "7"));
        assert_eq!(j.get("size").and_then(Json::as_u64), Some(4));
        assert!(j.get("refs").and_then(Json::as_u64) >= Some(1), "{j}");
        assert_eq!(s(j.get("section").unwrap(), "name"), ".data");
        let reads = j.get("reads").and_then(Json::as_array).unwrap();
        assert_eq!(s(&reads[0], "unsigned"), "7");
        let notes = j.get("notes").and_then(Json::as_array).unwrap();
        assert_eq!(s(&notes[0], "text"), "how often");
        // A string says its text, wherever in it the address is.
        let t = w.a.image.names.keys().copied().collect::<Vec<_>>();
        assert!(!t.is_empty());
        let j = ask(&mut w, r#"{"do":"about","addr":"0x400082"}"#);
        assert_eq!((s(&j, "kind"), s(&j, "start")), ("text", "0x400080"));
        assert!(s(&j, "text").starts_with("repX elf probe"), "{j}");
    }

    #[test]
    fn numbers_read_the_way_the_program_stores_them() {
        let mut im = Image::raw(
            &[0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0],
            repx_core::Arch::X86_64,
            0,
        );
        let r = readings(&im, &im.data);
        assert_eq!((s(&r[0], "unsigned"), s(&r[0], "signed")), ("255", "-1"));
        assert_eq!(
            (s(&r[2], "hex"), s(&r[3], "unsigned")),
            ("0xffffffff", "4294967295")
        );
        im.program.endianness = Endianness::Big;
        let r = readings(&im, &[0x40, 0x48, 0xf5, 0xc3]);
        assert_eq!((r.len(), s(&r[2], "float")), (3, "3.14"));
    }

    #[test]
    fn hostile_questions_about_places_are_answered() {
        let mut w = Workbench::open("hello_x64.o", ELF, None).unwrap();
        for r in [
            r#"{"do":"about"}"#,
            r#"{"do":"about","addr":"0xffffffffffffffff"}"#,
            r#"{"do":"about","addr":"nowhere"}"#,
            r#"{"do":"about","addr":0}"#,
        ] {
            let j = w.call(&Json::parse(r).unwrap());
            assert!(j.get("error").is_some(), "{r}: {j}");
        }
        // Every mapped byte has an answer.
        let all: Vec<(u64, u64)> = w.a.image.regions.iter().map(|g| (g.va, g.size)).collect();
        for (va, size) in all {
            for a in va..va + size {
                ask(&mut w, &format!(r#"{{"do":"about","addr":"0x{a:x}"}}"#));
            }
        }
    }
}
