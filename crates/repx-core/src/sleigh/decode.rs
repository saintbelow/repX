//! Decoding with a compiled [`Sla`]: match constructors, resolve operands,
//! print the instruction as Ghidra does, and read control flow from the
//! constructors' p-code.
//!
//! This follows Ghidra's `Sleigh::resolve` (constructor tree, operand
//! offsets, context changes in order), `Constructor::printMnemonic` /
//! `printBody`, and `SleighInstructionPrototype`'s flow summary.

use super::model::*;
use crate::disasm::{Flow, Insn, Operand, Syntax};
use std::borrow::Cow;

/// Longest instruction any decoder may read.
const MAX_LEN: usize = 64;

/// Context state: bits numbered from the most significant bit of byte 0.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Ctx(pub [u8; 32]);

impl Ctx {
    pub fn get(&self, start: u16, end: u16) -> u64 {
        let mut v = 0u64;
        for k in start..=end {
            let bit = (self.0[(k / 8) as usize] >> (7 - k % 8)) & 1;
            v = (v << 1) | bit as u64;
        }
        v
    }

    pub fn set(&mut self, start: u16, end: u16, value: u64) {
        for k in start..=end {
            let byte = &mut self.0[(k / 8) as usize];
            let m = 0x80u8 >> (k % 8);
            if (value >> (end - k)) & 1 != 0 {
                *byte |= m;
            } else {
                *byte &= !m;
            }
        }
    }
}

/// A `globalset`: context the decoder of the code at `addr` should use.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Commit {
    /// Byte address.
    pub addr: u64,
    pub start: u16,
    pub end: u16,
    pub value: u64,
    pub flow: bool,
}

/// A decision tree over one table's ordered alternatives.
#[derive(Debug)]
pub(crate) enum Tree {
    Leaf(Vec<u32>),
    Split {
        context: bool,
        start: u16,
        size: u8,
        children: Vec<Tree>,
    },
}

fn bits(mask: &[u8], start: u32, size: u32) -> u32 {
    let mut v = 0;
    for k in start..start + size {
        let b = mask.get((k / 8) as usize).copied().unwrap_or(0);
        v = (v << 1) | ((b >> (7 - k % 8)) & 1) as u32;
    }
    v
}

/// Ghidra's `DecisionNode::split`, scored the same way, over patterns kept
/// in their specialization order.
pub(crate) fn build_tree(t: &Table, list: Vec<u32>, depth: u32) -> Tree {
    if list.len() <= 1 || depth > 32 {
        return Tree::Leaf(list);
    }
    let pat = |i: u32, context: bool| {
        let d = &t.patterns[i as usize];
        if context {
            (&d.cmask[..], &d.cval[..])
        } else {
            (&d.imask[..], &d.ival[..])
        }
    };
    let score = |context: bool, start: u32, size: u32| -> f64 {
        let full = (1u32 << size) - 1;
        let mut count = vec![0u32; 1 << size];
        let mut total = 0u32;
        for &i in &list {
            let (m, v) = pat(i, context);
            if bits(m, start, size) & full != full {
                continue;
            }
            total += 1;
            count[bits(v, start, size) as usize] += 1;
        }
        if total == 0 {
            return -1.0;
        }
        let mut sc = 0.0;
        for &c in &count {
            if c == 0 {
                continue;
            }
            if c as usize >= list.len() {
                return -1.0;
            }
            let p = c as f64 / total as f64;
            sc -= p * p.ln();
        }
        sc / std::f64::consts::LN_2
    };
    let fixed = |context: bool, start: u32, size: u32| -> usize {
        let full = (1u32 << size) - 1;
        list.iter()
            .filter(|&&i| bits(pat(i, context).0, start, size) & full == full)
            .count()
    };
    let maxlen = |context: bool| -> u32 {
        list.iter()
            .map(|&i| pat(i, context).0.len())
            .max()
            .unwrap_or(0) as u32
            * 8
    };
    let (mut best, mut best_score, mut maxfixed) = (None, 0.0f64, 1usize);
    for context in [true, false] {
        for sbit in 0..maxlen(context) {
            let n = fixed(context, sbit, 1);
            if n < maxfixed {
                continue;
            }
            let sc = score(context, sbit, 1);
            if n > maxfixed || sc > best_score {
                maxfixed = n;
                best_score = sc;
                best = Some((context, sbit, 1));
            }
        }
    }
    for context in [true, false] {
        let ml = maxlen(context);
        for size in 2..=8u32 {
            if size > ml {
                break;
            }
            for sbit in 0..=ml - size {
                if fixed(context, sbit, size) < maxfixed {
                    continue;
                }
                let sc = score(context, sbit, size);
                if sc > best_score {
                    best_score = sc;
                    best = Some((context, sbit, size));
                }
            }
        }
    }
    let Some((context, start, size)) = best.filter(|_| best_score > 0.0) else {
        return Tree::Leaf(list);
    };
    let mut children = Vec::with_capacity(1 << size);
    for v in 0..(1u32 << size) {
        let sub: Vec<u32> = list
            .iter()
            .copied()
            .filter(|&i| {
                let (m, val) = pat(i, context);
                let m = bits(m, start, size);
                bits(val, start, size) & m == v & m
            })
            .collect();
        children.push(sub);
    }
    if children.iter().any(|c| c.len() >= list.len()) {
        return Tree::Leaf(list);
    }
    Tree::Split {
        context,
        start: start as u16,
        size: size as u8,
        children: children
            .into_iter()
            .map(|c| build_tree(t, c, depth + 1))
            .collect(),
    }
}

/// One matched constructor and where its operands landed.
pub(crate) struct Node {
    pub ctor: u32,
    pub off: u16,
    pub len: u16,
    pub ops: Vec<OpState>,
}

#[derive(Clone, Copy)]
pub(crate) struct OpState {
    pub off: u16,
    pub len: u16,
    /// Node of a subtable operand.
    pub child: u32,
}

pub(crate) const NONE: u32 = u32::MAX;

pub(crate) struct Parse<'a> {
    pub sla: &'a Sla,
    trees: &'a [Tree],
    bytes: &'a [u8],
    /// Byte address of the instruction.
    pub addr: u64,
    /// Bytes per address unit of the code space.
    pub word: u64,
    /// Addresses wrap at the code space's size.
    amask: u64,
    pub ctx: Ctx,
    pub nodes: Vec<Node>,
    pending: Vec<(u32, CommitAt, u16, u16, u64, bool)>,
    pub len: u16,
    /// Print values exactly as Ghidra's C++ `printBody` does: signed, as
    /// computed, addresses not wrapped to the code space.
    pub raw: bool,
}

impl<'a> Parse<'a> {
    pub fn new(sla: &'a Sla, trees: &'a [Tree], bytes: &'a [u8], addr: u64, ctx: Ctx) -> Self {
        Parse {
            sla,
            trees,
            bytes: &bytes[..bytes.len().min(MAX_LEN)],
            addr,
            word: sla.space_wordsize(sla.default_space),
            amask: match sla
                .spaces
                .get(sla.default_space as usize)
                .map_or(8, |s| s.size)
            {
                0 | 8.. => u64::MAX,
                n => (1u64 << (8 * n as u32)) - 1,
            },
            ctx,
            nodes: Vec::new(),
            pending: Vec::new(),
            len: 0,
            raw: false,
        }
    }

    fn byte(&self, i: usize) -> u8 {
        self.bytes.get(i).copied().unwrap_or(0)
    }

    fn matches(&self, d: &Disjoint, off: usize) -> bool {
        d.imask
            .iter()
            .zip(&d.ival)
            .enumerate()
            .all(|(j, (m, v))| self.byte(off + j) & m == *v)
            && d.cmask
                .iter()
                .zip(&d.cval)
                .enumerate()
                .all(|(j, (m, v))| self.ctx.0.get(j).copied().unwrap_or(0) & m == *v)
    }

    fn insn_bits(&self, off: usize, start: u32, size: u32) -> u32 {
        let mut v = 0;
        for k in start..start + size {
            let b = self.byte(off + (k / 8) as usize);
            v = (v << 1) | ((b >> (7 - k % 8)) & 1) as u32;
        }
        v
    }

    /// The constructor of `table` that matches at `off`.
    fn pick(&self, table: u16, off: usize) -> Option<u32> {
        let t = &self.sla.tables[table as usize];
        let mut node = self.trees.get(table as usize)?;
        loop {
            match node {
                Tree::Leaf(list) => {
                    return list
                        .iter()
                        .map(|&i| &t.patterns[i as usize])
                        .find(|d| self.matches(d, off))
                        .map(|d| d.ctor);
                }
                Tree::Split {
                    context,
                    start,
                    size,
                    children,
                } => {
                    let v = if *context {
                        bits(&self.ctx.0, *start as u32, *size as u32)
                    } else {
                        self.insn_bits(off, *start as u32, *size as u32)
                    };
                    node = children.get(v as usize)?;
                }
            }
        }
    }

    /// Resolve the instruction; the root node is index 0.
    pub fn run(&mut self) -> Option<()> {
        let root = self.resolve(self.sla.root, 0, 0)?;
        self.len = self.nodes[root as usize].len;
        if self.len == 0 || self.len as usize > self.bytes.len() {
            return None;
        }
        Some(())
    }

    fn resolve(&mut self, table: u16, off: u16, depth: u32) -> Option<u32> {
        if depth > 64 || off as usize >= MAX_LEN {
            return None;
        }
        let ci = self.pick(table, off as usize)?;
        let ct = &self.sla.ctors[ci as usize];
        let id = self.nodes.len() as u32;
        self.nodes.push(Node {
            ctor: ci,
            off,
            len: 0,
            ops: vec![
                OpState {
                    off: 0,
                    len: 0,
                    child: NONE,
                };
                ct.ops.len()
            ],
        });
        // Context changes apply before the operands are resolved.
        for ch in &ct.context {
            match *ch {
                CtxChange::Set { start, end, expr } => {
                    let v = self.eval(expr, id, off, true)?;
                    self.ctx.set(start, end, v as u64);
                }
                CtxChange::Commit {
                    at,
                    start,
                    end,
                    flow,
                } => {
                    let v = self.ctx.get(start, end);
                    self.pending.push((id, at, start, end, v, flow));
                }
            }
        }
        for (i, op) in ct.ops.iter().enumerate() {
            let base = if op.base < 0 {
                off
            } else {
                let b = self.nodes[id as usize].ops[op.base as usize];
                b.off + b.len
            };
            let at = base.checked_add(op.rel)?;
            let mut st = OpState {
                off: at,
                len: op.min_len,
                child: NONE,
            };
            match op.def {
                OpDef::Sub(t) => {
                    let child = self.resolve(t, at, depth + 1)?;
                    st.child = child;
                    st.len = self.nodes[child as usize].len;
                }
                OpDef::VarList(l, e) | OpDef::Names(l, e) | OpDef::Values(l, e) => {
                    let v = self.eval(e, id, at, false)?;
                    let ok = match self.sla.lists.get(l as usize)? {
                        Attach::Vars(t) => t.get(v as usize).is_some_and(Option::is_some),
                        Attach::Names(t) => t.get(v as usize).is_some_and(Option::is_some),
                        Attach::Values(t) => t.get(v as usize).is_some_and(Option::is_some),
                    };
                    if v < 0 || !ok {
                        return None;
                    }
                }
                _ => {}
            }
            self.nodes[id as usize].ops[i] = st;
        }
        let n = &self.nodes[id as usize];
        let mut end = off as u32 + ct.min_len as u32;
        for s in &n.ops {
            end = end.max(s.off as u32 + s.len as u32);
        }
        let len = u16::try_from(end - off as u32).ok()?;
        self.nodes[id as usize].len = len;
        Some(id)
    }

    pub fn unit(&self) -> u64 {
        self.addr / self.word
    }

    pub fn next_unit(&self) -> u64 {
        (self.addr + self.len as u64) / self.word
    }

    /// Evaluate a pattern expression for node `node`, reading tokens at
    /// byte offset `off`. `early` is set while context is being applied,
    /// when the instruction's length isn't known yet.
    pub fn eval(&self, e: u32, node: u32, off: u16, early: bool) -> Option<i64> {
        Some(match *self.sla.exprs.get(e as usize)? {
            Expr::Token {
                token,
                lo,
                hi,
                signed,
            } => {
                let t = self.sla.tokens.get(token as usize)?;
                let mut v = 0u64;
                for i in 0..t.size as usize {
                    let b = self.byte(off as usize + i) as u64;
                    if t.big {
                        v = (v << 8) | b;
                    } else {
                        v |= b << (8 * i);
                    }
                }
                field(v >> lo, (hi - lo + 1) as u32, signed)
            }
            Expr::Context { start, end, signed } => {
                field(self.ctx.get(start, end), (end - start + 1) as u32, signed)
            }
            Expr::Const(v) => v,
            Expr::Start => self.unit() as i64,
            Expr::Next if early => 0,
            Expr::Next => self.next_unit() as i64,
            Expr::Next2 => self.next2_unit() as i64,
            Expr::Operand(i) => {
                let n = &self.nodes[node as usize];
                let ct = &self.sla.ctors[n.ctor as usize];
                let op = ct.ops.get(i as usize)?;
                let at = if op.base < 0 {
                    n.off + op.rel
                } else {
                    n.ops[i as usize].off
                };
                match op.def {
                    OpDef::Expr(x)
                    | OpDef::VarList(_, x)
                    | OpDef::Names(_, x)
                    | OpDef::Values(_, x) => self.eval(x, node, at, early)?,
                    _ => 0,
                }
            }
            Expr::Bin(op, a, b) => {
                let a = self.eval(a, node, off, early)?;
                let b = self.eval(b, node, off, early)?;
                patop(op, a, b)
            }
            Expr::Neg(a) => self.eval(a, node, off, early)?.wrapping_neg(),
            Expr::Not(a) => !self.eval(a, node, off, early)?,
        })
    }

    pub fn next2_unit(&self) -> u64 {
        let start = self.len as usize;
        let mut p = Parse::new(
            self.sla,
            self.trees,
            self.bytes.get(start..).unwrap_or(&[]),
            self.addr + start as u64,
            self.ctx,
        );
        let n = if p.run().is_some() { p.len } else { 0 };
        (self.addr + start as u64 + n as u64) / self.word
    }

    // ---- printing ----

    fn print_node(&self, node: u32, out: &mut Out, from: usize, to: Option<usize>, code: bool) {
        let n = &self.nodes[node as usize];
        let ct = &self.sla.ctors[n.ctor as usize];
        let end = to.unwrap_or(ct.print.len()).min(ct.print.len());
        for p in ct.print.get(from..end).unwrap_or(&[]) {
            match p {
                Piece::Lit(s) => out.text(s),
                Piece::Op(i) => self.print_op(node, *i, out, code),
            }
        }
    }

    fn print_op(&self, node: u32, i: u8, out: &mut Out, code: bool) {
        let n = &self.nodes[node as usize];
        let ct = &self.sla.ctors[n.ctor as usize];
        let (Some(op), Some(st)) = (ct.ops.get(i as usize), n.ops.get(i as usize)) else {
            return;
        };
        // A value this constructor exports as a memory address.
        let exported_ptr = matches!(
            ct.tpl.as_ref().and_then(|t| t.result.as_ref()),
            Some(HandleTpl {
                space: ConstTpl::SpaceId(space),
                ptrspace: ConstTpl::Handle(..),
                ptroffset: ConstTpl::Handle(j, Sel::Offset, _),
                ..
            }) if *j as u8 == i && self.sla.spaces.get(*space as usize).is_some_and(|s| s.kind == SpaceKind::Ram)
        );
        match op.def {
            OpDef::Sub(_) => self.print_node(st.child, out, 0, None, op.code),
            OpDef::Expr(e) => {
                let v = self.eval(e, node, st.off, false).unwrap_or(0);
                let kind = if self.raw {
                    Val::Plain
                } else if op.code || (exported_ptr && code) {
                    Val::Code
                } else if exported_ptr {
                    Val::Data
                } else {
                    Val::Plain
                };
                let v = match kind {
                    Val::Plain => v,
                    _ => (v as u64 & self.amask) as i64,
                };
                out.value(v, kind, self.word);
            }
            OpDef::Var(v) => out.text(self.sla.vars.get(v as usize).map_or("?", |v| &v.name)),
            OpDef::VarList(l, e) | OpDef::Names(l, e) | OpDef::Values(l, e) => {
                let v = self.eval(e, node, st.off, false).unwrap_or(0) as usize;
                match self.sla.lists.get(l as usize) {
                    Some(Attach::Vars(t)) => {
                        let r = t.get(v).copied().flatten();
                        out.text(
                            r.and_then(|r| self.sla.vars.get(r as usize))
                                .map_or("?", |v| &v.name),
                        );
                    }
                    Some(Attach::Names(t)) => {
                        out.text(t.get(v).and_then(|s| s.as_deref()).unwrap_or("?"))
                    }
                    Some(Attach::Values(t)) => out.value(
                        t.get(v).copied().flatten().unwrap_or(0),
                        Val::Plain,
                        self.word,
                    ),
                    None => {}
                }
            }
            OpDef::Epsilon => out.text("0"),
            OpDef::Start => out.text(&format!("0x{:x}", self.unit())),
            OpDef::End => out.text(&format!("0x{:x}", self.next_unit())),
            OpDef::Next2 => out.text(&format!("0x{:x}", self.next2_unit())),
        }
    }

    /// Mnemonic and operand pieces, following `flowthru` like Ghidra.
    fn print(&self) -> (String, Vec<Operand>) {
        let mut node = 0u32;
        loop {
            let n = &self.nodes[node as usize];
            let ct = &self.sla.ctors[n.ctor as usize];
            if ct.flowthru >= 0 {
                let st = n.ops[ct.flowthru as usize];
                if st.child != NONE {
                    node = st.child;
                    continue;
                }
            }
            let mut m = Out::default();
            let mut b = Out::default();
            if ct.first_ws < 0 {
                self.print_node(node, &mut m, 0, None, false);
            } else {
                let w = ct.first_ws as usize;
                self.print_node(node, &mut m, 0, Some(w), false);
                self.print_node(node, &mut b, w + 1, None, false);
            }
            let mnemonic = m.ops.iter().map(ToString::to_string).collect::<String>();
            return (mnemonic, b.ops);
        }
    }

    // ---- flow ----

    fn flow(&self) -> (u32, Vec<u64>, u8) {
        let mut f = FlowState::default();
        if let Some(t) = self.sla.ctors[self.nodes[0].ctor as usize].tpl.as_ref() {
            self.walk(0, &t.ops, &mut f, 0);
        }
        (f.flags, f.targets, f.delay)
    }

    /// Ghidra's flow summary over the constructors' p-code templates.
    fn walk(&self, node: u32, ops: &[OpTpl], f: &mut FlowState, depth: u32) {
        if depth > 16 {
            return;
        }
        let n = &self.nodes[node as usize];
        let rec = |f: &mut FlowState, flags: u32| {
            f.flags &= !(NO_FALLTHRU | CROSSBUILD | LABEL);
            f.flags |= flags;
        };
        for o in ops {
            match o.code {
                opc::BUILD => {
                    let i = o.ins.first().map_or(u64::MAX, |v| v.offset.real());
                    if let Some(s) = n.ops.get(i as usize).filter(|s| s.child != NONE) {
                        let c = &self.sla.ctors[self.nodes[s.child as usize].ctor as usize];
                        if let Some(t) = &c.tpl {
                            self.walk(s.child, &t.ops, f, depth + 1);
                        }
                    }
                }
                opc::BRANCH | opc::CBRANCH => {
                    let Some(d) = o.ins.first() else { continue };
                    let cond = o.code == opc::CBRANCH;
                    let flags = match d.offset {
                        ConstTpl::Next => BRANCH_TO_END,
                        ConstTpl::Start | ConstTpl::Relative(_) if cond => 0,
                        ConstTpl::Start | ConstTpl::Relative(_) => NO_FALLTHRU,
                        _ if cond => JUMPOUT,
                        _ => JUMPOUT | NO_FALLTHRU,
                    };
                    rec(f, flags);
                    if flags & JUMPOUT != 0 {
                        f.add(self.dest(node, d));
                    }
                }
                opc::CALL => {
                    rec(f, CALL);
                    if let Some(d) = o.ins.first() {
                        f.add(self.dest(node, d));
                    }
                }
                opc::BRANCHIND => rec(f, BRANCH_INDIRECT | NO_FALLTHRU),
                opc::CALLIND => rec(f, CALL_INDIRECT),
                opc::RETURN => rec(f, RETURN | NO_FALLTHRU),
                opc::LABELBUILD => rec(f, LABEL),
                opc::CROSSBUILD => rec(f, CROSSBUILD),
                opc::DELAY_SLOT => {
                    let d = o.ins.first().map_or(0, |v| v.offset.real()).min(255) as u8;
                    f.delay = f.delay.max(d);
                }
                _ => {}
            }
        }
    }

    /// The byte address a branch destination resolves to, if constant.
    fn dest(&self, node: u32, d: &VnTpl) -> Option<u64> {
        match (d.space, d.offset) {
            (ConstTpl::CurSpace, ConstTpl::Real(v)) => {
                Some((v & self.amask).wrapping_mul(self.word))
            }
            (ConstTpl::SpaceId(s), ConstTpl::Real(v)) => {
                if self.sla.spaces.get(s as usize)?.kind == SpaceKind::Const {
                    Some(v.wrapping_mul(self.word))
                } else {
                    Some(v.wrapping_mul(self.sla.space_wordsize(s)))
                }
            }
            (_, ConstTpl::Handle(i, _, _)) => self.handle(node, i as u8, 0),
            _ => None,
        }
    }

    /// The address an operand's handle names, when it is a constant in a
    /// memory space (Ghidra's flow destination for a code operand).
    fn handle(&self, node: u32, i: u8, depth: u32) -> Option<u64> {
        if depth > 16 {
            return None;
        }
        let n = &self.nodes[node as usize];
        let ct = &self.sla.ctors[n.ctor as usize];
        let op = ct.ops.get(i as usize)?;
        let st = n.ops.get(i as usize)?;
        match op.def {
            OpDef::Expr(e) => Some(
                ((self.eval(e, node, st.off, false)? as u64) & self.amask).wrapping_mul(self.word),
            ),
            OpDef::Start => Some(self.addr),
            OpDef::End => Some(self.addr + self.len as u64),
            OpDef::Sub(_) => {
                let c = &self.sla.ctors[self.nodes[st.child as usize].ctor as usize];
                let r = c.tpl.as_ref()?.result.as_ref()?;
                if !matches!(r.ptrspace, ConstTpl::Real(_)) {
                    // `export *[space] ptr`
                    let ConstTpl::SpaceId(sp) = r.space else {
                        return None;
                    };
                    let s = self.sla.spaces.get(sp as usize)?;
                    if s.kind != SpaceKind::Ram {
                        return None;
                    }
                    let ptr = VnTpl {
                        space: r.ptrspace,
                        offset: r.ptroffset,
                        size: r.ptrsize,
                    };
                    let v = self.constant(st.child, &ptr, depth + 1)?;
                    let m = match s.size {
                        0 | 8.. => u64::MAX,
                        n => (1u64 << (8 * n as u32)) - 1,
                    };
                    return Some((v & m).wrapping_mul(s.wordsize.max(1) as u64));
                }
                match (r.space, r.ptroffset) {
                    (_, ConstTpl::Handle(j, Sel::Offset, _)) => {
                        self.handle(st.child, j as u8, depth + 1)
                    }
                    (ConstTpl::SpaceId(sp), ConstTpl::Real(v))
                        if self.sla.spaces.get(sp as usize)?.kind == SpaceKind::Const =>
                    {
                        Some(v.wrapping_mul(self.word))
                    }
                    _ => None,
                }
            }
            _ => None,
        }
    }

    /// A p-code value that is constant for this instruction.
    fn constant(&self, node: u32, e: &VnTpl, depth: u32) -> Option<u64> {
        let n = &self.nodes[node as usize];
        let ct = &self.sla.ctors[n.ctor as usize];
        match e.offset {
            ConstTpl::Real(v) => {
                let ConstTpl::SpaceId(sp) = e.space else {
                    return None;
                };
                (self.sla.spaces.get(sp as usize)?.kind == SpaceKind::Const).then_some(v)
            }
            ConstTpl::Start => Some(self.unit()),
            ConstTpl::Next => Some(self.next_unit()),
            ConstTpl::Handle(i, Sel::Offset, _) => {
                let op = ct.ops.get(i as usize)?;
                let st = n.ops.get(i as usize)?;
                match op.def {
                    OpDef::Expr(x) => Some(self.eval(x, node, st.off, false)? as u64),
                    OpDef::Sub(_) if depth < 16 => {
                        let c = &self.sla.ctors[self.nodes[st.child as usize].ctor as usize];
                        let r = c.tpl.as_ref()?.result.as_ref()?;
                        if !matches!(r.ptrspace, ConstTpl::Real(_)) {
                            return None;
                        }
                        let v = VnTpl {
                            space: r.space,
                            offset: r.ptroffset,
                            size: r.size,
                        };
                        self.constant(st.child, &v, depth + 1)
                    }
                    _ => None,
                }
            }
            _ => None,
        }
    }

    /// The `globalset`s met while decoding: node, where, variable bits,
    /// value, and whether it flows.
    pub(crate) fn pending(&self) -> &[(u32, CommitAt, u16, u16, u64, bool)] {
        &self.pending
    }

    pub fn commits(&self) -> Vec<Commit> {
        let mut out = Vec::new();
        for &(node, at, start, end, value, flow) in &self.pending {
            let addr = match at {
                CommitAt::Start => Some(self.addr),
                CommitAt::Next => Some(self.addr + self.len as u64),
                CommitAt::Next2 => Some(self.next2_unit() * self.word),
                CommitAt::Const(v) => Some(v * self.word),
                CommitAt::Operand(i) => self.handle(node, i, 0),
            };
            if let Some(addr) = addr {
                out.push(Commit {
                    addr,
                    start,
                    end,
                    value,
                    flow,
                });
            }
        }
        out
    }

    pub fn insn(&self) -> Insn {
        let (mnemonic, mut ops) = self.print();
        let (flags, targets, delay) = self.flow();
        let mut flow = to_flow(flags);
        let next = self.addr + self.len as u64;
        let mut target = targets.first().copied();
        // `goto a if c, else b` where one of a and b is the next
        // instruction (classic BPF's jt/jf) branches to the other.
        if flow == Flow::Jump && targets.len() > 1 && targets.contains(&next) {
            if let Some(t) = targets.iter().find(|&&t| t != next) {
                flow = Flow::Branch;
                target = Some(*t);
            }
        }
        let target = match flow {
            Flow::Jump | Flow::Branch | Flow::Call => target,
            _ => None,
        };
        // A printed data address that is the branch target is code.
        if let Some(t) = target {
            for o in &mut ops {
                if *o == Operand::Addr(t) {
                    *o = Operand::Target(t);
                }
            }
        }
        Insn {
            addr: self.addr,
            len: self.len.min(255) as u8,
            prefix: "",
            mnemonic: Cow::Owned(mnemonic),
            ops,
            mask: None,
            syntax: Syntax::Sleigh,
            flow,
            target,
            delay: if flow == Flow::Next { 0 } else { delay.min(1) },
        }
    }
}

fn field(v: u64, width: u32, signed: bool) -> i64 {
    if width >= 64 {
        return v as i64;
    }
    let v = v & ((1u64 << width) - 1);
    if signed && width > 0 && (v >> (width - 1)) & 1 != 0 {
        (v | !((1u64 << width) - 1)) as i64
    } else {
        v as i64
    }
}

fn patop(op: PatOp, a: i64, b: i64) -> i64 {
    match op {
        PatOp::Add => a.wrapping_add(b),
        PatOp::Sub => a.wrapping_sub(b),
        PatOp::Mul => a.wrapping_mul(b),
        PatOp::Div => {
            if b == 0 {
                0
            } else {
                a.wrapping_div(b)
            }
        }
        PatOp::Shl => u32::try_from(b)
            .ok()
            .and_then(|b| a.checked_shl(b))
            .unwrap_or(0),
        PatOp::Shr => match u32::try_from(b).ok().and_then(|b| a.checked_shr(b)) {
            Some(v) => v,
            None if a < 0 => -1,
            None => 0,
        },
        PatOp::And => a & b,
        PatOp::Or => a | b,
        PatOp::Xor => a ^ b,
    }
}

const RETURN: u32 = 0x01;
const CALL_INDIRECT: u32 = 0x02;
const BRANCH_INDIRECT: u32 = 0x04;
const CALL: u32 = 0x08;
const JUMPOUT: u32 = 0x10;
const NO_FALLTHRU: u32 = 0x20;
const BRANCH_TO_END: u32 = 0x40;
const CROSSBUILD: u32 = 0x80;
const LABEL: u32 = 0x100;

#[derive(Default)]
struct FlowState {
    flags: u32,
    /// Constant destinations, in p-code order.
    targets: Vec<u64>,
    delay: u8,
}

impl FlowState {
    fn add(&mut self, t: Option<u64>) {
        self.targets.extend(t);
    }
}

/// `SleighInstructionPrototype.convertFlowFlags`, onto repX's [`Flow`].
fn to_flow(mut flags: u32) -> Flow {
    if flags & LABEL != 0 {
        flags |= BRANCH_TO_END;
    }
    flags &= !(CROSSBUILD | LABEL);
    const NF: u32 = NO_FALLTHRU;
    const BE: u32 = BRANCH_TO_END;
    match flags {
        0 | BE => Flow::Next,
        x if x == NF | BE => Flow::Next,
        CALL => Flow::Call,
        x if x == CALL | BE || x == CALL | NF | BE | RETURN => Flow::Call,
        x if x == CALL | NF | RETURN => Flow::Jump,
        x if x == CALL_INDIRECT | NF | RETURN => Flow::Return,
        x if x == CALL | NF | JUMPOUT || x == CALL | NF | BRANCH_INDIRECT => Flow::Jump,
        CALL_INDIRECT => Flow::Call,
        x if x == CALL_INDIRECT | BE || x == CALL_INDIRECT | NF | BE => Flow::Call,
        x if x == BRANCH_INDIRECT | NF => Flow::Jump,
        x if x == BRANCH_INDIRECT | BE
            || x == BRANCH_INDIRECT | NF | BE
            || x == BRANCH_INDIRECT | JUMPOUT | NF | BE =>
        {
            Flow::Branch
        }
        x if x == RETURN | NF => Flow::Return,
        x if x == RETURN | BE || x == RETURN | NF | BE => Flow::Branch,
        JUMPOUT => Flow::Branch,
        x if x == JUMPOUT | NF => Flow::Jump,
        x if x == JUMPOUT | NF | BE || x == BE | JUMPOUT => Flow::Branch,
        x if x == JUMPOUT | NF | RETURN => Flow::Jump,
        x if x == JUMPOUT | NF | BRANCH_INDIRECT => Flow::Jump,
        x if x == BRANCH_INDIRECT | NF | RETURN => Flow::Jump,
        NF => Flow::Stop,
        _ => Flow::Next,
    }
}

#[derive(Clone, Copy)]
enum Val {
    Plain,
    Code,
    Data,
}

/// Operand text being assembled: literal text and typed values.
#[derive(Default)]
struct Out {
    ops: Vec<Operand>,
}

impl Out {
    fn text(&mut self, s: &str) {
        if s.is_empty() {
            return;
        }
        if let Some(Operand::Name(Cow::Owned(last))) = self.ops.last_mut() {
            last.push_str(s);
            return;
        }
        self.ops.push(Operand::Name(Cow::Owned(s.to_string())));
    }

    /// A value, printed as Ghidra prints it: `0x..` or `-0x..`.
    fn value(&mut self, v: i64, kind: Val, word: u64) {
        match kind {
            // In word-addressed spaces Ghidra prints word addresses, which
            // aren't the byte addresses repX keeps; keep its text.
            Val::Code | Val::Data if word != 1 || v < 0 => self.ops.push(Operand::Imm(v)),
            Val::Code => self.ops.push(Operand::Target(v as u64)),
            Val::Data => self.ops.push(Operand::Addr(v as u64)),
            Val::Plain => self.ops.push(Operand::Imm(v)),
        }
    }
}
