//! P-code for decoded instructions: each constructor's template filled in
//! with the instruction's operands, as Ghidra's SLEIGH does at run time.
//!
//! Ported from Ghidra 12.0.3's sleigh.cc (`SleighBuilder`, `PcodeCacher`,
//! `Sleigh::resolveHandles`, `Sleigh::oneInstruction`) and semantics.cc
//! (`ConstTpl::fix`, `HandleTpl::fix`, `PcodeBuilder::build`) (Apache-2.0);
//! see third_party/ghidra/NOTICE.
//!
//! Operands resolve to handles bottom-up; templates are walked top-down,
//! `build` directives descending into subconstructors, `delayslot` weaving
//! in the following instructions, labels turning into relative branches,
//! and values read or written through a pointer (`export *[ram] ptr`)
//! loaded and stored through the temporary Ghidra's compiler set aside.

use super::decode::{Parse, NONE};
use super::model::*;
use crate::pcode;

/// Ghidra's `FixedHandle`: where an operand's value lives for this
/// instruction, possibly behind a pointer.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Fixed {
    pub space: u16,
    pub size: u32,
    /// The space of the pointer, when the value is read through one.
    pub offset_space: Option<u16>,
    pub offset_offset: u64,
    pub offset_size: u32,
    pub temp_space: u16,
    pub temp_offset: u64,
}

/// Why an instruction has no p-code.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Failure {
    /// No constructor matches (Ghidra's `BadDataError`).
    Bad,
    /// A constructor is `unimpl`; `len` covers any delay slot (0 when the
    /// address isn't aligned), `text` is the disassembly.
    Unimpl { len: u32, text: String },
    /// Ghidra gives up on the instruction (a `LowlevelError`), such as a
    /// delay slot inside a delay slot.
    Error(String),
}

/// One decoded instruction with its operands' handles resolved.
pub(crate) struct Inst<'a> {
    pub p: Parse<'a>,
    /// Ghidra's `ConstructState` handles, by state: one per operand, in the
    /// order Ghidra's `resolve` allocates them. A subconstructor that
    /// exports nothing leaves its state holding whatever an earlier
    /// instruction decoded into the same `ParserContext` left there.
    pub states: Vec<Fixed>,
    /// Each node's operands' states.
    order: Vec<Vec<usize>>,
}

/// Ghidra's `ParserContext` has 75 construct states.
pub(crate) const STATES: usize = 75;

/// The addresses `inst_start`, `inst_next` and `inst_next2` stand for, in
/// address units.
#[derive(Clone, Copy)]
pub(crate) struct Addrs {
    pub start: u64,
    pub next: u64,
    pub next2: u64,
}

fn calc_mask(size: u32) -> u64 {
    if size >= 8 {
        u64::MAX
    } else {
        (1u64 << (8 * size)) - 1
    }
}

/// `AddrSpace::wrapOffset`
fn wrap(sla: &Sla, space: u16, off: u64) -> u64 {
    let Some(s) = sla.spaces.get(space as usize) else {
        return off;
    };
    let ws = s.wordsize.max(1) as u64;
    let highest = calc_mask(s.size as u32)
        .wrapping_mul(ws)
        .wrapping_add(ws - 1);
    if off <= highest {
        return off;
    }
    let m = highest.wrapping_add(1) as i64;
    if m == 0 {
        return off;
    }
    let mut r = (off as i64).wrapping_rem(m);
    if r < 0 {
        r += m;
    }
    r as u64
}

fn is_const(sla: &Sla, space: u16) -> bool {
    sla.spaces
        .get(space as usize)
        .is_some_and(|s| s.kind == SpaceKind::Const)
}

fn is_unique(sla: &Sla, space: u16) -> bool {
    sla.spaces
        .get(space as usize)
        .is_some_and(|s| s.kind == SpaceKind::Unique)
}

fn err<T>(m: &str) -> Result<T, Failure> {
    Err(Failure::Error(m.to_string()))
}

impl<'a> Inst<'a> {
    /// `Sleigh::resolveHandles`: every operand's handle, subconstructors
    /// first, each passing up what its template exports. `prev` holds the
    /// states as the `ParserContext` had them before.
    pub fn new(p: Parse<'a>, a: Addrs, prev: &[Fixed]) -> Result<Inst<'a>, Failure> {
        let n = p.nodes.len();
        // `allocateOperand` order: an operand's state, then its
        // subconstructor's, depth first.
        let mut order = vec![Vec::new(); n];
        let mut slot_of = vec![0usize; n];
        let mut alloc = 1usize;
        fn visit(
            p: &Parse,
            node: u32,
            order: &mut [Vec<usize>],
            slot_of: &mut [usize],
            alloc: &mut usize,
            depth: u32,
        ) {
            let Some(nd) = p.nodes.get(node as usize) else {
                return;
            };
            for st in &nd.ops {
                let k = *alloc;
                *alloc += 1;
                order[node as usize].push(k);
                if st.child != NONE && (st.child as usize) < order.len() && depth < 64 {
                    slot_of[st.child as usize] = k;
                    visit(p, st.child, order, slot_of, alloc, depth + 1);
                }
            }
        }
        visit(&p, 0, &mut order, &mut slot_of, &mut alloc, 0);
        let mut states = prev.to_vec();
        states.resize(states.len().max(STATES).max(alloc), Fixed::default());
        let mut inst = Inst { p, states, order };
        let sla = inst.p.sla;
        let cur = sla.default_space;
        for node in (0..n).rev() {
            let ct = &sla.ctors[inst.p.nodes[node].ctor as usize];
            for (i, op) in ct.ops.iter().enumerate() {
                let st = &inst.p.nodes[node].ops[i];
                let konst = |v: u64| Fixed {
                    space: 0,
                    offset_offset: v,
                    ..Fixed::default()
                };
                let eval = |e: u32| -> Result<u64, Failure> {
                    inst.p
                        .eval(e, node as u32, st.off, false)
                        .map(|v| v as u64)
                        .ok_or(Failure::Bad)
                };
                let var = |v: u32| -> Result<Fixed, Failure> {
                    let v = sla.vars.get(v as usize).ok_or(Failure::Bad)?;
                    Ok(Fixed {
                        space: v.space,
                        size: v.size,
                        offset_offset: v.offset,
                        ..Fixed::default()
                    })
                };
                let addr = |off: u64| Fixed {
                    space: cur,
                    size: sla.spaces.get(cur as usize).map_or(0, |s| s.size as u32),
                    offset_offset: off,
                    ..Fixed::default()
                };
                let h = match op.def {
                    // Written by the subconstructor, if it exports.
                    OpDef::Sub(_) => continue,
                    OpDef::Var(v) => var(v)?,
                    OpDef::VarList(l, e) => {
                        let ix = eval(e)? as usize;
                        match sla.lists.get(l as usize) {
                            Some(Attach::Vars(t)) => {
                                var(t.get(ix).copied().flatten().ok_or(Failure::Bad)?)?
                            }
                            _ => return Err(Failure::Bad),
                        }
                    }
                    OpDef::Values(l, e) => {
                        let ix = eval(e)? as usize;
                        match sla.lists.get(l as usize) {
                            Some(Attach::Values(t)) => {
                                konst(t.get(ix).copied().flatten().ok_or(Failure::Bad)? as u64)
                            }
                            _ => return Err(Failure::Bad),
                        }
                    }
                    OpDef::Names(_, e) | OpDef::Expr(e) => konst(eval(e)?),
                    OpDef::Epsilon => konst(0),
                    OpDef::Start => addr(a.start),
                    OpDef::End => addr(a.next),
                    OpDef::Next2 => addr(a.next2),
                };
                if let Some(&k) = inst.order[node].get(i) {
                    inst.states[k] = h;
                }
            }
            if let Some(r) = ct.tpl.as_ref().and_then(|t| t.result.as_ref()) {
                let w = Walker {
                    inst: &inst,
                    node: node as u32,
                    addrs: a,
                };
                let h = w.fix_handle(r)?;
                inst.states[slot_of[node]] = h;
            }
        }
        Ok(inst)
    }
}

/// Ghidra's `ParserWalker`: an instruction, the node being built, and the
/// addresses `inst_start` and the like stand for (another instruction's,
/// inside a crossbuild).
#[derive(Clone, Copy)]
struct Walker<'w, 'a> {
    inst: &'w Inst<'a>,
    node: u32,
    addrs: Addrs,
}

impl Walker<'_, '_> {
    fn sla(&self) -> &Sla {
        self.inst.p.sla
    }

    fn hand(&self, i: u16) -> Result<Fixed, Failure> {
        self.inst
            .order
            .get(self.node as usize)
            .and_then(|o| o.get(i as usize))
            .and_then(|&k| self.inst.states.get(k))
            .copied()
            .ok_or_else(|| Failure::Error("handle out of range".into()))
    }

    fn cur_space(&self) -> u16 {
        self.sla().default_space
    }

    /// `ConstTpl::fix`
    fn fix(&self, c: &ConstTpl) -> Result<u64, Failure> {
        Ok(match *c {
            ConstTpl::Start => self.addrs.start,
            ConstTpl::Next => self.addrs.next,
            ConstTpl::Next2 => self.addrs.next2,
            ConstTpl::CurSpaceSize => self
                .sla()
                .spaces
                .get(self.cur_space() as usize)
                .map_or(0, |s| s.size as u64),
            ConstTpl::CurSpace => self.cur_space() as u64,
            ConstTpl::Handle(i, sel, plus) => {
                let h = self.hand(i)?;
                let off = if h.offset_space.is_none() {
                    h.offset_offset
                } else {
                    h.temp_offset
                };
                match sel {
                    Sel::Space => {
                        if h.offset_space.is_none() {
                            h.space as u64
                        } else {
                            h.temp_space as u64
                        }
                    }
                    Sel::Offset => off,
                    Sel::Size => h.size as u64,
                    Sel::OffsetPlus => {
                        if !is_const(self.sla(), h.space) {
                            off.wrapping_add(plus & 0xffff)
                        } else {
                            let sh = 8 * (plus >> 16);
                            if sh >= 64 {
                                0
                            } else {
                                off >> sh
                            }
                        }
                    }
                }
            }
            ConstTpl::Relative(v) | ConstTpl::Real(v) => v,
            ConstTpl::SpaceId(s) => s as u64,
            // Only meaningful when p-code is injected; never in decoding.
            ConstTpl::FlowRef
            | ConstTpl::FlowRefSize
            | ConstTpl::FlowDest
            | ConstTpl::FlowDestSize => 0,
        })
    }

    /// `ConstTpl::fixSpace`
    fn fix_space(&self, c: &ConstTpl) -> Result<u16, Failure> {
        match *c {
            ConstTpl::CurSpace => Ok(self.cur_space()),
            ConstTpl::Handle(i, Sel::Space, _) => {
                let h = self.hand(i)?;
                Ok(if h.offset_space.is_none() {
                    h.space
                } else {
                    h.temp_space
                })
            }
            ConstTpl::SpaceId(s) => Ok(s),
            _ => err("ConstTpl is not a spaceid as expected"),
        }
    }

    /// `HandleTpl::fix`: what this node exports.
    fn fix_handle(&self, t: &HandleTpl) -> Result<Fixed, Failure> {
        let mut h = Fixed::default();
        if let ConstTpl::Real(_) = t.ptrspace {
            // `fillinSpace`
            h.space = match t.space {
                ConstTpl::CurSpace => self.cur_space(),
                ConstTpl::Handle(i, Sel::Space, _) => self.hand(i)?.space,
                ConstTpl::SpaceId(s) => s,
                _ => return err("ConstTpl is not a spaceid as expected"),
            };
            h.size = self.fix(&t.size)? as u32;
            // `fillinOffset`
            if let ConstTpl::Handle(i, _, _) = t.ptroffset {
                let o = self.hand(i)?;
                h.offset_space = o.offset_space;
                h.offset_offset = o.offset_offset;
                h.offset_size = o.offset_size;
                h.temp_space = o.temp_space;
                h.temp_offset = o.temp_offset;
            } else {
                h.offset_space = None;
                h.offset_offset = wrap(self.sla(), h.space, self.fix(&t.ptroffset)?);
            }
        } else {
            h.space = self.fix_space(&t.space)?;
            h.size = self.fix(&t.size)? as u32;
            h.offset_offset = self.fix(&t.ptroffset)?;
            let ps = self.fix_space(&t.ptrspace)?;
            if is_const(self.sla(), ps) {
                // A pointer that turned out constant: a plain location.
                h.offset_space = None;
                let ws = self.sla().space_wordsize(h.space);
                h.offset_offset = wrap(self.sla(), h.space, h.offset_offset.wrapping_mul(ws));
            } else {
                h.offset_space = Some(ps);
                h.offset_size = self.fix(&t.ptrsize)? as u32;
                h.temp_space = self.fix_space(&t.temp_space)?;
                h.temp_offset = self.fix(&t.temp_offset)?;
            }
        }
        Ok(h)
    }

    /// The node built for operand `i`, if it is a subconstructor.
    fn child(&self, i: usize) -> Option<u32> {
        let n = self.inst.p.nodes.get(self.node as usize)?;
        let c = n.ops.get(i)?.child;
        (c != NONE).then_some(c)
    }

    fn ctor(&self) -> &Ctor {
        &self.sla().ctors[self.inst.p.nodes[self.node as usize].ctor as usize]
    }
}

/// An op as Ghidra's `PcodeCacher` holds it.
#[derive(Clone, Debug)]
struct Data {
    code: u8,
    out: Option<pcode::Varnode>,
    ins: Vec<pcode::Varnode>,
}

/// Ghidra's `SleighBuilder` with its `PcodeCacher`.
struct Builder<'s, 'a> {
    sla: &'s Sla,
    ops: Vec<Data>,
    labels: Vec<u32>,
    /// (op, input, op index the branch is issued at)
    refs: Vec<(usize, usize, usize)>,
    labelbase: u32,
    labelcount: u32,
    uniqueoffset: u64,
    uniquemask: u64,
    /// Where `generatePointerAdd` keeps the effective address.
    ea: u64,
    /// Instructions after the delay slot's owner, already decoded.
    delays: &'s [Inst<'a>],
    /// Bytes from the instruction to its first delay slot.
    depth: u32,
    /// Ghidra's disassembly cache, for crossbuild.
    cache: Option<&'s mut Cache>,
    trees: &'s [super::decode::Tree],
}

const BADBEEF: u32 = 0xbad_beef;

impl<'s, 'a> Builder<'s, 'a> {
    fn vn(space: u16, offset: u64, size: u32) -> pcode::Varnode {
        pcode::Varnode {
            space,
            offset,
            size,
        }
    }

    /// `generateLocation`
    fn location(&self, w: &Walker, t: &VnTpl) -> Result<pcode::Varnode, Failure> {
        let space = w.fix_space(&t.space)?;
        let size = w.fix(&t.size)? as u32;
        let off = w.fix(&t.offset)?;
        let offset = if is_const(self.sla, space) {
            off & calc_mask(size)
        } else if is_unique(self.sla, space) {
            off | self.uniqueoffset
        } else {
            wrap(self.sla, space, off)
        };
        Ok(Self::vn(space, offset, size))
    }

    /// `generatePointer`: the pointer to a dynamic value, and the space it
    /// points into.
    fn pointer(&self, w: &Walker, t: &VnTpl) -> Result<(pcode::Varnode, u16), Failure> {
        let ConstTpl::Handle(i, _, _) = t.offset else {
            return err("pointer without a handle");
        };
        let h = w.hand(i)?;
        let space = h.offset_space.unwrap_or(0);
        let off = if is_const(self.sla, space) {
            h.offset_offset & calc_mask(h.offset_size)
        } else if is_unique(self.sla, space) {
            h.offset_offset | self.uniqueoffset
        } else {
            wrap(self.sla, space, h.offset_offset)
        };
        Ok((Self::vn(space, off, h.offset_size), h.space))
    }

    fn is_dynamic(w: &Walker, t: &VnTpl) -> Result<bool, Failure> {
        match t.offset {
            ConstTpl::Handle(i, _, _) => Ok(w.hand(i)?.offset_space.is_some()),
            _ => Ok(false),
        }
    }

    /// `generatePointerAdd`: the LOAD or STORE at `at` adds the truncation
    /// amount to its pointer first.
    fn pointer_add(&mut self, at: usize, t: &VnTpl) {
        let plus = t.offset.real() & 0xffff;
        if plus == 0 {
            return;
        }
        let ptr = self.ops[at].ins[1];
        let tmp = Self::vn(self.sla_unique(), self.ea, ptr.size);
        let mut access = self.ops[at].clone();
        access.ins[1] = tmp;
        self.ops[at] = Data {
            code: opc::INT_ADD,
            out: Some(tmp),
            ins: vec![ptr, Self::vn(0, plus, ptr.size)],
        };
        self.ops.push(access);
    }

    fn sla_unique(&self) -> u16 {
        self.sla
            .spaces
            .iter()
            .position(|s| s.kind == SpaceKind::Unique)
            .unwrap_or(2) as u16
    }

    /// `SleighBuilder::dump`
    fn dump(&mut self, w: &Walker, o: &OpTpl) -> Result<(), Failure> {
        let mut ins = Vec::with_capacity(o.ins.len());
        for t in &o.ins {
            if Self::is_dynamic(w, t)? {
                let tmp = self.location(w, t)?;
                let (ptr, space) = self.pointer(w, t)?;
                self.ops.push(Data {
                    code: opc::LOAD,
                    out: Some(tmp),
                    ins: vec![Self::vn(0, space as u64, 8), ptr],
                });
                if let ConstTpl::Handle(_, Sel::OffsetPlus, _) = t.offset {
                    let at = self.ops.len() - 1;
                    self.pointer_add(at, t);
                }
                ins.push(tmp);
            } else {
                ins.push(self.location(w, t)?);
            }
        }
        if o.ins.first().is_some_and(|t| t.is_relative()) {
            ins[0].offset = ins[0].offset.wrapping_add(self.labelbase as u64);
            self.refs.push((self.ops.len(), 0, self.ops.len()));
        }
        let mut out = None;
        let mut store = None;
        if let Some(t) = &o.out {
            let v = self.location(w, t)?;
            if Self::is_dynamic(w, t)? {
                let (ptr, space) = self.pointer(w, t)?;
                store = Some(Data {
                    code: opc::STORE,
                    out: None,
                    ins: vec![Self::vn(0, space as u64, 8), ptr, v],
                });
            }
            out = Some(v);
        }
        self.ops.push(Data {
            code: o.code,
            out,
            ins,
        });
        if let Some(s) = store {
            self.ops.push(s);
            if let Some(t) = &o.out {
                if let ConstTpl::Handle(_, Sel::OffsetPlus, _) = t.offset {
                    let at = self.ops.len() - 1;
                    self.pointer_add(at, t);
                }
            }
        }
        Ok(())
    }

    /// `PcodeBuilder::build`
    fn build(&mut self, w: &Walker, t: Option<&Tpl>, secnum: i32) -> Result<(), Failure> {
        let Some(t) = t else {
            return Err(Failure::Unimpl {
                len: 0,
                text: String::new(),
            });
        };
        let old = self.labelbase;
        self.labelbase = self.labelcount;
        self.labelcount += t.labels;
        for o in &t.ops {
            match o.code {
                opc::BUILD => self.append_build(w, o, secnum)?,
                opc::DELAY_SLOT => self.delay_slot(w)?,
                opc::LABELBUILD => {
                    let id = (o.ins[0].offset.real() as u32).wrapping_add(self.labelbase) as usize;
                    if self.labels.len() <= id {
                        self.labels.resize(id + 1, BADBEEF);
                    }
                    self.labels[id] = self.ops.len() as u32;
                }
                opc::CROSSBUILD => self.cross_build(w, o, secnum)?,
                _ => self.dump(w, o)?,
            }
        }
        self.labelbase = old;
        Ok(())
    }

    /// `appendBuild`
    fn append_build(&mut self, w: &Walker, o: &OpTpl, secnum: i32) -> Result<(), Failure> {
        let i = o.ins[0].offset.real() as usize;
        if !matches!(w.ctor().ops.get(i).map(|x| &x.def), Some(OpDef::Sub(_))) {
            return Ok(());
        }
        let Some(child) = w.child(i) else {
            return Ok(());
        };
        let cw = Walker { node: child, ..*w };
        let ct = cw.ctor();
        if secnum >= 0 {
            match ct.named.iter().find(|n| n.0 as i32 == secnum) {
                Some((_, t)) => self.build(&cw, Some(t), secnum),
                None => self.build_empty(&cw, secnum),
            }
        } else {
            self.build(&cw, ct.tpl.as_ref(), -1)
        }
    }

    /// `buildEmpty`: a named section a constructor lacks still builds its
    /// subconstructors' sections.
    fn build_empty(&mut self, w: &Walker, secnum: i32) -> Result<(), Failure> {
        for i in 0..w.ctor().ops.len() {
            if !matches!(w.ctor().ops[i].def, OpDef::Sub(_)) {
                continue;
            }
            let Some(child) = w.child(i) else { continue };
            let cw = Walker { node: child, ..*w };
            match cw.ctor().named.iter().find(|n| n.0 as i32 == secnum) {
                Some((_, t)) => self.build(&cw, Some(t), secnum)?,
                None => self.build_empty(&cw, secnum)?,
            }
        }
        Ok(())
    }

    /// `SleighBuilder::delaySlot`: the following instructions' p-code.
    fn delay_slot(&mut self, w: &Walker) -> Result<(), Failure> {
        if self.depth > 0 {
            return err("Could not obtain cached delay slot instruction");
        }
        let old = self.uniqueoffset;
        let delays = self.delays;
        self.depth += 1;
        let _ = w;
        for d in delays {
            self.uniqueoffset = (d.p.unit() & self.uniquemask) << 8;
            let dw = Walker {
                inst: d,
                node: 0,
                addrs: Addrs {
                    start: d.p.unit(),
                    next: d.p.next_unit(),
                    next2: d.p.next2_unit(),
                },
            };
            let t = dw.ctor().tpl.as_ref();
            self.build(&dw, t, -1)?;
        }
        self.depth -= 1;
        self.uniqueoffset = old;
        Ok(())
    }

    /// `appendCrossBuild`: a named section of the instruction at another
    /// address, which must still be in the disassembly cache, translated.
    fn cross_build(&mut self, w: &Walker, o: &OpTpl, secnum: i32) -> Result<(), Failure> {
        if secnum >= 0 {
            return err("CROSSBUILD directive within a named section");
        }
        let sec = o.ins[1].offset.real() as i32;
        let space = w.fix_space(&o.ins[0].space)?;
        let unit = wrap(self.sla, space, w.fix(&o.ins[0].offset)?);
        let Some(cache) = self.cache.as_deref_mut() else {
            return err("Could not obtain cached crossbuild instruction");
        };
        let e = cache.get(unit);
        if cache.entries[e].state != PCODE {
            return err("Could not obtain cached crossbuild instruction");
        }
        let (ctx, bytes) = (cache.entries[e].ctx, cache.entries[e].bytes.clone());
        let prev = cache.entries[e].states.clone();
        let word = self.sla.space_wordsize(self.sla.default_space);
        let mut p = Parse::new(self.sla, self.trees, &bytes, unit * word, ctx);
        p.run().ok_or(Failure::Bad)?;
        let a = Addrs {
            start: p.unit(),
            next: p.next_unit(),
            next2: p.next2_unit(),
        };
        let target = Inst::new(p, a, &prev)?;
        let old = self.uniqueoffset;
        self.uniqueoffset = (unit & self.uniquemask) << 8;
        let tw = Walker {
            inst: &target,
            node: 0,
            addrs: w.addrs,
        };
        let ct = tw.ctor();
        let r = match ct.named.iter().find(|n| n.0 as i32 == sec) {
            Some((_, t)) => self.build(&tw, Some(t), sec),
            None => self.build_empty(&tw, sec),
        };
        self.uniqueoffset = old;
        r
    }

    /// `PcodeCacher::resolveRelatives`
    fn resolve(&mut self) -> Result<(), Failure> {
        for &(op, input, calling) in &self.refs {
            let v = &mut self.ops[op].ins[input];
            let id = v.offset as usize;
            match self.labels.get(id) {
                Some(&l) if l != BADBEEF => {
                    v.offset = (l as u64).wrapping_sub(calling as u64) & calc_mask(v.size);
                }
                _ => return err("Reference to non-existant sleigh label"),
            }
        }
        Ok(())
    }
}

/// Build an instruction's p-code: `inst` itself and the instructions in
/// its delay slot (already decoded, in order). `next` is the address after
/// them all, in address units, which is what `inst_next` means here.
pub(crate) fn build(
    inst: &Inst,
    delays: &[Inst],
    next: u64,
    trees: &[super::decode::Tree],
    cache: Option<&mut Cache>,
) -> Result<Vec<pcode::Op>, Failure> {
    let sla = inst.p.sla;
    let mask = sla.unique_mask as u64;
    let mut b = Builder {
        sla,
        ops: Vec::new(),
        labels: Vec::new(),
        refs: Vec::new(),
        labelbase: 0,
        labelcount: 0,
        uniqueoffset: (inst.p.unit() & mask) << 8,
        uniquemask: mask,
        ea: 0x100 + sla.unique_base,
        delays,
        depth: 0,
        cache,
        trees,
    };
    let w = Walker {
        inst,
        node: 0,
        addrs: Addrs {
            start: inst.p.unit(),
            next,
            next2: inst.p.next2_unit(),
        },
    };
    let t = w.ctor().tpl.as_ref();
    b.build(&w, t, -1)?;
    b.resolve()?;
    let mut out = Vec::with_capacity(b.ops.len());
    for d in b.ops {
        let code = pcode::Opcode::from_number(d.code)
            .ok_or_else(|| Failure::Error(format!("opcode {} in p-code", d.code)))?;
        out.push(pcode::Op {
            code,
            out: d.out,
            ins: d.ins,
        });
    }
    Ok(out)
}

const DISASSEMBLY: u8 = 1;
const PCODE: u8 = 2;

/// One instruction Ghidra's `DisassemblyCache` remembers: what it was
/// decoded from, and how far (disassembly, or handles resolved for p-code).
#[derive(Clone, Debug)]
pub(crate) struct Entry {
    unit: u64,
    state: u8,
    ctx: super::Ctx,
    bytes: Vec<u8>,
    /// The `ParserContext`'s construct states, kept from instruction to
    /// instruction as Ghidra keeps them.
    states: Vec<Fixed>,
}

/// Ghidra's `DisassemblyCache`: a few decoded instructions, found through
/// a small hash of their addresses. Crossbuild reaches back into it, so
/// which instructions are still there decides what Ghidra can translate.
#[derive(Clone, Debug)]
pub struct Cache {
    entries: Vec<Entry>,
    hash: Vec<usize>,
    next: usize,
    mask: u64,
}

impl Cache {
    /// Sized as `Sleigh::initialize` sizes it.
    pub(crate) fn new(sla: &Sla) -> Cache {
        let (n, window) = if sla.max_delay > 1 || sla.unique_mask != 0 {
            (8, 256)
        } else {
            (2, 32)
        };
        Cache {
            entries: vec![
                Entry {
                    unit: u64::MAX,
                    state: 0,
                    ctx: super::Ctx::default(),
                    bytes: Vec::new(),
                    states: Vec::new(),
                };
                n
            ],
            hash: vec![0; window],
            next: 0,
            mask: window as u64 - 1,
        }
    }

    /// `getParserContext`: the entry for `unit`, reusing the oldest one
    /// (and forgetting what it held) when the address isn't there.
    fn get(&mut self, unit: u64) -> usize {
        let h = ((unit as i32 as i64 as u64) & self.mask) as usize;
        let e = self.hash[h];
        if self.entries[e].unit == unit {
            return e;
        }
        let e = self.next;
        self.next = (self.next + 1) % self.entries.len();
        self.entries[e].unit = unit;
        self.entries[e].state = 0;
        self.hash[h] = e;
        e
    }
}

/// The delay slot Ghidra's `resolve` records: the last constructor to
/// finish (post order) that has one.
fn delay_of(p: &Parse) -> u32 {
    fn post(p: &Parse, node: u32, d: &mut u32, depth: u32) {
        let Some(n) = p.nodes.get(node as usize) else {
            return;
        };
        if depth < 64 {
            for st in &n.ops {
                if st.child != NONE {
                    post(p, st.child, d, depth + 1);
                }
            }
        }
        if let Some(t) = p.sla.ctors[n.ctor as usize].tpl.as_ref() {
            if t.delay > 0 {
                *d = t.delay;
            }
        }
    }
    let mut d = 0;
    post(p, 0, &mut d, 0);
    d
}

/// `ParserContext::applyCommits`: where each `globalset` lands, from the
/// handles of the operands it names.
fn commits(inst: &Inst, a: Addrs) -> Vec<super::Commit> {
    let p = &inst.p;
    let sla = p.sla;
    let ws = sla.space_wordsize(sla.default_space);
    let mut out = Vec::new();
    for &(node, at, start, end, value, flow) in p.pending() {
        let unit = match at {
            CommitAt::Operand(i) => {
                let Some(h) = inst
                    .order
                    .get(node as usize)
                    .and_then(|o| o.get(i as usize))
                    .and_then(|&k| inst.states.get(k))
                else {
                    continue;
                };
                if is_const(sla, h.space) {
                    h.offset_offset.wrapping_mul(ws)
                } else if h.space == sla.default_space {
                    h.offset_offset
                } else {
                    continue;
                }
            }
            CommitAt::Start => a.start,
            CommitAt::Next => a.next,
            CommitAt::Next2 => a.next2,
            CommitAt::Const(v) => v.wrapping_mul(ws),
        };
        out.push(super::Commit {
            addr: unit.wrapping_mul(p.word),
            start,
            end,
            value,
            flow,
        });
    }
    out
}

/// Translate the instruction at byte address `addr` (`bytes` start
/// there) as Ghidra's `Sleigh::oneInstruction` does: decode in the context
/// `ctx_at` gives, apply its `globalset`s through `commit`, decode its
/// delay slot after that, and build the p-code.
pub(crate) fn translate(
    sla: &Sla,
    trees: &[super::decode::Tree],
    bytes: &[u8],
    addr: u64,
    ctx_at: &mut dyn FnMut(u64) -> super::Ctx,
    commit: &mut dyn FnMut(&super::Commit),
    mut cache: Option<&mut Cache>,
) -> Result<pcode::Insn, Failure> {
    let word = sla.space_wordsize(sla.default_space);
    if addr % word != 0 {
        return Err(Failure::Bad);
    }
    // Ghidra reads 16 bytes for an instruction.
    let window = |b: &[u8]| b[..b.len().min(16)].to_vec();
    // `obtainContext(addr, disassembly)`: a cached decoding is reused, in
    // the context it was decoded in.
    let mut ctx = ctx_at(addr);
    let mut own = window(bytes);
    if let Some(c) = cache.as_deref_mut() {
        let e = c.get(addr / word);
        if c.entries[e].state >= DISASSEMBLY {
            ctx = c.entries[e].ctx;
            own = c.entries[e].bytes.clone();
        }
    }
    let mut p = Parse::new(sla, trees, &own, addr, ctx);
    p.raw = true;
    p.run().ok_or(Failure::Bad)?;
    let mut prev = Vec::new();
    if let Some(c) = cache.as_deref_mut() {
        let e = c.get(addr / word);
        let x = &mut c.entries[e];
        x.state = DISASSEMBLY;
        x.ctx = ctx;
        x.bytes = own.clone();
        prev = x.states.clone();
    }
    let text = p.insn().to_string();
    let align = (sla.alignment as u64).max(1);
    if align > 1 && p.unit() % align != 0 {
        return Err(Failure::Unimpl { len: 0, text });
    }
    let len = p.len as u64;
    let a = Addrs {
        start: p.unit(),
        next: p.next_unit(),
        next2: p.next2_unit(),
    };
    let main = Inst::new(p, a, &prev)?;
    if let Some(c) = cache.as_deref_mut() {
        let e = c.get(addr / word);
        c.entries[e].state = PCODE;
        c.entries[e].states = main.states.clone();
    }
    for c in commits(&main, a) {
        commit(&c);
    }
    let delay = delay_of(&main.p) as u64;
    let mut fall = len;
    let mut delays = Vec::new();
    let mut slot_bytes = Vec::new();
    if delay > 0 {
        let mut count = 0;
        loop {
            let at = addr.wrapping_add(fall);
            let rest = bytes.get(fall as usize..).unwrap_or(&[]);
            let mut dctx = ctx_at(at);
            let mut b = window(rest);
            let mut dprev = Vec::new();
            if let Some(c) = cache.as_deref_mut() {
                let e = c.get(at / word);
                if c.entries[e].state >= DISASSEMBLY {
                    dctx = c.entries[e].ctx;
                    b = c.entries[e].bytes.clone();
                }
                dprev = c.entries[e].states.clone();
            }
            let mut dp = Parse::new(sla, trees, &b, at, dctx);
            dp.run().ok_or(Failure::Bad)?;
            let dl = dp.len as u64;
            let da = Addrs {
                start: dp.unit(),
                next: dp.next_unit(),
                next2: dp.next2_unit(),
            };
            // Its handles resolved and its context committed before the
            // next slot is decoded, as `oneInstruction` goes.
            let d = Inst::new(dp, da, &dprev)?;
            for c in commits(&d, da) {
                commit(&c);
            }
            let after = d.states.clone();
            if let Some(c) = cache.as_deref_mut() {
                let e = c.get(at / word);
                let x = &mut c.entries[e];
                x.unit = at / word;
                x.state = PCODE;
                x.ctx = dctx;
                x.bytes = b.clone();
                x.states = after.clone();
            }
            slot_bytes.push((at, dctx, b, after));
            fall += dl;
            count += dl;
            if count >= delay {
                break;
            }
        }
    }
    for (at, dctx, b, after) in &slot_bytes {
        let mut dp = Parse::new(sla, trees, b, *at, *dctx);
        dp.run().ok_or(Failure::Bad)?;
        let da = Addrs {
            start: dp.unit(),
            next: dp.next_unit(),
            next2: dp.next2_unit(),
        };
        delays.push(Inst::new(dp, da, after)?);
    }
    let next = addr.wrapping_add(fall) / word;
    let ops = match build(&main, &delays, next, trees, cache) {
        Ok(o) => o,
        Err(Failure::Unimpl { .. }) => {
            return Err(Failure::Unimpl {
                len: fall as u32,
                text,
            })
        }
        Err(e) => return Err(e),
    };
    Ok(pcode::Insn {
        addr,
        len: fall as u32,
        text,
        ops,
    })
}
