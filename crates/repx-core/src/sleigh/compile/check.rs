//! After parsing, before patterns: Ghidra's consistency checks, which also
//! change the templates. Extensions and truncations that change nothing
//! become copies, truncated operands get their byte offset for the byte
//! order, temporaries written once and read once by a copy are folded
//! away, and with crossbuild, temporaries are spread apart so instructions
//! of one packet don't share them.
//!
//! Ported from Ghidra 12.0.3's slgh_compile.cc (`ConsistencyChecker`,
//! `checkUniqueAllocation`) and semantics.cc (`adjustTruncation`)
//! (Apache-2.0); see third_party/ghidra/NOTICE.

use super::m::{self, opc, ConstTpl as C, OpTpl, Sel, Tpl, VnTpl};
use super::sem::{is_const_space, is_unique_space};
use super::Compiler;
use std::collections::{BTreeMap, HashMap};

/// Ghidra's `OptimizeRecord`.
#[derive(Clone, Copy, Debug)]
struct Rec {
    offset: u64,
    size: i64,
    writeop: i64,
    readop: i64,
    inslot: i64,
    writecount: i64,
    readcount: i64,
    writesection: i64,
    readsection: i64,
    opttype: i64,
}

impl Rec {
    fn new(offset: u64, size: i64) -> Rec {
        Rec {
            offset,
            size,
            writeop: -1,
            readop: -1,
            inslot: -1,
            writecount: 0,
            readcount: 0,
            writesection: -2,
            readsection: -2,
            opttype: -1,
        }
    }
    fn update_read(&mut self, i: i64, inslot: i64, sec: i64) {
        self.readop = i;
        self.readcount += 1;
        self.inslot = inslot;
        self.readsection = sec;
    }
    fn update_write(&mut self, i: i64, sec: i64) {
        self.writeop = i;
        self.writecount += 1;
        self.writesection = sec;
    }
    fn update_export(&mut self) {
        self.writeop = 0;
        self.readop = 0;
        self.writecount = 2;
        self.readcount = 2;
        self.readsection = -2;
        self.writesection = -2;
    }
    fn update_combine(&mut self, that: &Rec) {
        if that.writecount != 0 {
            self.writeop = that.writeop;
            self.writesection = that.writesection;
        }
        if that.readcount != 0 {
            self.readop = that.readop;
            self.inslot = that.inslot;
            self.readsection = that.readsection;
        }
        self.writecount += that.writecount;
        self.readcount += that.readcount;
    }
}

/// Ghidra's `UniqueState`: records keyed by offset, never overlapping.
#[derive(Default)]
struct State {
    recs: BTreeMap<u64, Rec>,
}

impl State {
    fn end_of(r: &Rec) -> u64 {
        r.offset.wrapping_add(r.size as u64)
    }

    /// The keys of the records covering `[offset, offset+size)`, making
    /// records for the gaps.
    fn definitions(&mut self, offset: u64, size: i64) -> Vec<u64> {
        let size = if size == 0 { 1 } else { size };
        let mut out = Vec::new();
        let mut cursor = offset;
        if let Some((&k, r)) = self.recs.range(..offset).next_back() {
            if State::end_of(r) > offset {
                cursor = State::end_of(r);
                out.push(k);
            }
        }
        let end = offset.wrapping_add(size as u64);
        let keys: Vec<u64> = self.recs.range(offset..end).map(|(k, _)| *k).collect();
        for k in keys {
            if k > cursor {
                self.recs
                    .insert(cursor, Rec::new(cursor, (k - cursor) as i64));
                out.push(cursor);
            }
            out.push(k);
            cursor = State::end_of(&self.recs[&k]);
        }
        if end > cursor {
            self.recs
                .insert(cursor, Rec::new(cursor, (end - cursor) as i64));
            out.push(cursor);
        }
        out
    }

    fn set(&mut self, offset: u64, size: i64, rec: Rec) {
        let keys = self.definitions(offset, size);
        let mut records: Vec<Rec> = keys.iter().map(|k| self.recs[k]).collect();
        records.push(rec);
        let mut min = u64::MAX;
        let mut max = u64::MAX;
        for r in &records {
            if min == u64::MAX || r.offset < min {
                min = r.offset;
            }
            if max == u64::MAX || State::end_of(r) > max {
                max = State::end_of(r);
            }
        }
        let mut c = Rec::new(min, max.wrapping_sub(min) as i64);
        for r in &records {
            c.update_combine(r);
        }
        let gone: Vec<u64> = self
            .recs
            .range(c.offset..c.offset.wrapping_add(c.size as u64))
            .map(|(k, _)| *k)
            .collect();
        for k in gone {
            self.recs.remove(&k);
        }
        // `pair<uint4,...>`: Ghidra keys this insert by 32 bits.
        self.recs.entry(c.offset & 0xffff_ffff).or_insert(c);
    }

    fn examine(&mut self, vn: Option<&VnTpl>, i: i64, inslot: i64, sec: i64) {
        let Some(vn) = vn else { return };
        if !is_unique_space(&vn.space) {
            return;
        }
        let C::Real(offset) = vn.offset else { return };
        let size = vn.size.real() as i64;
        if inslot >= 0 {
            for k in self.definitions(offset, size) {
                if let Some(r) = self.recs.get_mut(&k) {
                    r.update_read(i, inslot, sec);
                }
            }
        } else {
            let mut r = Rec::new(offset, size);
            r.update_write(i, sec);
            self.set(offset, size, r);
        }
    }
}

/// Ghidra's `possibleIntersection`.
fn possible_intersection(a: &VnTpl, b: &VnTpl) -> bool {
    if is_const_space(&a.space) || is_const_space(&b.space) {
        return false;
    }
    if is_unique_space(&a.space) != is_unique_space(&b.space) {
        return false;
    }
    let (C::SpaceId(sa), C::SpaceId(sb)) = (a.space, b.space) else {
        return true;
    };
    if sa != sb {
        return false;
    }
    let (C::Real(off2), C::Real(sz2), C::Real(off1), C::Real(sz1)) =
        (b.offset, b.size, a.offset, a.size)
    else {
        return true;
    };
    if off2.wrapping_add(sz2).wrapping_sub(1) < off1 {
        return false;
    }
    if off2 > off1.wrapping_add(sz1).wrapping_sub(1) {
        return false;
    }
    true
}

/// Ghidra's `readWriteInterference`.
fn interferes(vn: &VnTpl, o: &OpTpl, checkread: bool) -> bool {
    use opc::*;
    match o.code {
        BUILD | CROSSBUILD | DELAY_SLOT | MACROBUILD | LOAD | STORE | BRANCH | CBRANCH
        | BRANCHIND | CALL | CALLIND | CALLOTHER | RETURN | LABELBUILD => return true,
        _ => {}
    }
    if checkread && o.ins.iter().any(|i| possible_intersection(vn, i)) {
        return true;
    }
    o.out.as_ref().is_some_and(|w| possible_intersection(vn, w))
}

fn section_mut(c: &mut super::CtorB, sec: i64) -> Option<&mut Tpl> {
    if sec < 0 {
        c.tpl.as_mut()
    } else {
        c.named
            .iter_mut()
            .find(|n| n.0 as i64 == sec)
            .map(|n| &mut n.1)
    }
}

fn section(c: &super::CtorB, sec: i64) -> Option<&Tpl> {
    if sec < 0 {
        c.tpl.as_ref()
    } else {
        c.named.iter().find(|n| n.0 as i64 == sec).map(|n| &n.1)
    }
}

impl Compiler {
    /// Ghidra's `checkConsistency` and `checkUniqueAllocation`.
    pub fn check_consistency(&mut self) -> Result<(), String> {
        let root = self.root.unwrap_or(0);
        let post = self.post_order(root);
        // `testSizeRestrictions`
        let mut sizes: HashMap<u16, i64> = HashMap::new();
        for &t in &post {
            self.check_subtable(t, &mut sizes)?;
        }
        // `testTruncations`
        let big = self.big_endian;
        for &t in &post {
            for ci in self.tables[t as usize].ctors.clone() {
                let ops = &self.ctors[ci as usize].ops;
                let osz: Vec<i64> = (0..ops.len() as u16)
                    .map(|i| self.operand_size(ops, i, &sizes))
                    .collect();
                let size_of = |i: u16| osz.get(i as usize).copied().unwrap_or(0);
                let c = &mut self.ctors[ci as usize];
                let mut secs: Vec<&mut Tpl> = c.tpl.iter_mut().collect();
                secs.extend(c.named.iter_mut().map(|n| &mut n.1));
                for tpl in secs {
                    for o in tpl.ops.iter_mut() {
                        if let Some(v) = o.out.as_mut() {
                            truncation(v, &size_of, big)?;
                        }
                        for v in o.ins.iter_mut() {
                            truncation(v, &size_of, big)?;
                        }
                    }
                }
            }
        }
        // `optimizeAll`
        for &t in &post {
            for ci in self.tables[t as usize].ctors.clone() {
                optimize(&mut self.ctors[ci as usize]);
            }
        }
        // `checkUniqueAllocation`
        if self.unique_mask != 0 {
            self.unique_mask = 0xff;
            self.unique_base = (self.unique_base + (1 << 8)) << 8;
            for c in self.ctors.iter_mut() {
                for tpl in c.tpl.iter_mut().chain(c.named.iter_mut().map(|n| &mut n.1)) {
                    shift_construct(tpl);
                }
            }
        }
        Ok(())
    }

    /// Ghidra's `setPostOrder`: tables a table uses come before it.
    fn post_order(&self, root: u16) -> Vec<u16> {
        let mut out = Vec::new();
        let mut seen = vec![false; self.tables.len()];
        seen[root as usize] = true;
        // (table, constructor index, operand index)
        let mut path: Vec<(u16, usize, usize)> = vec![(root, 0, 0)];
        while let Some(&(cur, ct, oper)) = path.last() {
            let ctors = &self.tables[cur as usize].ctors;
            if ct >= ctors.len() {
                path.pop();
                out.push(cur);
                continue;
            }
            let c = &self.ctors[ctors[ct] as usize];
            if oper >= c.ops.len() {
                let l = path.last_mut().unwrap();
                l.1 = ct + 1;
                l.2 = 0;
                continue;
            }
            path.last_mut().unwrap().2 = oper + 1;
            if let Some(m::OpDef::Sub(t)) = c.ops[oper].def {
                if !seen[t as usize] {
                    seen[t as usize] = true;
                    path.push((t, 0, 0));
                }
            }
        }
        out
    }

    /// `OperandSymbol::getSize`, with subtables' export sizes.
    fn operand_size(&self, ops: &[super::OpB], i: u16, sizes: &HashMap<u16, i64>) -> i64 {
        match ops.get(i as usize).and_then(|o| o.def.as_ref()) {
            Some(m::OpDef::Var(v)) => self.vars[*v as usize].size as i64,
            Some(m::OpDef::VarList(l, _)) => match &self.lists[*l as usize] {
                m::Attach::Vars(v) => v
                    .iter()
                    .flatten()
                    .next()
                    .map_or(0, |v| self.vars[*v as usize].size as i64),
                _ => 0,
            },
            Some(m::OpDef::Sub(t)) => *sizes.get(t).unwrap_or(&-1),
            _ => 0,
        }
    }

    /// `checkSubtable`: turn needless extensions and truncations into
    /// copies, and record the table's export size.
    fn check_subtable(&mut self, t: u16, sizes: &mut HashMap<u16, i64>) -> Result<(), String> {
        let mut tablesize = -1i64;
        let mut seen = false;
        for ci in self.tables[t as usize].ctors.clone() {
            let ops = self.ctors[ci as usize].ops.clone();
            let size_of = |c: &C| -> i64 {
                match *c {
                    C::Real(v) => v as i64,
                    C::Handle(i, _, _) => self.operand_size(&ops, i, sizes),
                    _ => -1,
                }
            };
            let mut changes: Vec<(i64, usize, bool)> = Vec::new();
            let c = &self.ctors[ci as usize];
            let mut secs: Vec<(i64, &Tpl)> = c.tpl.iter().map(|t| (-1, t)).collect();
            secs.extend(c.named.iter().map(|n| (n.0 as i64, &n.1)));
            for (sec, tpl) in secs {
                for (k, o) in tpl.ops.iter().enumerate() {
                    match o.code {
                        opc::INT_ZEXT | opc::INT_SEXT => {
                            let out = size_of(&o.out.unwrap().size);
                            let in0 = size_of(&o.ins[0].size);
                            if out > 0 && in0 > 0 && out == in0 {
                                changes.push((sec, k, false));
                            }
                        }
                        opc::SUBPIECE => {
                            let out = size_of(&o.out.unwrap().size);
                            let in0 = size_of(&o.ins[0].size);
                            let in1 = o.ins[1].offset.real();
                            if out > 0 && in0 > 0 && out == in0 && in1 == 0 {
                                changes.push((sec, k, true));
                            }
                        }
                        _ => {}
                    }
                }
            }
            let export = c
                .tpl
                .as_ref()
                .and_then(|t| t.result)
                .map(|r| size_of(&r.size));
            let c = &mut self.ctors[ci as usize];
            for (sec, k, trunc) in changes {
                if let Some(tpl) = section_mut(c, sec) {
                    let o = &mut tpl.ops[k];
                    o.code = opc::COPY;
                    if trunc {
                        o.ins.remove(1);
                    }
                }
            }
            if c.tpl.is_none() {
                continue;
            }
            if let Some(ex) = export {
                seen = true;
                if tablesize == -1 {
                    tablesize = ex;
                }
            }
        }
        sizes.insert(t, if seen { tablesize } else { -1 });
        Ok(())
    }
}

/// `checkVarnodeTruncation` with `adjustTruncation`.
fn truncation(v: &mut VnTpl, size_of: &dyn Fn(u16) -> i64, big: bool) -> Result<(), String> {
    let C::Handle(i, Sel::OffsetPlus, plus) = v.offset else {
        return Ok(());
    };
    let sz = size_of(i);
    if sz <= 0 {
        return Err("Could not recover size".into());
    }
    let C::Real(numbytes) = v.size else {
        return Err("Bad truncation expression".into());
    };
    let byteoffset = plus as i64;
    if numbytes as i64 + byteoffset > sz {
        return Err("Truncation operator out of bounds".into());
    }
    let mut val = (byteoffset as u64) << 16;
    if big {
        val |= (sz - (numbytes as i64 + byteoffset)) as u64;
    } else {
        val |= byteoffset as u64;
    }
    v.offset = C::Handle(i, Sel::OffsetPlus, val);
    Ok(())
}

/// Ghidra's `ConsistencyChecker::optimize` for one constructor.
fn optimize(c: &mut super::CtorB) {
    let mut secs: Vec<i64> = Vec::new();
    if c.tpl.is_some() {
        secs.push(-1);
    }
    let mut named: Vec<i64> = c.named.iter().map(|n| n.0 as i64).collect();
    named.sort();
    secs.extend(named);
    loop {
        let mut st = State::default();
        for &sec in &secs {
            let Some(tpl) = section(c, sec) else { continue };
            // `optimizeGather1`
            for (i, o) in tpl.ops.iter().enumerate() {
                for (j, v) in o.ins.iter().enumerate() {
                    st.examine(Some(v), i as i64, j as i64, sec);
                }
                st.examine(o.out.as_ref(), i as i64, -1, sec);
            }
            // `optimizeGather2`
            if let Some(h) = tpl.result {
                if is_unique_space(&h.ptrspace) {
                    if let C::Real(off) = h.ptroffset {
                        for k in st.definitions(off, h.ptrsize.real() as i64) {
                            if let Some(r) = st.recs.get_mut(&k) {
                                r.update_export();
                            }
                        }
                    }
                }
                if is_unique_space(&h.space) {
                    if let (C::Real(_), C::Real(off)) = (h.ptrspace, h.ptroffset) {
                        for k in st.definitions(off, h.ptrsize.real() as i64) {
                            if let Some(r) = st.recs.get_mut(&k) {
                                r.update_export();
                            }
                        }
                    }
                }
            }
        }
        let Some(rec) = find_rule(c, &st) else { break };
        apply(c, &rec);
    }
}

/// Ghidra's `findValidRule`.
fn find_rule(c: &super::CtorB, st: &State) -> Option<Rec> {
    for cur in st.recs.values() {
        if !(cur.writecount == 1 && cur.readcount == 1 && cur.readsection == cur.writesection) {
            continue;
        }
        let tpl = section(c, cur.readsection)?;
        let ops = &tpl.ops;
        let (Some(w), Some(r)) = (ops.get(cur.writeop as usize), ops.get(cur.readop as usize))
        else {
            continue;
        };
        if cur.writeop >= cur.readop {
            continue;
        }
        let (Some(wv), Some(rv)) = (w.out.as_ref(), r.ins.get(cur.inslot as usize)) else {
            continue;
        };
        if !wv.same(rv) {
            continue;
        }
        if r.code == opc::COPY {
            let vn = r.out.unwrap();
            let clear =
                ((cur.writeop + 1)..cur.readop).all(|i| !interferes(&vn, &ops[i as usize], true));
            if clear {
                let mut x = *cur;
                x.opttype = 0;
                return Some(x);
            }
        }
        if w.code == opc::COPY {
            let vn = w.ins[0];
            let clear =
                ((cur.writeop + 1)..cur.readop).all(|i| !interferes(&vn, &ops[i as usize], false));
            if clear {
                let mut x = *cur;
                x.opttype = 1;
                return Some(x);
            }
        }
    }
    None
}

/// Ghidra's `applyOptimization`.
fn apply(c: &mut super::CtorB, rec: &Rec) {
    let Some(t) = section_mut(c, rec.readsection) else {
        return;
    };
    let del = if rec.opttype == 0 {
        let out = t.ops[rec.readop as usize].out;
        t.ops[rec.writeop as usize].out = out;
        rec.readop
    } else {
        let vin = t.ops[rec.writeop as usize].ins[0];
        t.ops[rec.readop as usize].ins[rec.inslot as usize] = vin;
        rec.writeop
    };
    t.ops.remove(del as usize);
}

/// `insertCrossBuildRegion`: 8 free bits above the low byte.
fn cross_region(a: u64) -> u64 {
    ((a >> 8) << 16) | (a & 0xff)
}

/// `shiftUniqueConstruct`
fn shift_construct(t: &mut Tpl) {
    if let Some(h) = t.result.as_mut() {
        // Ghidra tests two cases with the same outcome: a unique export,
        // or a pointer held in a temporary.
        let unique_value = is_unique_space(&h.space)
            && matches!(h.ptrspace, C::Real(_))
            && matches!(h.ptroffset, C::Real(_));
        let unique_ptr = is_unique_space(&h.ptrspace) && matches!(h.ptroffset, C::Real(_));
        if unique_value || unique_ptr {
            h.ptroffset = C::Real(cross_region(h.ptroffset.real()));
        }
        if is_unique_space(&h.temp_space) && matches!(h.temp_offset, C::Real(_)) {
            h.temp_offset = C::Real(cross_region(h.temp_offset.real()));
        }
    }
    let shift = |v: &mut VnTpl| {
        if is_unique_space(&v.space) {
            if let C::Real(o) = v.offset {
                v.offset = C::Real(cross_region(o));
            }
        }
    };
    for o in t.ops.iter_mut() {
        if let Some(v) = o.out.as_mut() {
            shift(v);
        }
        o.ins.iter_mut().for_each(shift);
    }
}
