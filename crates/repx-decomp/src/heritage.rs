// Ported from Ghidra 12.0.3's heritage.hh and heritage.cc (Apache-2.0);
// see third_party/ghidra/NOTICE.
//! Heritage: building SSA form. Free reads of each storage location are
//! linked to the writes that reach them, with MULTIEQUAL ops placed on the
//! dominance frontier and INDIRECT ops where calls and stores may change a
//! location. Locations are refined into pieces when they are accessed at
//! different sizes, exactly as Ghidra splits them.
//!
//! Not yet ported: load guards (`LoadGuard`, `analyzeNewLoadGuards`),
//! indexed stack pointers, join-space splitting and `PreferSplitManager`.

use crate::address::*;
use crate::arch::Architecture;
use crate::fspec::{contain, effect, OFFSET_UNKNOWN};
use crate::funcdata::{Funcdata, Result};
use crate::ir::*;
use repx_core::pcode::Opcode;
use std::collections::BTreeMap;

const BOUNDARY_NODE: u32 = 1;
const MARK_NODE: u32 = 2;
const MERGED_NODE: u32 = 4;

/// Flags of a range to heritage (`MemRange`).
const NEW_ADDRESSES: u32 = 1;
const OLD_ADDRESSES: u32 = 2;

#[derive(Clone, Copy, Debug)]
struct MemRange {
    addr: Address,
    size: i32,
    flags: u32,
}

#[derive(Clone, Copy, Debug)]
struct SizePass {
    size: i32,
    pass: i32,
}

/// Each space's heritage state (`HeritageInfo`).
#[derive(Clone, Debug)]
pub struct HeritageInfo {
    pub space: Option<SpaceId>,
    pub delay: i32,
    pub deadcodedelay: i32,
    pub has_call_placeholders: bool,
    pub deadremoved: i32,
    pub warningissued: bool,
    pub load_guard_search: bool,
}

/// The SSA builder for one function (`Heritage`).
#[derive(Clone, Debug)]
pub struct Heritage {
    /// Ranges already heritaged, with the pass that did it.
    globaldisjoint: BTreeMap<Address, SizePass>,
    disjoint: Vec<MemRange>,
    domchild: Vec<Vec<BlockId>>,
    augment: Vec<Vec<BlockId>>,
    nodeflags: Vec<u32>,
    depth: Vec<i32>,
    maxdepth: i32,
    pub pass: i32,
    pq: Vec<Vec<BlockId>>,
    curdepth: i32,
    merge: Vec<BlockId>,
    pub infolist: Vec<HeritageInfo>,
}

impl Heritage {
    pub fn new(_glb: &Architecture) -> Heritage {
        Heritage {
            globaldisjoint: BTreeMap::new(),
            disjoint: Vec::new(),
            domchild: Vec::new(),
            augment: Vec::new(),
            nodeflags: Vec::new(),
            depth: Vec::new(),
            maxdepth: -1,
            pass: 0,
            pq: Vec::new(),
            curdepth: -1,
            merge: Vec::new(),
            infolist: Vec::new(),
        }
    }

    pub fn force_restructure(&mut self) {
        self.maxdepth = -1;
    }

    /// As `Heritage::clear`.
    pub fn clear(&mut self) {
        self.disjoint.clear();
        self.globaldisjoint.clear();
        self.domchild.clear();
        self.augment.clear();
        self.nodeflags.clear();
        self.depth.clear();
        self.merge.clear();
        for i in self.infolist.iter_mut() {
            i.deadremoved = 0;
            i.warningissued = false;
            i.load_guard_search = false;
        }
        self.maxdepth = -1;
        self.pass = 0;
    }

    /// As `Heritage::buildInfoList`.
    pub fn build_info_list(&mut self, glb: &Architecture) {
        if !self.infolist.is_empty() {
            return;
        }
        for s in &glb.spaces.spaces {
            let heritaged = s.is_heritaged();
            self.infolist.push(HeritageInfo {
                space: if heritaged { Some(s.index) } else { None },
                delay: s.delay,
                deadcodedelay: s.deadcode_delay,
                has_call_placeholders: heritaged && s.kind == SpaceType::Spacebase,
                deadremoved: 0,
                warningissued: false,
                load_guard_search: false,
            });
        }
    }

    pub fn info(&self, spc: SpaceId) -> &HeritageInfo {
        &self.infolist[spc as usize]
    }

    /// As `Heritage::numHeritagePasses`.
    pub fn num_heritage_passes(&self, spc: SpaceId) -> i32 {
        self.pass - self.info(spc).delay
    }

    pub fn seen_dead_code(&mut self, spc: SpaceId) {
        self.infolist[spc as usize].deadremoved = 1;
    }

    pub fn dead_code_delay(&self, spc: SpaceId) -> i32 {
        self.info(spc).deadcodedelay
    }

    pub fn set_dead_code_delay(&mut self, spc: SpaceId, delay: i32) {
        self.infolist[spc as usize].deadcodedelay = delay;
    }

    pub fn dead_removal_allowed(&self, spc: SpaceId) -> bool {
        self.pass > self.info(spc).deadcodedelay
    }

    pub fn dead_removal_allowed_seen(&mut self, spc: SpaceId) -> bool {
        let res = self.pass > self.info(spc).deadcodedelay;
        if res {
            self.infolist[spc as usize].deadremoved = 1;
        }
        res
    }

    // --- LocationMap ---

    /// As `LocationMap::findPass` (`Heritage::heritagePass` of an
    /// address): the pass that heritaged it, or -1.
    pub fn find_pass(&self, glb: &Architecture, addr: &Address) -> i32 {
        use std::ops::Bound::{Included, Unbounded};
        let Some((a, sp)) = self
            .globaldisjoint
            .range((Unbounded, Included(*addr)))
            .next_back()
        else {
            return -1;
        };
        if glb.spaces.overlap(addr, 0, a, sp.size) != -1 {
            return sp.pass;
        }
        -1
    }

    /// As `LocationMap::add`; returns the merged range's start and the
    /// intersect code.
    fn gd_add(
        &mut self,
        glb: &Architecture,
        mut addr: Address,
        mut size: i32,
        mut pass: i32,
    ) -> (Address, i32) {
        use std::ops::Bound::{Excluded, Unbounded};
        let mut intersect = 0;
        let next_after = |m: &BTreeMap<Address, SizePass>, k: Address| {
            m.range((Excluded(k), Unbounded)).next().map(|(a, _)| *a)
        };
        // lower_bound, back one if possible, forward again if no overlap.
        let mut iter: Option<Address> = match self.globaldisjoint.range(..addr).next_back() {
            Some((a, _)) => Some(*a),
            None => self.globaldisjoint.range(addr..).next().map(|(a, _)| *a),
        };
        if let Some(c) = iter {
            let sp = self.globaldisjoint[&c];
            if glb.spaces.overlap(&addr, 0, &c, sp.size) == -1 {
                iter = next_after(&self.globaldisjoint, c);
            }
        }
        if let Some(c) = iter {
            let sp = self.globaldisjoint[&c];
            let where_ = glb.spaces.overlap(&addr, 0, &c, sp.size);
            if where_ != -1 {
                if where_ + size <= sp.size {
                    intersect = if sp.pass < pass { 2 } else { 0 };
                    return (c, intersect);
                }
                addr = c;
                size += where_;
                if sp.pass < pass {
                    intersect = 1;
                    pass = sp.pass;
                }
                iter = next_after(&self.globaldisjoint, c);
                self.globaldisjoint.remove(&c);
            }
        }
        while let Some(c) = iter {
            let sp = self.globaldisjoint[&c];
            let where_ = glb.spaces.overlap(&c, 0, &addr, size);
            if where_ == -1 {
                break;
            }
            if where_ + sp.size > size {
                size = where_ + sp.size;
            }
            if sp.pass < pass {
                intersect = 1;
                pass = sp.pass;
            }
            iter = next_after(&self.globaldisjoint, c);
            self.globaldisjoint.remove(&c);
        }
        self.globaldisjoint.insert(addr, SizePass { size, pass });
        (addr, intersect)
    }

    fn gd_find(&self, glb: &Architecture, addr: &Address) -> Option<Address> {
        let (a, sp) = self.globaldisjoint.range(..=*addr).next_back()?;
        if glb.spaces.overlap(addr, 0, a, sp.size) != -1 {
            Some(*a)
        } else {
            None
        }
    }

    /// As `TaskList::add`.
    fn disjoint_add(&mut self, glb: &Architecture, addr: Address, size: i32, fl: u32) {
        if let Some(entry) = self.disjoint.last_mut() {
            let over = glb.spaces.overlap(&addr, 0, &entry.addr, entry.size);
            if over >= 0 {
                let relsize = size + over;
                if relsize > entry.size {
                    entry.size = relsize;
                }
                entry.flags |= fl;
                return;
            }
        }
        self.disjoint.push(MemRange {
            addr,
            size,
            flags: fl,
        });
    }

    // --- Priority queue ---

    fn pq_reset(&mut self, maxdepth: i32) {
        if self.curdepth == -1 && maxdepth as usize + 1 == self.pq.len() {
            return;
        }
        self.pq = vec![Vec::new(); maxdepth as usize + 1];
        self.curdepth = -1;
    }

    fn pq_insert(&mut self, bl: BlockId, depth: i32) {
        self.pq[depth as usize].push(bl);
        if depth > self.curdepth {
            self.curdepth = depth;
        }
    }

    fn pq_extract(&mut self) -> BlockId {
        let res = self.pq[self.curdepth as usize].pop().unwrap();
        while self.pq[self.curdepth as usize].is_empty() {
            self.curdepth -= 1;
            if self.curdepth < 0 {
                break;
            }
        }
        res
    }

    fn pq_empty(&self) -> bool {
        self.curdepth == -1
    }
}

/// The flags `PcodeOp::getHaltType` reads.
const HALT_FLAGS: u32 =
    of::HALT | of::BADINSTRUCTION | of::UNIMPLEMENTED | of::NORETURN | of::MISSING;

impl Funcdata {
    /// As `Funcdata::opHeritage`.
    pub fn op_heritage(&mut self) -> Result<()> {
        self.heritage_pass_run()
    }

    fn h(&mut self) -> &mut Heritage {
        &mut self.heritage
    }

    /// As `Heritage::buildADT`.
    fn build_adt(&mut self) {
        let list = self.basic_blocks().to_vec();
        let size = list.len();
        let mut a = vec![0i32; size];
        let mut b = vec![0i32; size];
        let mut t = vec![0i32; size];
        let mut z = vec![0i32; size];
        let mut upstart = Vec::new();
        let mut upend = Vec::new();
        let g = self.bblocks;
        let domchild = self.blocks.build_dom_tree(g);
        let (depth, maxdepth) = self.blocks.build_dom_depth(g);
        let mut augment = vec![Vec::new(); size];
        let mut flags = vec![0u32; size];
        for i in 0..size {
            let x = list[i];
            for &v in &domchild[i] {
                for k in 0..self.bl(v).size_in() {
                    let u = self.bl(v).get_in(k);
                    if Some(u) != self.bl(v).immed_dom {
                        upstart.push(u);
                        upend.push(v);
                        b[self.bl(u).index as usize] += 1;
                        t[self.bl(x).index as usize] += 1;
                    }
                }
            }
        }
        for i in (0..size).rev() {
            let mut k = 0;
            let mut l = 0;
            for &c in &domchild[i] {
                k += a[self.bl(c).index as usize];
                l += z[self.bl(c).index as usize];
            }
            a[i] = b[i] - t[i] + k;
            z[i] = 1 + l;
            if domchild[i].is_empty() || z[i] > a[i] + 1 {
                flags[i] |= BOUNDARY_NODE;
                z[i] = 1;
            }
        }
        if size > 0 {
            z[0] = -1;
        }
        for i in 1..size {
            let j = self.bl(self.bl(list[i]).immed_dom.unwrap()).index as usize;
            z[i] = if flags[j] & BOUNDARY_NODE != 0 {
                j as i32
            } else {
                z[j]
            };
        }
        for i in 0..upstart.len() {
            let v = upend[i];
            let j = self.bl(self.bl(v).immed_dom.unwrap()).index;
            let mut k = self.bl(upstart[i]).index;
            while j < k {
                augment[k as usize].push(v);
                k = z[k as usize];
            }
        }
        let h = self.h();
        h.domchild = domchild;
        h.depth = depth;
        h.maxdepth = maxdepth;
        h.augment = augment;
        h.nodeflags = flags;
    }

    /// As `Heritage::visitIncr`.
    fn visit_incr(&mut self, qnode: BlockId, vnode: BlockId) {
        let i = self.bl(vnode).index as usize;
        let j = self.bl(qnode).index;
        let aug = self.heritage.augment[i].clone();
        for v in aug {
            let vdom = self.bl(v).immed_dom.unwrap();
            if self.bl(vdom).index < j {
                let k = self.bl(v).index as usize;
                if self.heritage.nodeflags[k] & MERGED_NODE == 0 {
                    self.heritage.merge.push(v);
                    self.heritage.nodeflags[k] |= MERGED_NODE;
                }
                if self.heritage.nodeflags[k] & MARK_NODE == 0 {
                    self.heritage.nodeflags[k] |= MARK_NODE;
                    let d = self.heritage.depth[k];
                    self.heritage.pq_insert(v, d);
                }
            } else {
                break;
            }
        }
        if self.heritage.nodeflags[i] & BOUNDARY_NODE == 0 {
            let children = self.heritage.domchild[i].clone();
            for child in children {
                let ci = self.bl(child).index as usize;
                if self.heritage.nodeflags[ci] & MARK_NODE == 0 {
                    self.visit_incr(qnode, child);
                }
            }
        }
    }

    /// As `Heritage::calcMultiequals`.
    fn calc_multiequals(&mut self, write: &[VarnodeId]) {
        let md = self.heritage.maxdepth;
        self.heritage.pq_reset(md);
        self.heritage.merge.clear();
        for &w in write {
            let d = self.vn(w).def.unwrap();
            let bl = self.op(d).parent.unwrap();
            let j = self.bl(bl).index as usize;
            if self.heritage.nodeflags[j] & MARK_NODE != 0 {
                continue;
            }
            let dp = self.heritage.depth[j];
            self.heritage.pq_insert(bl, dp);
            self.heritage.nodeflags[j] |= MARK_NODE;
        }
        if self.heritage.nodeflags[0] & MARK_NODE == 0 {
            let b0 = self.basic_blocks()[0];
            let dp = self.heritage.depth[0];
            self.heritage.pq_insert(b0, dp);
            self.heritage.nodeflags[0] |= MARK_NODE;
        }
        while !self.heritage.pq_empty() {
            let bl = self.heritage.pq_extract();
            self.visit_incr(bl, bl);
        }
        for f in self.heritage.nodeflags.iter_mut() {
            *f &= !(MARK_NODE | MERGED_NODE);
        }
    }

    /// As `Heritage::collect`; returns the biggest write size.
    fn h_collect(
        &mut self,
        mr: &mut MemRange,
        read: &mut Vec<VarnodeId>,
        write: &mut Vec<VarnodeId>,
        input: &mut Vec<VarnodeId>,
        remove: &mut Vec<VarnodeId>,
    ) -> i32 {
        read.clear();
        write.clear();
        input.clear();
        remove.clear();
        let endaddr = self.glb.spaces.add(&mr.addr, mr.size as i64);
        let vns = if endaddr.offset < mr.addr.offset {
            let hi = Address::new(endaddr.space, self.space(endaddr.space).highest);
            self.loc_range_incl(mr.addr, hi)
        } else {
            self.loc_range(mr.addr, endaddr)
        };
        let mut maxsize = 0;
        for v in vns {
            let vn = self.vn(v);
            if vn.is_write_mask() {
                continue;
            }
            if vn.is_written() {
                let op = vn.def.unwrap();
                if self.op(op).is_marker() || self.op(op).is_return_copy() {
                    if vn.size < mr.size {
                        remove.push(v);
                        continue;
                    }
                    mr.flags &= !NEW_ADDRESSES;
                }
                if vn.size > maxsize {
                    maxsize = vn.size;
                }
                write.push(v);
            } else if !vn.is_heritage_known() && !vn.has_no_descend() {
                read.push(v);
            } else if vn.is_input() {
                input.push(v);
            }
        }
        maxsize
    }

    /// As `Heritage::callOpIndirectEffect`.
    fn call_op_indirect_effect(&self, addr: &Address, size: i32, op: OpId) -> bool {
        let opc = self.op(op).opcode;
        if opc == Opcode::Call || opc == Opcode::CallInd {
            let Some(fc) = self.call_specs_of(op) else {
                return true;
            };
            return self.qlst[fc].has_effect_translate(&self.glb, addr, size) != effect::UNAFFECTED;
        }
        false
    }

    /// As `Heritage::normalizeReadSize`.
    fn normalize_read_size(
        &mut self,
        vn: VarnodeId,
        op: OpId,
        addr: Address,
        size: i32,
    ) -> Result<VarnodeId> {
        let pc = self.op(op).addr();
        let newop = self.new_op(2, pc);
        self.op_set_opcode(newop, Opcode::SubPiece);
        let vn1 = self.new_varnode(size, addr);
        let overlap = self.vn_overlap_addr(vn, &addr, size);
        let asz = self.space(addr.space).addr_size as i32;
        let vn2 = self.new_constant(asz, overlap as u64);
        self.op_set_input(newop, vn1, 0);
        self.op_set_input(newop, vn2, 1);
        let out = self.op_set_output(newop, vn)?;
        self.vn_mut(out).addlflags |= vaf::WRITEMASK;
        self.op_insert_before(newop, op);
        Ok(vn1)
    }

    /// As `Heritage::normalizeWriteSize`.
    fn normalize_write_size(
        &mut self,
        vn: VarnodeId,
        addr: Address,
        size: i32,
    ) -> Result<VarnodeId> {
        let op = self.vn(vn).def.unwrap();
        let overlap = self.vn_overlap_addr(vn, &addr, size);
        let vsize = self.vn(vn).size;
        let mostsigsize = size - (overlap + vsize);
        let big_endian = self.space(addr.space).is_big_endian();
        let asz = self.space(addr.space).addr_size as i32;
        let pc = self.op(op).addr();
        let mut mostvn = None;
        let mut leastvn = None;
        if mostsigsize != 0 {
            let pieceaddr = if big_endian {
                addr
            } else {
                self.glb.spaces.add(&addr, (overlap + vsize) as i64)
            };
            if self.op(op).is_call() && self.call_op_indirect_effect(&pieceaddr, mostsigsize, op) {
                let newop = self.new_indirect_creation(op, pieceaddr, mostsigsize, false);
                mostvn = self.op(newop).output;
            } else {
                let newop = self.new_op(2, pc);
                mostvn = Some(self.new_varnode_out(mostsigsize, pieceaddr, newop));
                let big = self.new_varnode(size, addr);
                self.vn_mut(big).addlflags |= vaf::ACTIVEHERITAGE;
                self.op_set_opcode(newop, Opcode::SubPiece);
                self.op_set_input(newop, big, 0);
                let c = self.new_constant(asz, (overlap + vsize) as u64);
                self.op_set_input(newop, c, 1);
                self.op_insert_before(newop, op);
            }
        }
        if overlap != 0 {
            let pieceaddr = if big_endian {
                self.glb.spaces.add(&addr, (size - overlap) as i64)
            } else {
                addr
            };
            if self.op(op).is_call() && self.call_op_indirect_effect(&pieceaddr, overlap, op) {
                let newop = self.new_indirect_creation(op, pieceaddr, overlap, false);
                leastvn = self.op(newop).output;
            } else {
                let newop = self.new_op(2, pc);
                leastvn = Some(self.new_varnode_out(overlap, pieceaddr, newop));
                let big = self.new_varnode(size, addr);
                self.vn_mut(big).addlflags |= vaf::ACTIVEHERITAGE;
                self.op_set_opcode(newop, Opcode::SubPiece);
                self.op_set_input(newop, big, 0);
                let c = self.new_constant(asz, 0);
                self.op_set_input(newop, c, 1);
                self.op_insert_before(newop, op);
            }
        }
        let midvn = if overlap != 0 {
            let newop = self.new_op(2, pc);
            let mid = if big_endian {
                let va = self.vn(vn).loc;
                self.new_varnode_out(overlap + vsize, va, newop)
            } else {
                self.new_varnode_out(overlap + vsize, addr, newop)
            };
            self.op_set_opcode(newop, Opcode::Piece);
            self.op_set_input(newop, vn, 0);
            self.op_set_input(newop, leastvn.unwrap(), 1);
            self.op_insert_after(newop, op);
            mid
        } else {
            vn
        };
        let bigout = if mostsigsize != 0 {
            let newop = self.new_op(2, pc);
            let bo = self.new_varnode_out(size, addr, newop);
            self.op_set_opcode(newop, Opcode::Piece);
            self.op_set_input(newop, mostvn.unwrap(), 0);
            self.op_set_input(newop, midvn, 1);
            let after = self.vn(midvn).def.unwrap();
            self.op_insert_after(newop, after);
            bo
        } else {
            midvn
        };
        self.vn_mut(vn).addlflags |= vaf::WRITEMASK;
        Ok(bigout)
    }

    /// As `Heritage::concatPieces`.
    fn concat_pieces(
        &mut self,
        vnlist: &[VarnodeId],
        insertop: Option<OpId>,
        finalvn: VarnodeId,
    ) -> Result<VarnodeId> {
        let mut preexist = vnlist[0];
        let isbig = self.space(self.vn(preexist).loc.space).is_big_endian();
        let (bl, before, opaddr) = match insertop {
            None => {
                let b0 = self.blocks.start_block(self.bblocks).unwrap();
                (b0, self.first_op(b0), self.baseaddr)
            }
            Some(o) => (self.op(o).parent.unwrap(), Some(o), self.op(o).addr()),
        };
        for i in 1..vnlist.len() {
            let vn = vnlist[i];
            let newop = self.new_op(2, opaddr);
            self.op_set_opcode(newop, Opcode::Piece);
            let newvn = if i == vnlist.len() - 1 {
                self.op_set_output(newop, finalvn)?
            } else {
                let sz = self.vn(preexist).size + self.vn(vn).size;
                self.new_unique_out(sz, newop)
            };
            if isbig {
                self.op_set_input(newop, preexist, 0);
                self.op_set_input(newop, vn, 1);
            } else {
                self.op_set_input(newop, vn, 0);
                self.op_set_input(newop, preexist, 1);
            }
            self.op_insert(newop, bl, before);
            preexist = newvn;
        }
        Ok(preexist)
    }

    /// As `Heritage::splitPieces`.
    fn split_pieces(
        &mut self,
        vnlist: &[VarnodeId],
        insertop: Option<OpId>,
        addr: Address,
        size: i32,
        startvn: VarnodeId,
    ) -> Result<()> {
        let isbig = self.space(addr.space).is_big_endian();
        let baseoff = if isbig {
            addr.offset + size as u64
        } else {
            addr.offset
        };
        let (bl, before, opaddr) = match insertop {
            None => {
                let b0 = self.blocks.start_block(self.bblocks).unwrap();
                (b0, self.first_op(b0), self.baseaddr)
            }
            Some(o) => (
                self.op(o).parent.unwrap(),
                self.op(o).blk_next,
                self.op(o).addr(),
            ),
        };
        for &vn in vnlist {
            let newop = self.new_op(2, opaddr);
            self.op_set_opcode(newop, Opcode::SubPiece);
            let diff = if isbig {
                baseoff - (self.vn(vn).loc.offset + self.vn(vn).size as u64)
            } else {
                self.vn(vn).loc.offset - baseoff
            };
            self.op_set_input(newop, startvn, 0);
            let c = self.new_constant(4, diff);
            self.op_set_input(newop, c, 1);
            self.op_set_output(newop, vn)?;
            self.op_insert(newop, bl, before);
        }
        Ok(())
    }

    /// As `Heritage::guardCalls`: INDIRECTs for calls' effects, and
    /// trials for parameters and return values being recovered.
    fn guard_calls(&mut self, fl: u32, addr: Address, size: i32, write: &mut Vec<VarnodeId>) {
        let holdind = fl & vf::ADDRTIED != 0;
        let glb = self.glb.clone();
        for i in 0..self.num_calls() {
            let fcop = self.qlst[i].op;
            if let Some(out) = self.op(fcop).output {
                if self.vn(out).loc == addr && self.vn(out).size == size {
                    continue;
                }
            }
            let spc = self.space(addr.space);
            let mut off = addr.offset;
            let mut tryregister = true;
            if spc.kind == SpaceType::Spacebase {
                if self.qlst[i].stackoffset != OFFSET_UNKNOWN {
                    off = spc.wrap_offset(off.wrapping_sub(self.qlst[i].stackoffset));
                } else {
                    tryregister = false;
                }
            }
            let trans = Address::new(addr.space, off);
            let mut effecttype = self.qlst[i].has_effect(&glb, &trans, size);
            let mut possibleoutput = false;
            if self.qlst[i].is_output_active && tryregister {
                let oc = self.qlst[i]
                    .proto
                    .characterize_as_output(&glb, &trans, size);
                if oc != contain::NO_CONTAINMENT {
                    if effecttype != effect::KILLEDBYCALL
                        && self.qlst[i].proto.is_auto_killed_by_call()
                    {
                        effecttype = effect::KILLEDBYCALL;
                    }
                    if oc == contain::CONTAINED_BY {
                        if self.try_output_overlap_guard(i, addr, trans, size, write) {
                            effecttype = effect::UNAFFECTED;
                        }
                    } else if self.qlst[i].activeoutput.which_trial(&glb, &trans, size) < 0 {
                        self.qlst[i].activeoutput.register_trial(&glb, trans, size);
                        possibleoutput = true;
                    }
                }
            } else if self.qlst[i].is_stack_output_lock && tryregister {
                let oc = self.qlst[i]
                    .proto
                    .characterize_as_output(&glb, &trans, size);
                if oc != contain::NO_CONTAINMENT {
                    effecttype = effect::UNKNOWN_EFFECT;
                    if self.try_output_stack_guard(i, addr, trans, size, oc, write) {
                        effecttype = effect::UNAFFECTED;
                    }
                }
            }
            if self.qlst[i].is_input_active && tryregister {
                let ic = self.qlst[i]
                    .proto
                    .characterize_as_input_param(&glb, &trans, size);
                if ic == contain::CONTAINS_JUSTIFIED {
                    if self.qlst[i].activeinput.which_trial(&glb, &trans, size) < 0 {
                        let op = self.qlst[i].op;
                        self.qlst[i].activeinput.register_trial(&glb, trans, size);
                        let vn = self.new_varnode(size, addr);
                        self.vn_mut(vn).addlflags |= vaf::ACTIVEHERITAGE;
                        let n = self.op(op).num_input();
                        self.op_insert_input(op, vn, n);
                    }
                } else if ic == contain::CONTAINED_BY {
                    self.guard_call_overlapping_input(i, addr, trans, size);
                }
            }
            if effecttype == effect::UNKNOWN_EFFECT || effecttype == effect::RETURN_ADDRESS {
                let indop = self.new_indirect_op(fcop, addr, size, 0);
                let in0 = self.op(indop).input(0);
                let out = self.op(indop).output.unwrap();
                self.vn_mut(in0).addlflags |= vaf::ACTIVEHERITAGE;
                self.vn_mut(out).addlflags |= vaf::ACTIVEHERITAGE;
                write.push(out);
                if holdind {
                    self.vn_mut(out).flags |= vf::ADDRFORCE;
                }
                if effecttype == effect::RETURN_ADDRESS {
                    self.vn_mut(out).flags |= vf::RETURN_ADDRESS;
                }
            } else if effecttype == effect::KILLEDBYCALL {
                let indop = self.new_indirect_creation(fcop, addr, size, possibleoutput);
                let out = self.op(indop).output.unwrap();
                self.vn_mut(out).addlflags |= vaf::ACTIVEHERITAGE;
                write.push(out);
            }
        }
    }

    /// As `Heritage::guardCallOverlappingInput`.
    fn guard_call_overlapping_input(&mut self, k: usize, addr: Address, trans: Address, size: i32) {
        let glb = self.glb.clone();
        let Some(vdata) = self.qlst[k]
            .proto
            .get_biggest_contained_input_param(&glb, &trans, size)
        else {
            return;
        };
        let diff = vdata.offset.wrapping_sub(trans.offset) as i32 as i64;
        let trunc = glb.spaces.add(&addr, diff);
        if self.qlst[k].activeinput.which_trial(&glb, &trunc, size) >= 0 {
            return;
        }
        let amount = glb
            .spaces
            .justified_contain(&addr, size, &trunc, vdata.size as i32, false);
        let op = self.qlst[k].op;
        let pc = self.op(op).addr();
        let sub = self.new_op(2, pc);
        self.op_set_opcode(sub, Opcode::SubPiece);
        let whole = self.new_varnode(size, addr);
        self.vn_mut(whole).addlflags |= vaf::ACTIVEHERITAGE;
        self.op_set_input(sub, whole, 0);
        let c = self.new_constant(4, amount as i64 as u64);
        self.op_set_input(sub, c, 1);
        let vn = self.new_varnode_out(vdata.size as i32, trunc, sub);
        self.op_insert_before(sub, op);
        self.qlst[k]
            .activeinput
            .register_trial(&glb, trunc, vdata.size as i32);
        let n = self.op(op).num_input();
        self.op_insert_input(op, vn, n);
    }

    /// As `Heritage::guardOutputOverlap`.
    fn guard_output_overlap(
        &mut self,
        callop: OpId,
        addr: Address,
        size: i32,
        ret_addr: Address,
        ret_size: i32,
        write: &mut Vec<VarnodeId>,
    ) {
        let glb = self.glb.clone();
        let size_front = ret_addr.offset.wrapping_sub(addr.offset) as i32;
        let size_back = size - ret_size - size_front;
        let indop = self.new_indirect_creation(callop, ret_addr, ret_size, true);
        let mut collect = self.op(indop).output.unwrap();
        let mut insert_point = callop;
        let be = self.space(ret_addr.space).is_big_endian();
        if size_front != 0 {
            let front_op = self.new_indirect_creation(indop, addr, size_front, false);
            let new_front = self.op(front_op).output.unwrap();
            let pc = self.op(indop).addr();
            let concat = self.new_op(2, pc);
            let slot_new = if be { 0 } else { 1 };
            self.op_set_opcode(concat, Opcode::Piece);
            self.op_set_input(concat, new_front, slot_new);
            self.op_set_input(concat, collect, 1 - slot_new);
            collect = self.new_varnode_out(size_front + ret_size, addr, concat);
            self.op_insert_after(concat, insert_point);
            insert_point = concat;
        }
        if size_back != 0 {
            let addr_back = glb.spaces.add(&ret_addr, ret_size as i64);
            let back_op = self.new_indirect_creation(callop, addr_back, size_back, false);
            let new_back = self.op(back_op).output.unwrap();
            let pc = self.op(indop).addr();
            let concat = self.new_op(2, pc);
            let slot_new = if be { 1 } else { 0 };
            self.op_set_opcode(concat, Opcode::Piece);
            self.op_set_input(concat, new_back, slot_new);
            self.op_set_input(concat, collect, 1 - slot_new);
            collect = self.new_varnode_out(size, addr, concat);
            self.op_insert_after(concat, insert_point);
        }
        self.vn_mut(collect).addlflags |= vaf::ACTIVEHERITAGE;
        write.push(collect);
    }

    /// As `Heritage::tryOutputOverlapGuard`.
    fn try_output_overlap_guard(
        &mut self,
        k: usize,
        addr: Address,
        trans: Address,
        size: i32,
        write: &mut Vec<VarnodeId>,
    ) -> bool {
        let glb = self.glb.clone();
        let Some(vdata) = self.qlst[k]
            .proto
            .get_biggest_contained_output(&glb, &trans, size)
        else {
            return false;
        };
        let diff = vdata.offset.wrapping_sub(trans.offset) as i32 as i64;
        let trunc = glb.spaces.add(&addr, diff);
        if self.qlst[k].activeoutput.which_trial(&glb, &trunc, size) >= 0 {
            return false;
        }
        let op = self.qlst[k].op;
        self.guard_output_overlap(op, addr, size, trunc, vdata.size as i32, write);
        self.qlst[k]
            .activeoutput
            .register_trial(&glb, trunc, vdata.size as i32);
        true
    }

    /// As `Heritage::tryOutputStackGuard`.
    fn try_output_stack_guard(
        &mut self,
        k: usize,
        addr: Address,
        trans: Address,
        size: i32,
        output_character: i32,
        write: &mut Vec<VarnodeId>,
    ) -> bool {
        let glb = self.glb.clone();
        let callop = self.qlst[k].op;
        if output_character == contain::CONTAINED_BY {
            // guardOutputOverlapStack is reached only with stack-locked
            // outputs, which the console cannot declare yet.
            return false;
        }
        let Some(o) = self.qlst[k].proto.get_output(&glb) else {
            return false;
        };
        let diff = addr.offset.wrapping_sub(trans.offset) as i64;
        let ret_addr = glb.spaces.add(&o.addr, diff);
        let ret_size = o.size;
        let mut final_vn = None;
        let outvn = match self.op(callop).output {
            Some(v) => v,
            None => {
                let v = self.new_varnode_out(ret_size, ret_addr, callop);
                final_vn = Some(v);
                v
            }
        };
        if size < ret_size {
            let pc = self.op(callop).addr();
            let sub = self.new_op(2, pc);
            self.op_set_opcode(sub, Opcode::SubPiece);
            let amount = glb
                .spaces
                .justified_contain(&ret_addr, ret_size, &addr, size, false);
            let c = self.new_constant(4, amount as i64 as u64);
            self.op_set_input(sub, c, 1);
            self.op_set_input(sub, outvn, 0);
            final_vn = Some(self.new_varnode_out(size, addr, sub));
            self.op_insert_after(sub, callop);
        }
        if let Some(f) = final_vn {
            self.vn_mut(f).addlflags |= vaf::ACTIVEHERITAGE;
            write.push(f);
        }
        true
    }

    /// As `Heritage::clearStackPlaceholders`.
    fn clear_stack_placeholders(&mut self) {
        for k in 0..self.num_calls() {
            self.abort_spacebase_relative(k);
        }
    }

    /// As `Heritage::guardStores`.
    fn guard_stores(&mut self, addr: Address, size: i32, write: &mut Vec<VarnodeId>) {
        let spc = addr.space;
        let container = self.space(spc).contain;
        let stores = self.obank.storelist.clone();
        for op in stores {
            if self.op(op).is_dead() {
                continue;
            }
            let in0 = self.op(op).input(0);
            let store_space = self.vn(in0).loc.offset as SpaceId;
            let uses_sb = self.op(op).flags & of::SPACEBASE_PTR != 0;
            if (container == Some(store_space) && uses_sb) || spc == store_space {
                let indop = self.new_indirect_op(op, addr, size, of::INDIRECT_STORE);
                let in0 = self.op(indop).input(0);
                let out = self.op(indop).output.unwrap();
                self.vn_mut(in0).addlflags |= vaf::ACTIVEHERITAGE;
                self.vn_mut(out).addlflags |= vaf::ACTIVEHERITAGE;
                write.push(out);
            }
        }
    }

    /// As `Heritage::guardReturnsOverlapping`.
    fn guard_returns_overlapping(&mut self, addr: Address, size: i32) {
        let glb = self.glb.clone();
        let Some(vdata) = self.funcp.get_biggest_contained_output(&glb, &addr, size) else {
            return;
        };
        let trunc = Address::new(vdata.space, vdata.offset);
        if let Some(a) = self.activeoutput.as_mut() {
            a.register_trial(&glb, trunc, vdata.size as i32);
        }
        let mut offset = vdata.offset.wrapping_sub(addr.offset) as i32;
        if self.space(vdata.space).is_big_endian() {
            offset = (size - vdata.size as i32) - offset;
        }
        let rets = self.obank.returnlist.clone();
        for op in rets {
            if self.op(op).is_dead() || self.op(op).flags & HALT_FLAGS != 0 {
                continue;
            }
            let invn = self.new_varnode(size, addr);
            let pc = self.op(op).addr();
            let sub = self.new_op(2, pc);
            self.op_set_opcode(sub, Opcode::SubPiece);
            self.op_set_input(sub, invn, 0);
            let c = self.new_constant(4, offset as i64 as u64);
            self.op_set_input(sub, c, 1);
            self.op_insert_before(sub, op);
            let ret = self.new_varnode_out(vdata.size as i32, trunc, sub);
            self.vn_mut(invn).addlflags |= vaf::ACTIVEHERITAGE;
            let n = self.op(op).num_input();
            self.op_insert_input(op, ret, n);
        }
    }

    /// As `Heritage::guardReturns`.
    fn guard_returns(&mut self, fl: u32, addr: Address, size: i32) {
        let glb = self.glb.clone();
        if self.activeoutput.is_some() {
            let oc = self.funcp.characterize_as_output(&glb, &addr, size);
            if oc == contain::CONTAINED_BY {
                self.guard_returns_overlapping(addr, size);
            } else if oc != contain::NO_CONTAINMENT {
                self.activeoutput
                    .as_mut()
                    .unwrap()
                    .register_trial(&glb, addr, size);
                let rets = self.obank.returnlist.clone();
                for op in rets {
                    if self.op(op).is_dead() || self.op(op).flags & HALT_FLAGS != 0 {
                        continue;
                    }
                    let invn = self.new_varnode(size, addr);
                    self.vn_mut(invn).addlflags |= vaf::ACTIVEHERITAGE;
                    let n = self.op(op).num_input();
                    self.op_insert_input(op, invn, n);
                }
            }
        }
        if fl & vf::PERSIST == 0 {
            return;
        }
        let rets = self.obank.returnlist.clone();
        for op in rets {
            if self.op(op).is_dead() {
                continue;
            }
            let pc = self.op(op).addr();
            let copyop = self.new_op(1, pc);
            let vn = self.new_varnode_out(size, addr, copyop);
            self.vn_mut(vn).flags |= vf::ADDRFORCE;
            self.vn_mut(vn).addlflags |= vaf::ACTIVEHERITAGE;
            self.op_set_opcode(copyop, Opcode::Copy);
            self.op_mut(copyop).flags |= of::RETURN_COPY;
            let invn = self.new_varnode(size, addr);
            self.vn_mut(invn).addlflags |= vaf::ACTIVEHERITAGE;
            self.op_set_input(copyop, invn, 0);
            self.op_insert_before(copyop, op);
        }
    }

    /// As `Heritage::guard`.
    fn guard(
        &mut self,
        addr: Address,
        size: i32,
        add_indirects: bool,
        read: &mut [VarnodeId],
        write: &mut Vec<VarnodeId>,
    ) -> Result<()> {
        for r in read.iter_mut() {
            let vn = *r;
            let desc = self.vn(vn).descend.clone();
            if desc.is_empty() {
                continue;
            }
            if desc.len() > 1 {
                return Err("Free varnode with multiple reads".into());
            }
            let mut v = vn;
            if self.vn(vn).size < size {
                v = self.normalize_read_size(vn, desc[0], addr, size)?;
                *r = v;
            }
            self.vn_mut(v).addlflags |= vaf::ACTIVEHERITAGE;
        }
        for w in write.iter_mut() {
            let mut v = *w;
            if self.vn(v).size < size {
                v = self.normalize_write_size(v, addr, size)?;
                *w = v;
            }
            self.vn_mut(v).addlflags |= vaf::ACTIVEHERITAGE;
        }
        if add_indirects {
            let fl = self.query_properties(&addr, size);
            self.guard_calls(fl, addr, size, write);
            self.guard_returns(fl, addr, size);
            if self.glb.high_ptr_possible(&addr, size) {
                self.guard_stores(addr, size, write);
                // guardLoads needs load guards (not yet ported); they only
                // apply to address-tied locations with index analysis.
            }
        }
        Ok(())
    }

    /// As `Heritage::guardInput`.
    fn guard_input(&mut self, addr: Address, size: i32, input: &[VarnodeId]) -> Result<()> {
        if input.is_empty() {
            return Ok(());
        }
        if input.len() == 1 && self.vn(input[0]).size == size {
            return Ok(());
        }
        let mut i = 0;
        let mut cur = addr.offset;
        let end = cur + size as u64;
        let mut newinput = Vec::new();
        while cur < end {
            let vn;
            if i < input.len() {
                let v = input[i];
                if self.vn(v).loc.offset > cur {
                    let sz = (self.vn(v).loc.offset - cur) as i32;
                    let nv = self.new_varnode(sz, Address::new(addr.space, cur));
                    vn = self.set_input_varnode(nv)?;
                } else {
                    i += 1;
                    vn = v;
                }
            } else {
                let sz = (end - cur) as i32;
                let nv = self.new_varnode(sz, Address::new(addr.space, cur));
                vn = self.set_input_varnode(nv)?;
            }
            newinput.push(vn);
            cur += self.vn(vn).size as u64;
        }
        if newinput.len() == 1 {
            return Ok(());
        }
        for &n in &newinput {
            self.vn_mut(n).addlflags |= vaf::WRITEMASK;
        }
        let newout = self.new_varnode(size, addr);
        let r = self.concat_pieces(&newinput, None, newout)?;
        self.vn_mut(r).addlflags |= vaf::ACTIVEHERITAGE;
        Ok(())
    }

    fn build_refinement(&self, refine: &mut [i32], addr: &Address, vnlist: &[VarnodeId]) {
        for &v in vnlist {
            let cur = self.vn(v).loc;
            let sz = self.vn(v).size;
            let diff = cur.offset.wrapping_sub(addr.offset) as u32 as usize;
            refine[diff] = 1;
            refine[diff + sz as usize] = 1;
        }
    }

    fn split_by_refinement(
        &mut self,
        vn: VarnodeId,
        addr: &Address,
        refine: &[i32],
        split: &mut Vec<VarnodeId>,
    ) {
        let mut cur = self.vn(vn).loc;
        let mut sz = self.vn(vn).size;
        let spc = self.space(cur.space).clone();
        let diff = spc.wrap_offset(cur.offset.wrapping_sub(addr.offset)) as u32 as usize;
        let mut cutsz = refine[diff];
        if sz <= cutsz {
            return;
        }
        split.push(self.new_varnode(cutsz, cur));
        sz -= cutsz;
        while sz > 0 {
            cur = self.glb.spaces.add(&cur, cutsz as i64);
            let diff = spc.wrap_offset(cur.offset.wrapping_sub(addr.offset)) as u32 as usize;
            cutsz = refine[diff];
            if cutsz > sz {
                cutsz = sz;
            }
            split.push(self.new_varnode(cutsz, cur));
            sz -= cutsz;
        }
    }

    fn refine_read(&mut self, vn: VarnodeId, addr: &Address, refine: &[i32]) -> Result<()> {
        let mut newvn = Vec::new();
        self.split_by_refinement(vn, addr, refine, &mut newvn);
        if newvn.is_empty() {
            return Ok(());
        }
        let sz = self.vn(vn).size;
        let replacevn = self.new_unique(sz);
        let op = self
            .vn(vn)
            .lone_descend()
            .ok_or("Refining non-free varnode")?;
        let slot = self.op(op).slot(vn).unwrap();
        self.concat_pieces(&newvn, Some(op), replacevn)?;
        self.op_set_input(op, replacevn, slot);
        if self.vn(vn).has_no_descend() {
            self.delete_varnode(vn);
            Ok(())
        } else {
            Err("Refining non-free varnode".into())
        }
    }

    fn refine_write(&mut self, vn: VarnodeId, addr: &Address, refine: &[i32]) -> Result<()> {
        let mut newvn = Vec::new();
        self.split_by_refinement(vn, addr, refine, &mut newvn);
        if newvn.is_empty() {
            return Ok(());
        }
        let sz = self.vn(vn).size;
        let replacevn = self.new_unique(sz);
        let def = self.vn(vn).def.unwrap();
        let replacevn = self.op_set_output(def, replacevn)?;
        let (va, vs) = (self.vn(vn).loc, self.vn(vn).size);
        self.split_pieces(&newvn, Some(def), va, vs, replacevn)?;
        self.total_replace(vn, replacevn);
        self.delete_varnode(vn);
        Ok(())
    }

    fn refine_input(&mut self, vn: VarnodeId, addr: &Address, refine: &[i32]) -> Result<()> {
        let mut newvn = Vec::new();
        self.split_by_refinement(vn, addr, refine, &mut newvn);
        if newvn.is_empty() {
            return Ok(());
        }
        let (va, vs) = (self.vn(vn).loc, self.vn(vn).size);
        self.split_pieces(&newvn, None, va, vs, vn)?;
        self.vn_mut(vn).addlflags |= vaf::WRITEMASK;
        Ok(())
    }

    fn remove13_refinement(refine: &mut [i32]) {
        if refine.is_empty() {
            return;
        }
        let mut pos = 0usize;
        let mut lastsize = refine[pos];
        pos += lastsize as usize;
        while pos < refine.len() {
            let cursize = refine[pos];
            if cursize == 0 {
                break;
            }
            if (lastsize == 1 && cursize == 3) || (lastsize == 3 && cursize == 1) {
                refine[pos - lastsize as usize] = 4;
                lastsize = 4;
                pos += cursize as usize;
            } else {
                lastsize = cursize;
                pos += lastsize as usize;
            }
        }
    }

    /// As `Heritage::refinement`; returns the index of the first new range.
    fn refinement(
        &mut self,
        idx: usize,
        read: &[VarnodeId],
        write: &[VarnodeId],
        input: &[VarnodeId],
    ) -> Result<Option<usize>> {
        let mr = self.heritage.disjoint[idx];
        let size = mr.size;
        if size > 1024 {
            return Ok(None);
        }
        let mut addr = mr.addr;
        let mut refine = vec![0i32; size as usize + 1];
        self.build_refinement(&mut refine, &addr, read);
        self.build_refinement(&mut refine, &addr, write);
        self.build_refinement(&mut refine, &addr, input);
        refine.pop();
        let mut lastpos = 0usize;
        for curpos in 1..size as usize {
            if refine[curpos] != 0 {
                refine[lastpos] = (curpos - lastpos) as i32;
                lastpos = curpos;
            }
        }
        if lastpos == 0 {
            return Ok(None);
        }
        refine[lastpos] = size - lastpos as i32;
        Self::remove13_refinement(&mut refine);
        for &v in read {
            self.refine_read(v, &addr, &refine)?;
        }
        for &v in write {
            self.refine_write(v, &addr, &refine)?;
        }
        for &v in input {
            self.refine_input(v, &addr, &refine)?;
        }
        let flags = mr.flags;
        self.heritage.disjoint.remove(idx);
        let glb = self.glb.clone();
        let cur_pass = match self.heritage.gd_find(&glb, &addr) {
            Some(a) => {
                let p = self.heritage.globaldisjoint[&a].pass;
                self.heritage.globaldisjoint.remove(&a);
                p
            }
            None => self.heritage.pass,
        };
        let mut cut = 0i32;
        let mut ins = idx;
        while cut < size {
            let sz = refine[cut as usize];
            self.heritage.disjoint.insert(
                ins,
                MemRange {
                    addr,
                    size: sz,
                    flags,
                },
            );
            ins += 1;
            self.heritage.gd_add(&glb, addr, sz, cur_pass);
            cut += sz;
            addr = glb.spaces.add(&addr, sz as i64);
        }
        Ok(Some(idx))
    }

    /// As `Heritage::removeRevisitedMarkers`.
    fn remove_revisited_markers(
        &mut self,
        remove: &[VarnodeId],
        addr: Address,
        size: i32,
    ) -> Result<()> {
        let spc = addr.space;
        if self.heritage.info(spc).deadremoved > 0 {
            self.bump_deadcode_delay(spc);
            if !self.heritage.info(spc).warningissued {
                self.heritage.infolist[spc as usize].warningissued = true;
                let mut s = String::from("Heritage AFTER dead removal. Revisit: ");
                self.glb.print_raw_addr(&mut s, &addr);
                self.warning_header(&s);
            }
        }
        for &vn in remove {
            let op = self.vn(vn).def.unwrap();
            let bl = self.op(op).parent.unwrap();
            let before;
            if self.op(op).opcode == Opcode::Indirect {
                let iop = self.op(op).input(1);
                let target = self.vn(iop).loc.offset as OpId;
                let at = if self.op(target).is_dead() {
                    op
                } else {
                    target
                };
                before = self.op(at).blk_next;
                self.vn_mut(vn).flags &= !vf::ADDRFORCE;
            } else if self.op(op).opcode == Opcode::MultiEqual {
                let mut p = self.op(op).blk_next;
                while let Some(q) = p {
                    if self.op(q).opcode != Opcode::MultiEqual {
                        break;
                    }
                    p = self.op(q).blk_next;
                }
                before = p;
            } else {
                self.op_unlink(op);
                continue;
            }
            let offset = self.vn_overlap_addr(vn, &addr, size);
            self.op_uninsert(op);
            let big = self.new_varnode(size, addr);
            self.vn_mut(big).addlflags |= vaf::ACTIVEHERITAGE;
            let c = self.new_constant(4, offset as u64);
            self.op_set_opcode(op, Opcode::SubPiece);
            self.op_set_all_input(op, &[big, c]);
            self.op_insert(op, bl, before);
            self.vn_mut(vn).addlflags |= vaf::WRITEMASK;
        }
        Ok(())
    }

    /// As `Heritage::bumpDeadcodeDelay`.
    fn bump_deadcode_delay(&mut self, spc: SpaceId) {
        let s = self.space(spc);
        if s.kind != SpaceType::Processor && s.kind != SpaceType::Spacebase {
            return;
        }
        if s.delay != s.deadcode_delay {
            return;
        }
        if self.deadcode_delay_override.contains_key(&spc) {
            return;
        }
        let d = s.deadcode_delay + 1;
        self.deadcode_delay_override.insert(spc, d);
        self.set_restart_pending(true);
    }

    /// As `Heritage::placeMultiequals`.
    fn place_multiequals(&mut self) -> Result<()> {
        let mut read = Vec::new();
        let mut write = Vec::new();
        let mut input = Vec::new();
        let mut remove = Vec::new();
        let mut i = 0;
        while i < self.heritage.disjoint.len() {
            let mut mr = self.heritage.disjoint[i];
            let max = self.h_collect(&mut mr, &mut read, &mut write, &mut input, &mut remove);
            self.heritage.disjoint[i] = mr;
            if mr.size > 4 && max < mr.size {
                if let Some(ni) = self.refinement(i, &read, &write, &input)? {
                    i = ni;
                    let mut mr2 = self.heritage.disjoint[i];
                    self.h_collect(&mut mr2, &mut read, &mut write, &mut input, &mut remove);
                    self.heritage.disjoint[i] = mr2;
                }
            }
            let mr = self.heritage.disjoint[i];
            let size = mr.size;
            if read.is_empty() {
                if write.is_empty() && input.is_empty() {
                    i += 1;
                    continue;
                }
                if self.space(mr.addr.space).kind == SpaceType::Internal
                    || mr.flags & OLD_ADDRESSES != 0
                {
                    i += 1;
                    continue;
                }
            }
            if !remove.is_empty() {
                let r = remove.clone();
                self.remove_revisited_markers(&r, mr.addr, size)?;
            }
            let inp = input.clone();
            self.guard_input(mr.addr, size, &inp)?;
            self.guard(
                mr.addr,
                size,
                mr.flags & NEW_ADDRESSES != 0,
                &mut read,
                &mut write,
            )?;
            let w = write.clone();
            self.calc_multiequals(&w);
            let merge = self.heritage.merge.clone();
            for bl in merge {
                let nin = self.bl(bl).size_in();
                let st = self.block_start(bl);
                let multiop = self.new_op(nin, st);
                let vnout = self.new_varnode_out(size, mr.addr, multiop);
                self.vn_mut(vnout).addlflags |= vaf::ACTIVEHERITAGE;
                self.op_set_opcode(multiop, Opcode::MultiEqual);
                for j in 0..nin {
                    let vnin = self.new_varnode(size, mr.addr);
                    self.op_set_input(multiop, vnin, j);
                }
                self.op_insert_begin(multiop, bl);
            }
            i += 1;
        }
        self.heritage.merge.clear();
        Ok(())
    }

    /// As `Heritage::renameRecurse`, with an explicit stack.
    fn rename(&mut self) -> Result<()> {
        let mut varstack: BTreeMap<Address, Vec<VarnodeId>> = BTreeMap::new();
        let Some(&b0) = self.basic_blocks().first() else {
            return Ok(());
        };
        // Each frame: block, its writes, and how many dominator children
        // have been visited.
        let mut frames: Vec<(BlockId, Vec<VarnodeId>, usize)> = Vec::new();
        let w = self.rename_block(b0, &mut varstack)?;
        frames.push((b0, w, 0));
        while let Some(top) = frames.last_mut() {
            let bl = top.0;
            let i = self.bl(bl).index as usize;
            if top.2 < self.heritage.domchild[i].len() {
                let child = self.heritage.domchild[i][top.2];
                top.2 += 1;
                let w = self.rename_block(child, &mut varstack)?;
                frames.push((child, w, 0));
            } else {
                let (_, writes, _) = frames.pop().unwrap();
                for vn in writes {
                    let a = self.vn(vn).loc;
                    if let Some(st) = varstack.get_mut(&a) {
                        st.pop();
                    }
                }
            }
        }
        self.heritage.disjoint.clear();
        Ok(())
    }

    fn rename_block(
        &mut self,
        bl: BlockId,
        varstack: &mut BTreeMap<Address, Vec<VarnodeId>>,
    ) -> Result<Vec<VarnodeId>> {
        let mut writelist = Vec::new();
        for op in self.block_ops(bl) {
            if self.op(op).opcode != Opcode::MultiEqual {
                for slot in 0..self.op(op).num_input() {
                    let vnin = self.op(op).input(slot);
                    if self.vn(vnin).is_heritage_known() {
                        continue;
                    }
                    if !self.vn(vnin).is_active_heritage() {
                        continue;
                    }
                    self.vn_mut(vnin).addlflags &= !vaf::ACTIVEHERITAGE;
                    let a = self.vn(vnin).loc;
                    let sz = self.vn(vnin).size;
                    let mut vnnew;
                    let empty = varstack.get(&a).map_or(true, |s| s.is_empty());
                    if empty {
                        let nv = self.new_varnode(sz, a);
                        vnnew = self.set_input_varnode(nv)?;
                        varstack.entry(a).or_default().push(vnnew);
                    } else {
                        vnnew = *varstack[&a].last().unwrap();
                    }
                    if self.vn(vnnew).is_written() {
                        let d = self.vn(vnnew).def.unwrap();
                        if self.op(d).opcode == Opcode::Indirect {
                            let iop = self.op(d).input(1);
                            if self.vn(iop).loc.offset as OpId == op {
                                let stlen = varstack[&a].len();
                                if stlen == 1 {
                                    let nv = self.new_varnode(sz, a);
                                    vnnew = self.set_input_varnode(nv)?;
                                    varstack.get_mut(&a).unwrap().insert(0, vnnew);
                                } else {
                                    vnnew = varstack[&a][stlen - 2];
                                }
                            }
                        }
                    }
                    self.op_set_input(op, vnnew, slot);
                    if self.vn(vnin).has_no_descend() {
                        self.delete_varnode(vnin);
                    }
                }
            }
            let Some(vnout) = self.op(op).output else {
                continue;
            };
            if !self.vn(vnout).is_active_heritage() {
                continue;
            }
            self.vn_mut(vnout).addlflags &= !vaf::ACTIVEHERITAGE;
            let a = self.vn(vnout).loc;
            varstack.entry(a).or_default().push(vnout);
            writelist.push(vnout);
        }
        for i in 0..self.bl(bl).size_out() {
            let subbl = self.bl(bl).get_out(i);
            let slot = self.bl(bl).get_out_rev_index(i) as usize;
            for multiop in self.block_ops(subbl) {
                if self.op(multiop).opcode != Opcode::MultiEqual {
                    break;
                }
                let vnin = self.op(multiop).input(slot);
                if self.vn(vnin).is_heritage_known() {
                    continue;
                }
                let a = self.vn(vnin).loc;
                let sz = self.vn(vnin).size;
                let empty = varstack.get(&a).map_or(true, |s| s.is_empty());
                let vnnew = if empty {
                    let nv = self.new_varnode(sz, a);
                    let nv = self.set_input_varnode(nv)?;
                    varstack.entry(a).or_default().push(nv);
                    nv
                } else {
                    *varstack[&a].last().unwrap()
                };
                self.op_set_input(multiop, vnnew, slot);
                if self.vn(vnin).has_no_descend() {
                    self.delete_varnode(vnin);
                }
            }
        }
        Ok(writelist)
    }

    /// As `Heritage::heritage`.
    fn heritage_pass_run(&mut self) -> Result<()> {
        if self.heritage.maxdepth == -1 {
            self.build_adt();
        }
        let glb = self.glb.clone();
        for i in 0..self.heritage.infolist.len() {
            let info = self.heritage.infolist[i].clone();
            let Some(spc) = info.space else { continue };
            if self.heritage.pass < info.delay {
                continue;
            }
            if info.has_call_placeholders {
                self.clear_stack_placeholders();
                self.heritage.infolist[i].has_call_placeholders = false;
            }
            if !info.load_guard_search {
                self.heritage.infolist[i].load_guard_search = true;
            }
            let mut needwarning = false;
            let mut warnvn = None;
            for vn in self.loc_space(spc) {
                if self.vn(vn).gone {
                    continue;
                }
                let v = self.vn(vn);
                if !v.is_written() && v.has_no_descend() && !v.is_unaffected() && !v.is_input() {
                    continue;
                }
                if v.is_write_mask() {
                    continue;
                }
                let (va, vs) = (v.loc, v.size);
                let pass = self.heritage.pass;
                let (start, prev) = self.heritage.gd_add(&glb, va, vs, pass);
                let rsize = self.heritage.globaldisjoint[&start].size;
                if prev == 0 {
                    self.heritage
                        .disjoint_add(&glb, start, rsize, NEW_ADDRESSES);
                } else if prev == 2 {
                    if self.vn(vn).is_heritage_known() {
                        continue;
                    }
                    if self.vn(vn).has_no_descend() {
                        continue;
                    }
                    if !needwarning && info.deadremoved > 0 && !self.is_jumptable_recovery_on() {
                        needwarning = true;
                        self.bump_deadcode_delay(va.space);
                        warnvn = Some(vn);
                    }
                    self.heritage
                        .disjoint_add(&glb, start, rsize, OLD_ADDRESSES);
                } else {
                    self.heritage
                        .disjoint_add(&glb, start, rsize, OLD_ADDRESSES | NEW_ADDRESSES);
                    if !needwarning && info.deadremoved > 0 && !self.is_jumptable_recovery_on() {
                        if self.vn(vn).is_heritage_known() {
                            continue;
                        }
                        needwarning = true;
                        self.bump_deadcode_delay(va.space);
                        warnvn = Some(vn);
                    }
                }
            }
            if needwarning && !self.heritage.infolist[i].warningissued {
                self.heritage.infolist[i].warningissued = true;
                let mut s = String::from("Heritage AFTER dead removal. Example location: ");
                let w = warnvn.unwrap();
                self.print_vn_no_markup(&mut s, w);
                if let Some(&d) = self.vn(w).descend.first() {
                    s.push_str(" : ");
                    let a = self.op(d).addr();
                    self.glb.print_raw_addr(&mut s, &a);
                }
                self.warning_header(&s);
            }
        }
        self.place_multiequals()?;
        self.rename()?;
        self.heritage.pass += 1;
        Ok(())
    }
}
