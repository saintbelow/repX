// Ported from Ghidra 12.0.3's op.hh and op.cc (PcodeOp's analysis methods
// and PieceNode) and block.cc's FlowBlock::findCommonBlock (Apache-2.0);
// see third_party/ghidra/NOTICE.
//! What a p-code operation can say about itself: which bits of its output
//! can be nonzero, whether it computes the same value as another op, its
//! order relative to another, and folding it when its inputs are constant.

use crate::address::*;
use crate::funcdata::{Funcdata, Result};
use crate::ir::*;
use crate::opbehavior::{evaluate_binary, evaluate_ternary, evaluate_unary, EvalError};
use repx_core::pcode::Opcode;

/// `PcodeOp::getEvalType` values.
pub const EVAL_UNARY: u32 = of::UNARY;
pub const EVAL_BINARY: u32 = of::BINARY;
pub const EVAL_SPECIAL: u32 = of::SPECIAL;
pub const EVAL_TERNARY: u32 = of::TERNARY;

impl PcodeOp {
    pub fn eval_type(&self) -> u32 {
        self.flags & (of::UNARY | of::BINARY | of::SPECIAL | of::TERNARY)
    }
    pub fn is_assignment(&self) -> bool {
        self.output.is_some()
    }
    pub fn out(&self) -> VarnodeId {
        self.output.expect("op has no output")
    }
}

impl Funcdata {
    /// The opcode of an op (`PcodeOp::code`).
    pub fn code(&self, op: OpId) -> Opcode {
        self.op(op).opcode
    }

    /// Input `i` of `op`.
    pub fn inp(&self, op: OpId, i: usize) -> VarnodeId {
        self.op(op).input(i)
    }

    /// The output of `op`, which must have one.
    pub fn outp(&self, op: OpId) -> VarnodeId {
        self.op(op).out()
    }

    /// The op writing `vn`, if any.
    pub fn def(&self, vn: VarnodeId) -> Option<OpId> {
        let v = self.vn(vn);
        if v.is_written() {
            v.def
        } else {
            None
        }
    }

    /// The op writing `vn` if it is written by an op with opcode `opc`.
    pub fn def_code(&self, vn: VarnodeId, opc: Opcode) -> Option<OpId> {
        self.def(vn).filter(|&d| self.code(d) == opc)
    }

    pub fn is_const(&self, vn: VarnodeId) -> bool {
        self.vn(vn).is_constant()
    }

    /// The offset of a varnode (its value, for a constant).
    pub fn off(&self, vn: VarnodeId) -> u64 {
        self.vn(vn).loc.offset
    }

    pub fn size(&self, vn: VarnodeId) -> i32 {
        self.vn(vn).size
    }

    /// `Varnode::getNZMask`.
    pub fn nzm(&self, vn: VarnodeId) -> u64 {
        self.vn(vn).nzm
    }

    /// Is input `i` of `op` the constant `val`?
    pub fn in_is_const(&self, op: OpId, i: usize, val: u64) -> bool {
        let v = self.inp(op, i);
        self.is_const(v) && self.off(v) == val
    }

    /// As `PcodeOp::getNZMaskLocal`.
    pub fn get_nz_mask_local(&self, op: OpId, cliploop: bool) -> u64 {
        use Opcode::*;
        let o = self.op(op);
        let size = self.size(o.out());
        let fullmask = calc_mask(size);
        let in_nzm = |i: usize| self.nzm(o.input(i));
        let in_const = |i: usize| self.is_const(o.input(i));
        let in_off = |i: usize| self.off(o.input(i));
        let in_size = |i: usize| self.size(o.input(i));
        match o.opcode {
            IntEqual | IntNotEqual | IntSLess | IntSLessEqual | IntLess | IntLessEqual
            | IntCarry | IntSCarry | IntSBorrow | BoolNegate | BoolXor | BoolAnd | BoolOr
            | FloatEqual | FloatNotEqual | FloatLess | FloatLessEqual | FloatNan => 1,
            Copy | IntZext => in_nzm(0),
            IntSext => sign_extend(in_nzm(0), in_size(0), size),
            IntXor | IntOr => {
                let mut r = in_nzm(0);
                if r != fullmask {
                    r |= in_nzm(1);
                }
                r
            }
            IntAnd => {
                let mut r = in_nzm(0);
                if r != 0 {
                    r &= in_nzm(1);
                }
                r
            }
            IntLeft => {
                if !in_const(1) {
                    fullmask
                } else {
                    let sa = in_off(1) as i32 as i64;
                    pcode_left(in_nzm(0), sa) & fullmask
                }
            }
            IntRight => {
                if !in_const(1) {
                    fullmask
                } else {
                    let sz1 = in_size(0);
                    let sa = in_off(1) as i32;
                    let mut r = pcode_right(in_nzm(0), sa as i64);
                    if sz1 > 8 {
                        if sa >= 8 * sz1 {
                            r = 0;
                        } else if sa >= 64 {
                            r = calc_mask(sz1 - 8);
                            r = r.wrapping_shr((sa - 64) as u32);
                        } else {
                            let tmp = u64::MAX.wrapping_shl((64 - sa) as u32);
                            r |= tmp;
                        }
                    }
                    r
                }
            }
            IntSRight => {
                if !in_const(1) || size > 8 {
                    fullmask
                } else {
                    let sa = in_off(1) as i32 as i64;
                    let r = in_nzm(0);
                    if r & (fullmask ^ (fullmask >> 1)) == 0 {
                        pcode_right(r, sa)
                    } else {
                        pcode_right(r, sa) | (fullmask.wrapping_shr(sa as u32) ^ fullmask)
                    }
                }
            }
            IntDiv => {
                let mut r = coveringmask(in_nzm(0));
                if in_const(1) {
                    let sa = mostsigbit_set(in_nzm(1));
                    if sa != -1 {
                        r >>= sa;
                    }
                }
                r
            }
            IntRem => coveringmask(in_nzm(1).wrapping_sub(1)),
            PopCount => coveringmask(popcount(in_nzm(0)) as u64) & fullmask,
            LzCount => coveringmask((in_size(0) * 8) as u64) & fullmask,
            SubPiece => {
                let mut r = in_nzm(0);
                let sz1 = in_off(1) as i32;
                if in_size(0) <= 8 {
                    if (0..8).contains(&sz1) {
                        r >>= 8 * sz1;
                    } else {
                        r = 0;
                    }
                } else if (0..8).contains(&sz1) {
                    r >>= 8 * sz1;
                    if sz1 > 0 {
                        r |= fullmask.wrapping_shl((8 * (8 - sz1)) as u32);
                    }
                } else {
                    r = fullmask;
                }
                r & fullmask
            }
            Piece => {
                let sa = in_size(1);
                let mut r = in_nzm(0);
                r = if sa < 8 { r << (8 * sa) } else { 0 };
                r | in_nzm(1)
            }
            IntMult => {
                let val = in_nzm(0);
                let r = in_nzm(1);
                if size > 8 {
                    fullmask
                } else {
                    let sz1 = mostsigbit_set(val);
                    let sz2 = mostsigbit_set(r);
                    if sz1 == -1 || sz2 == -1 {
                        0
                    } else {
                        let l1 = leastsigbit_set(val);
                        let l2 = leastsigbit_set(r);
                        let sa = l1 + l2;
                        if sa >= 8 * size {
                            0
                        } else {
                            let s1 = sz1 - l1 + 1;
                            let s2 = sz2 - l2 + 1;
                            let mut total = s1 + s2;
                            if s1 == 1 || s2 == 1 {
                                total -= 1;
                            }
                            let mut m = fullmask;
                            if total < 8 * size {
                                m >>= 8 * size - total;
                            }
                            (m << sa) & fullmask
                        }
                    }
                }
            }
            IntAdd => {
                let mut r = in_nzm(0);
                if r != fullmask {
                    r |= in_nzm(1);
                    r |= r << 1;
                    r &= fullmask;
                }
                r
            }
            MultiEqual => {
                if o.num_input() == 0 {
                    fullmask
                } else {
                    let mut r = 0;
                    let parent = o.parent;
                    for i in 0..o.num_input() {
                        if cliploop {
                            if let Some(p) = parent {
                                if self.bl(p).is_loop_in(i) {
                                    continue;
                                }
                            }
                        }
                        r |= in_nzm(i);
                    }
                    r
                }
            }
            Call | CallInd | CPoolRef => {
                if o.is_calculated_bool() {
                    1
                } else {
                    fullmask
                }
            }
            _ => fullmask,
        }
    }

    /// As `FlowBlock::findCommonBlock`: the nearest common dominator.
    pub fn find_common_block(&self, bl1: BlockId, bl2: BlockId) -> Option<BlockId> {
        let mut marked: Vec<BlockId> = Vec::new();
        let is_mark = |m: &Vec<BlockId>, b: BlockId| m.contains(&b);
        let mut b1 = Some(bl1);
        let mut b2 = Some(bl2);
        loop {
            let Some(c2) = b2 else {
                while let Some(c1) = b1 {
                    if is_mark(&marked, c1) {
                        return Some(c1);
                    }
                    b1 = self.bl(c1).immed_dom;
                }
                return None;
            };
            let Some(c1) = b1 else {
                let mut b = Some(c2);
                while let Some(c) = b {
                    if is_mark(&marked, c) {
                        return Some(c);
                    }
                    b = self.bl(c).immed_dom;
                }
                return None;
            };
            if is_mark(&marked, c1) {
                return Some(c1);
            }
            marked.push(c1);
            if is_mark(&marked, c2) {
                return Some(c2);
            }
            marked.push(c2);
            b1 = self.bl(c1).immed_dom;
            b2 = self.bl(c2).immed_dom;
        }
    }

    /// As `PcodeOp::compareOrder`: -1 if `a` executes first, 1 if `b`
    /// does, 0 if neither dominates.
    pub fn compare_order(&self, a: OpId, b: OpId) -> i32 {
        let (pa, pb) = (self.op(a).parent, self.op(b).parent);
        if pa == pb {
            return if self.op(a).order < self.op(b).order {
                -1
            } else {
                1
            };
        }
        let (Some(pa), Some(pb)) = (pa, pb) else {
            return 0;
        };
        let common = self.find_common_block(pa, pb);
        if common == Some(pa) {
            return -1;
        }
        if common == Some(pb) {
            return 1;
        }
        0
    }

    /// As `PcodeOp::isCollapsible`.
    pub fn is_collapsible(&self, op: OpId) -> bool {
        let o = self.op(op);
        if o.flags & of::NOCOLLAPSE != 0 {
            return false;
        }
        let Some(out) = o.output else { return false };
        if o.inrefs.is_empty() {
            return false;
        }
        for i in 0..o.num_input() {
            if !self.is_const(o.input(i)) {
                return false;
            }
        }
        self.size(out) <= 8
    }

    /// As `PcodeOp::collapse`: the constant an op with constant inputs
    /// computes, and whether an input carried a symbol.
    pub fn collapse(&self, op: OpId) -> Result<(u64, bool)> {
        let o = self.op(op);
        let vn0 = o.input(0);
        let mut marked = self.vn(vn0).mapentry.is_some();
        let out = self.size(o.out());
        let r = match o.eval_type() {
            EVAL_UNARY => evaluate_unary(o.opcode, out, self.size(vn0), self.off(vn0)),
            EVAL_BINARY => {
                let vn1 = o.input(1);
                if self.vn(vn1).mapentry.is_some() {
                    marked = true;
                }
                evaluate_binary(o.opcode, out, self.size(vn0), self.off(vn0), self.off(vn1))
            }
            _ => return Err("Invalid constant collapse".into()),
        };
        match r {
            Ok(v) => Ok((v, marked)),
            Err(EvalError::DivideByZero) => Err("Divide by 0".into()),
            Err(EvalError::Unimplemented) => Err(format!(
                "Unary emulation unimplemented for {}",
                crate::typeop::name(o.opcode)
            )
            .into()),
        }
    }

    /// As `PcodeOp::executeSimple`: `None` on an evaluation error.
    pub fn execute_simple(&self, op: OpId, vals: &[u64]) -> Result<Option<u64>> {
        let o = self.op(op);
        let out = self.size(o.out());
        let s0 = self.size(o.input(0));
        let r = match o.eval_type() {
            EVAL_UNARY => evaluate_unary(o.opcode, out, s0, vals[0]),
            EVAL_BINARY => evaluate_binary(o.opcode, out, s0, vals[0], vals[1]),
            EVAL_TERNARY => evaluate_ternary(o.opcode, out, vals[0], vals[1], vals[2]),
            _ => {
                return Err(
                    format!("Cannot perform simple execution of {}", o.opcode.name()).into(),
                )
            }
        };
        Ok(r.ok())
    }

    /// As `PcodeOp::getCseHash`.
    pub fn get_cse_hash(&self, op: OpId) -> u32 {
        let o = self.op(op);
        if o.eval_type() & (of::UNARY | of::BINARY) == 0 {
            return 0;
        }
        if o.opcode == Opcode::Copy {
            return 0;
        }
        let mut hash: u32 = ((self.size(o.out()) as u32) << 8) | (o.opcode as u32);
        for i in 0..o.num_input() {
            let vn = o.input(i);
            hash = hash.rotate_left(8);
            if self.is_const(vn) {
                hash ^= self.off(vn) as u32;
            } else {
                hash ^= self.vn(vn).create_index;
            }
        }
        hash
    }

    /// As `PcodeOp::isCseMatch`.
    pub fn is_cse_match(&self, a: OpId, b: OpId) -> bool {
        let (oa, ob) = (self.op(a), self.op(b));
        if oa.eval_type() & (of::UNARY | of::BINARY) == 0 {
            return false;
        }
        if ob.eval_type() & (of::UNARY | of::BINARY) == 0 {
            return false;
        }
        if self.size(oa.out()) != self.size(ob.out()) {
            return false;
        }
        if oa.opcode != ob.opcode {
            return false;
        }
        if oa.opcode == Opcode::Copy {
            return false;
        }
        if oa.num_input() != ob.num_input() {
            return false;
        }
        for i in 0..oa.num_input() {
            let (v1, v2) = (oa.input(i), ob.input(i));
            if v1 == v2 {
                continue;
            }
            if self.is_const(v1) && self.is_const(v2) && self.off(v1) == self.off(v2) {
                continue;
            }
            return false;
        }
        true
    }

    /// As `PcodeOp::nextOp`: following flow out of the block while there
    /// is only one way to go.
    pub fn next_op(&self, op: OpId) -> Option<OpId> {
        let mut p = self.op(op).parent?;
        let mut it = self.op(op).blk_next;
        let mut guard = 0;
        while it.is_none() {
            let b = self.bl(p);
            if b.size_out() != 1 && b.size_out() != 2 {
                return None;
            }
            p = b.get_out(0);
            it = self.bl(p).ops.head;
            guard += 1;
            if guard > 100000 {
                return None;
            }
        }
        it
    }

    /// As `PcodeOp::previousOp`.
    pub fn previous_op(&self, op: OpId) -> Option<OpId> {
        self.op(op).blk_prev
    }

    /// As `PcodeOp::getRepeatSlot`: which slot of `op` the descendant at
    /// position `pos` of `vn`'s list reads, when `op` reads `vn` more than
    /// once.
    pub fn get_repeat_slot(&self, op: OpId, vn: VarnodeId, first_slot: usize, pos: usize) -> i32 {
        let mut count = 1;
        for &d in &self.vn(vn).descend[..pos] {
            if d == op {
                count += 1;
            }
        }
        if count == 1 {
            return first_slot as i32;
        }
        let mut recount = 1;
        let o = self.op(op);
        for (i, r) in o.inrefs.iter().enumerate().skip(first_slot + 1) {
            if *r == Some(vn) {
                recount += 1;
                if recount == count {
                    return i as i32;
                }
            }
        }
        -1
    }

    /// As `PcodeOp::isMoveable`: can `op` move to just after `point`
    /// (within one block)?
    pub fn is_moveable(&self, op: OpId, point: OpId) -> bool {
        if op == point {
            return true;
        }
        let o = self.op(op);
        let mut moving_load = false;
        if o.eval_type() == EVAL_SPECIAL {
            if o.opcode == Opcode::Load {
                moving_load = true;
            } else {
                return false;
            }
        }
        if o.parent != self.op(point).parent {
            return false;
        }
        if let Some(out) = o.output {
            for &r in &self.vn(out).descend {
                if self.op(r).parent != o.parent {
                    continue;
                }
                if self.op(r).order <= self.op(point).order {
                    return false;
                }
            }
        }
        let mut cross_calls = false;
        if o.eval_type() != EVAL_SPECIAL {
            if let Some(out) = o.output {
                if !self.vn(out).is_addr_tied() && !self.vn(out).is_persist() {
                    let all = (0..o.num_input()).all(|i| {
                        let v = self.vn(o.input(i));
                        !v.is_addr_tied() && !v.is_persist()
                    });
                    if all {
                        cross_calls = true;
                    }
                }
            }
        }
        let tied: Vec<VarnodeId> = (0..o.num_input())
            .map(|i| o.input(i))
            .filter(|&v| self.vn(v).is_addr_tied())
            .collect();
        let mut it = o.blk_next;
        loop {
            let Some(cur) = it else { return false };
            let c = self.op(cur);
            if c.eval_type() == EVAL_SPECIAL {
                match c.opcode {
                    Opcode::Load => {
                        if let Some(out) = o.output {
                            if self.vn(out).is_addr_tied() {
                                return false;
                            }
                        }
                    }
                    Opcode::Store => {
                        if moving_load {
                            return false;
                        }
                        if !tied.is_empty() {
                            return false;
                        }
                        if let Some(out) = o.output {
                            if self.vn(out).is_addr_tied() {
                                return false;
                            }
                        }
                    }
                    Opcode::Indirect | Opcode::SegmentOp | Opcode::CPoolRef => {}
                    Opcode::Call | Opcode::CallInd | Opcode::New => {
                        if !cross_calls {
                            return false;
                        }
                    }
                    _ => return false,
                }
            }
            if let Some(cout) = c.output {
                if moving_load && self.vn(cout).is_addr_tied() {
                    return false;
                }
                for &t in &tied {
                    if self.vn_overlap(t, cout) >= 0 {
                        return false;
                    }
                    if self.vn_overlap(cout, t) >= 0 {
                        return false;
                    }
                }
            }
            if cur == point {
                break;
            }
            it = c.blk_next;
        }
        true
    }

    /// The op an INDIRECT's second input points at
    /// (`PcodeOp::getOpFromConst`).
    pub fn iop_target(&self, vn: VarnodeId) -> Option<OpId> {
        let v = self.vn(vn);
        if v.loc.space == self.glb.spaces.iop {
            Some(v.loc.offset as OpId)
        } else {
            None
        }
    }
}

/// A node of a CONCAT tree (`PieceNode`).
#[derive(Clone, Copy, Debug)]
pub struct PieceNode {
    pub pieceop: OpId,
    pub slot: usize,
    pub type_offset: i32,
    pub leaf: bool,
}

impl Funcdata {
    /// As `PieceNode::isLeaf`.
    pub fn piece_is_leaf(&self, root: VarnodeId, vn: VarnodeId, rel_offset: i32) -> bool {
        if self.vn(vn).is_mapped() && self.vn(root).mapentry != self.vn(vn).mapentry {
            return true;
        }
        let Some(def) = self.def(vn) else {
            return true;
        };
        if self.code(def) != Opcode::Piece {
            return true;
        }
        if self.vn(vn).lone_descend().is_none() {
            return true;
        }
        if self.vn(vn).is_addr_tied() {
            let addr = self.glb.spaces.add(&self.vn(root).loc, rel_offset as i64);
            if self.vn(vn).loc != addr {
                return true;
            }
        }
        false
    }

    /// As `PieceNode::findRoot`.
    pub fn piece_find_root(&self, mut vn: VarnodeId) -> VarnodeId {
        let mut guard = 0;
        while self.vn(vn).is_proto_partial() || self.vn(vn).is_addr_tied() {
            let mut piece_op: Option<OpId> = None;
            for &op in &self.vn(vn).descend {
                if self.code(op) != Opcode::Piece {
                    continue;
                }
                let Some(slot) = self.op(op).slot(vn) else {
                    continue;
                };
                let mut addr = self.vn(self.outp(op)).loc;
                if self.space(addr.space).is_big_endian() == (slot == 1) {
                    let other = self.inp(op, 1 - slot);
                    addr = self.glb.spaces.add(&addr, self.size(other) as i64);
                }
                addr = self.glb.renormalize(addr, self.size(vn));
                if addr == self.vn(vn).loc {
                    match piece_op {
                        Some(p) => {
                            if self.compare_order(op, p) != 0 {
                                piece_op = Some(op);
                            }
                        }
                        None => piece_op = Some(op),
                    }
                }
            }
            let Some(p) = piece_op else { break };
            vn = self.outp(p);
            guard += 1;
            if guard > 10000 {
                break;
            }
        }
        vn
    }

    /// As `PieceNode::gatherPieces`.
    pub fn piece_gather(
        &self,
        stack: &mut Vec<PieceNode>,
        root: VarnodeId,
        op: OpId,
        base_offset: i32,
        root_offset: i32,
    ) {
        if stack.len() > 10000 {
            return;
        }
        for i in 0..2 {
            let vn = self.inp(op, i);
            let be = self.space(self.vn(root).loc.space).is_big_endian();
            let offset = if be == (i == 1) {
                base_offset + self.size(self.inp(op, 1 - i))
            } else {
                base_offset
            };
            let res = self.piece_is_leaf(root, vn, offset - root_offset);
            stack.push(PieceNode {
                pieceop: op,
                slot: i,
                type_offset: offset,
                leaf: res,
            });
            if !res {
                let d = self.def(vn).unwrap();
                self.piece_gather(stack, root, d, offset, root_offset);
            }
        }
    }
}
