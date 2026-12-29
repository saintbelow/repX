// Ported from Ghidra 12.0.3's transform.hh, transform.cc, subflow.cc's
// LaneDivide, coreaction.cc's ActionLaneDivide and architecture.cc's
// laned register records (Apache-2.0); see third_party/ghidra/NOTICE.
//! Splitting a big register into lanes: when a vector register (XMM0) is
//! only ever used a lane at a time, its data flow is rewritten lane by lane
//! (`LaneDivide`), through Ghidra's placeholder transform
//! (`TransformManager`), so the decompiler sees each lane as a value.

use crate::address::*;
use crate::funcdata::{Funcdata, Result};
use crate::ir::*;
use repx_core::pcode::Opcode;
use std::collections::BTreeMap;

/// Sizes a register of one size may be split into (`LanedRegister`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LanedRegister {
    pub whole_size: i32,
    pub size_bit_mask: u32,
}

impl LanedRegister {
    pub fn add_lane_size(&mut self, sz: i32) {
        self.size_bit_mask |= 1 << sz;
    }
    pub fn allowed_lane(&self, sz: i32) -> bool {
        (0..32).contains(&sz) && self.size_bit_mask & (1 << sz) != 0
    }
    /// The lane sizes, smallest first.
    pub fn sizes(&self) -> Vec<i32> {
        (0..32)
            .filter(|s| self.size_bit_mask & (1 << s) != 0)
            .collect()
    }
    /// As `LanedRegister::parseSizes`.
    pub fn parse_sizes(
        register_size: i32,
        lane_sizes: &str,
    ) -> std::result::Result<LanedRegister, String> {
        let mut r = LanedRegister {
            whole_size: register_size,
            size_bit_mask: 0,
        };
        for v in lane_sizes.split(',') {
            let sz = crate::arch::read_int(v.trim())
                .map(|x| x as i64)
                .unwrap_or(-1);
            if !(0..=16).contains(&sz) {
                return Err(format!("Bad lane size: {v}"));
            }
            r.add_lane_size(sz as i32);
        }
        Ok(r)
    }
}

/// Where each lane sits (`LaneDescription`).
#[derive(Clone, Debug)]
pub struct LaneDescription {
    whole_size: i32,
    lane_size: Vec<i32>,
    lane_position: Vec<i32>,
}

impl LaneDescription {
    pub fn new(orig_size: i32, sz: i32) -> LaneDescription {
        let n = orig_size / sz;
        LaneDescription {
            whole_size: orig_size,
            lane_size: vec![sz; n as usize],
            lane_position: (0..n).map(|i| i * sz).collect(),
        }
    }
    fn num_lanes(&self) -> i32 {
        self.lane_size.len() as i32
    }
    fn size(&self, i: i32) -> i32 {
        self.lane_size[i as usize]
    }
    fn position(&self, i: i32) -> i32 {
        self.lane_position[i as usize]
    }
    /// As `LaneDescription::getBoundary`.
    fn boundary(&self, byte_pos: i32) -> i32 {
        if byte_pos < 0 || byte_pos > self.whole_size {
            return -1;
        }
        if byte_pos == self.whole_size {
            return self.lane_position.len() as i32;
        }
        match self.lane_position.binary_search(&byte_pos) {
            Ok(k) => k as i32,
            Err(_) => -1,
        }
    }
    fn restriction(&self, skip: i32, byte_pos: i32, size: i32) -> Option<(i32, i32)> {
        let res_skip = self.boundary(self.position(skip) + byte_pos);
        if res_skip < 0 {
            return None;
        }
        let fin = self.boundary(self.position(skip) + byte_pos + size);
        if fin < 0 {
            return None;
        }
        let n = fin - res_skip;
        (n != 0).then_some((n, res_skip))
    }
    fn extension(&self, skip: i32, byte_pos: i32, size: i32) -> Option<(i32, i32)> {
        let res_skip = self.boundary(self.position(skip) - byte_pos);
        if res_skip < 0 {
            return None;
        }
        let fin = self.boundary(self.position(skip) - byte_pos + size);
        if fin < 0 {
            return None;
        }
        let n = fin - res_skip;
        (n != 0).then_some((n, res_skip))
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum VarType {
    Piece,
    Preexisting,
    NormalTemp,
    PieceTemp,
    Constant,
    ConstantIop,
}

const SPLIT_TERMINATOR: u32 = 1;
const INPUT_DUPLICATE: u32 = 2;

/// A placeholder for a new varnode (`TransformVar`).
#[derive(Clone, Debug)]
struct TVar {
    vn: Option<VarnodeId>,
    replacement: Option<VarnodeId>,
    kind: VarType,
    flags: u32,
    byte_size: i32,
    val: u64,
    def: Option<usize>,
}

const OP_REPLACEMENT: u32 = 1;
const OP_PREEXISTING: u32 = 2;
const INDIRECT_CREATION: u32 = 4;
const INDIRECT_CREATION_POSSIBLE_OUT: u32 = 8;

/// A placeholder for a new op (`TransformOp`).
#[derive(Clone, Debug)]
struct TOp {
    op: OpId,
    replacement: Option<OpId>,
    opc: Opcode,
    special: u32,
    output: Option<usize>,
    input: Vec<Option<usize>>,
    follow: Option<usize>,
}

/// As `TransformManager` with `LaneDivide`.
struct LaneDivide {
    vars: Vec<TVar>,
    /// Splits of original varnodes, by creation index: first var and count.
    piece_map: BTreeMap<u32, (usize, usize)>,
    /// Vars from newUnique/newConstant/newIop, in creation order.
    new_vars: Vec<usize>,
    ops: Vec<TOp>,
    description: LaneDescription,
    work: Vec<(usize, i32, i32)>,
    allow_subpiece_terminator: bool,
}

impl LaneDivide {
    fn var(&mut self, v: TVar) -> usize {
        self.vars.push(v);
        self.vars.len() - 1
    }

    fn init(kind: VarType, vn: Option<VarnodeId>, _bits: i32, bytes: i32, val: u64) -> TVar {
        TVar {
            vn,
            replacement: None,
            kind,
            flags: 0,
            byte_size: bytes,
            val,
            def: None,
        }
    }

    fn preserve_address(fd: &Funcdata, vn: VarnodeId, lsb_offset: i32) -> bool {
        if lsb_offset & 7 != 0 {
            return false;
        }
        fd.space(fd.vn(vn).loc.space).kind != SpaceType::Internal
    }

    fn new_preexisting(&mut self, fd: &Funcdata, vn: VarnodeId) -> usize {
        let sz = fd.vn(vn).size;
        let mut v = Self::init(VarType::Preexisting, Some(vn), sz * 8, sz, 0);
        v.flags = SPLIT_TERMINATOR;
        let k = self.var(v);
        self.piece_map.insert(fd.vn(vn).create_index, (k, 1));
        k
    }

    fn new_unique(&mut self, size: i32) -> usize {
        let k = self.var(Self::init(VarType::NormalTemp, None, size * 8, size, 0));
        self.new_vars.push(k);
        k
    }

    fn new_constant(&mut self, size: i32, lsb_offset: i32, val: u64) -> usize {
        let v = pcode_right(val, lsb_offset as i64) & calc_mask(size);
        let k = self.var(Self::init(VarType::Constant, None, size * 8, size, v));
        self.new_vars.push(k);
        k
    }

    fn new_iop(&mut self, fd: &Funcdata, vn: VarnodeId) -> usize {
        let (sz, off) = (fd.vn(vn).size, fd.vn(vn).loc.offset);
        let k = self.var(Self::init(VarType::ConstantIop, None, sz * 8, sz, off));
        self.new_vars.push(k);
        k
    }

    fn new_split(&mut self, fd: &Funcdata, vn: VarnodeId, num_lanes: i32, start: i32) -> usize {
        let base_bit = self.description.position(start) * 8;
        let first = self.vars.len();
        for i in 0..num_lanes {
            let bitpos = self.description.position(start + i) * 8 - base_bit;
            let bs = self.description.size(start + i);
            let v = if fd.vn(vn).is_constant() {
                let val = if bitpos < 64 {
                    (fd.vn(vn).loc.offset >> bitpos) & calc_mask(bs)
                } else {
                    0
                };
                Self::init(VarType::Constant, Some(vn), bs * 8, bs, val)
            } else {
                let t = if Self::preserve_address(fd, vn, bitpos) {
                    VarType::Piece
                } else {
                    VarType::PieceTemp
                };
                Self::init(t, Some(vn), bs * 8, bs, bitpos as u64)
            };
            self.vars.push(v);
        }
        self.vars[first + num_lanes as usize - 1].flags = SPLIT_TERMINATOR;
        self.piece_map
            .insert(fd.vn(vn).create_index, (first, num_lanes as usize));
        first
    }

    fn get_preexisting(&mut self, fd: &Funcdata, vn: VarnodeId) -> usize {
        if fd.vn(vn).is_constant() {
            let (s, o) = (fd.vn(vn).size, fd.vn(vn).loc.offset);
            return self.new_constant(s, 0, o);
        }
        if let Some(&(k, _)) = self.piece_map.get(&fd.vn(vn).create_index) {
            return k;
        }
        self.new_preexisting(fd, vn)
    }

    fn get_split(&mut self, fd: &Funcdata, vn: VarnodeId, num_lanes: i32, start: i32) -> usize {
        if let Some(&(k, _)) = self.piece_map.get(&fd.vn(vn).create_index) {
            return k;
        }
        self.new_split(fd, vn, num_lanes, start)
    }

    fn new_op_replace(&mut self, n: usize, opc: Opcode, op: OpId) -> usize {
        self.ops.push(TOp {
            op,
            replacement: None,
            opc,
            special: OP_REPLACEMENT,
            output: None,
            input: vec![None; n],
            follow: None,
        });
        self.ops.len() - 1
    }

    fn new_op(&mut self, n: usize, opc: Opcode, follow: usize) -> usize {
        let op = self.ops[follow].op;
        self.ops.push(TOp {
            op,
            replacement: None,
            opc,
            special: 0,
            output: None,
            input: vec![None; n],
            follow: Some(follow),
        });
        self.ops.len() - 1
    }

    fn new_preexisting_op(&mut self, n: usize, opc: Opcode, op: OpId) -> usize {
        self.ops.push(TOp {
            op,
            replacement: None,
            opc,
            special: OP_PREEXISTING,
            output: None,
            input: vec![None; n],
            follow: None,
        });
        self.ops.len() - 1
    }

    fn set_in(&mut self, rop: usize, rvn: usize, slot: usize) {
        self.ops[rop].input[slot] = Some(rvn);
    }

    fn set_out(&mut self, rop: usize, rvn: usize) {
        self.ops[rop].output = Some(rvn);
        self.vars[rvn].def = Some(rop);
    }

    /// As `LaneDivide::setReplacement`.
    fn set_replacement(
        &mut self,
        fd: &mut Funcdata,
        vn: VarnodeId,
        num_lanes: i32,
        skip: i32,
    ) -> Option<usize> {
        if fd.vn(vn).is_mark() {
            return Some(self.get_split(fd, vn, num_lanes, skip));
        }
        if fd.vn(vn).is_constant() {
            return Some(self.new_split(fd, vn, num_lanes, skip));
        }
        if fd.vn(vn).is_type_lock() {
            // Locked primitive types and structures are not split; data
            // types are not attached to varnodes yet.
        }
        fd.vn_mut(vn).flags |= vf::MARK;
        let res = self.new_split(fd, vn, num_lanes, skip);
        if !fd.vn(vn).is_free() {
            self.work.push((res, num_lanes, skip));
        }
        Some(res)
    }

    fn build_unary(&mut self, opc: Opcode, op: OpId, inv: usize, outv: usize, n: i32) {
        for i in 0..n as usize {
            let rop = self.new_op_replace(1, opc, op);
            self.set_out(rop, outv + i);
            self.set_in(rop, inv + i, 0);
        }
    }

    fn build_binary(&mut self, opc: Opcode, op: OpId, in0: usize, in1: usize, outv: usize, n: i32) {
        for i in 0..n as usize {
            let rop = self.new_op_replace(2, opc, op);
            self.set_out(rop, outv + i);
            self.set_in(rop, in0 + i, 0);
            self.set_in(rop, in1 + i, 1);
        }
    }

    fn build_piece(&mut self, fd: &mut Funcdata, op: OpId, outv: usize, n: i32, skip: i32) -> bool {
        let (hi, lo) = (fd.op(op).input(0), fd.op(op).input(1));
        let (losz, hisz) = (fd.vn(lo).size, fd.vn(hi).size);
        let Some((hl, hs)) = self.description.restriction(skip, losz, hisz) else {
            return false;
        };
        let Some((ll, ls)) = self.description.restriction(skip, 0, losz) else {
            return false;
        };
        if hl == 1 {
            let h = self.get_preexisting(fd, hi);
            let rop = self.new_op_replace(1, Opcode::Copy, op);
            self.set_in(rop, h, 0);
            self.set_out(rop, outv + (n - 1) as usize);
        } else {
            let Some(h) = self.set_replacement(fd, hi, hl, hs) else {
                return false;
            };
            let start = n - hl;
            for i in 0..hl {
                let rop = self.new_op_replace(1, Opcode::Copy, op);
                self.set_in(rop, h + i as usize, 0);
                self.set_out(rop, outv + (start + i) as usize);
            }
        }
        if ll == 1 {
            let l = self.get_preexisting(fd, lo);
            let rop = self.new_op_replace(1, Opcode::Copy, op);
            self.set_in(rop, l, 0);
            self.set_out(rop, outv);
        } else {
            let Some(l) = self.set_replacement(fd, lo, ll, ls) else {
                return false;
            };
            for i in 0..ll as usize {
                let rop = self.new_op_replace(1, Opcode::Copy, op);
                self.set_in(rop, l + i, 0);
                self.set_out(rop, outv + i);
            }
        }
        true
    }

    fn build_multiequal(
        &mut self,
        fd: &mut Funcdata,
        op: OpId,
        outv: usize,
        n: i32,
        skip: i32,
    ) -> bool {
        let num_in = fd.op(op).num_input();
        let mut sets = Vec::new();
        for i in 0..num_in {
            let v = fd.op(op).input(i);
            let Some(s) = self.set_replacement(fd, v, n, skip) else {
                return false;
            };
            sets.push(s);
        }
        for i in 0..n as usize {
            let rop = self.new_op_replace(num_in, Opcode::MultiEqual, op);
            self.set_out(rop, outv + i);
            for (j, s) in sets.iter().enumerate() {
                self.set_in(rop, s + i, j);
            }
        }
        true
    }

    fn build_indirect(
        &mut self,
        fd: &mut Funcdata,
        op: OpId,
        outv: usize,
        n: i32,
        skip: i32,
    ) -> bool {
        let v0 = fd.op(op).input(0);
        let Some(inv) = self.set_replacement(fd, v0, n, skip) else {
            return false;
        };
        for i in 0..n as usize {
            let rop = self.new_op_replace(2, Opcode::Indirect, op);
            self.set_out(rop, outv + i);
            self.set_in(rop, inv + i, 0);
            let v1 = fd.op(op).input(1);
            let iop = self.new_iop(fd, v1);
            self.set_in(rop, iop, 1);
            // inheritIndirect
            if fd.op(op).is_indirect_creation() {
                let i0 = fd.op(op).input(0);
                let zero = fd.vn(i0).flags & (vf::INDIRECT_CREATION | vf::CONSTANT)
                    == vf::INDIRECT_CREATION | vf::CONSTANT;
                self.ops[rop].special |= if zero {
                    INDIRECT_CREATION
                } else {
                    INDIRECT_CREATION_POSSIBLE_OUT
                };
            }
        }
        true
    }

    fn build_load_store(
        &mut self,
        fd: &mut Funcdata,
        op: OpId,
        outv: Option<usize>,
        n: i32,
        skip: i32,
    ) -> bool {
        let is_store = fd.op(op).opcode == Opcode::Store;
        let inv = if is_store {
            let v2 = fd.op(op).input(2);
            match self.set_replacement(fd, v2, n, skip) {
                Some(x) => Some(x),
                None => return false,
            }
        } else {
            None
        };
        let c = fd.op(op).input(0);
        let (space_const, space_const_size) = (fd.vn(c).loc.offset, fd.vn(c).size);
        let spc = space_const as SpaceId;
        let big = fd.space(spc).is_big_endian();
        let orig_ptr = fd.op(op).input(1);
        if fd.vn(orig_ptr).is_free() && !fd.vn(orig_ptr).is_constant() {
            return false;
        }
        let base_ptr = self.get_preexisting(fd, orig_ptr);
        let ptr_size = fd.vn(orig_ptr).size;
        let mut byte_pos: i64 = 0;
        for count in 0..n {
            let i = if big { n - 1 - count } else { count };
            let rop = if is_store {
                self.new_op_replace(3, Opcode::Store, op)
            } else {
                self.new_op_replace(2, Opcode::Load, op)
            };
            let ptr = if byte_pos == 0 {
                base_ptr
            } else {
                let p = self.new_unique(ptr_size);
                let add = self.new_op(2, Opcode::IntAdd, rop);
                self.set_out(add, p);
                self.set_in(add, base_ptr, 0);
                let k = self.new_constant(ptr_size, 0, byte_pos as u64);
                self.set_in(add, k, 1);
                p
            };
            let sc = self.new_constant(space_const_size, 0, space_const);
            self.set_in(rop, sc, 0);
            self.set_in(rop, ptr, 1);
            if let Some(inv) = inv {
                self.set_in(rop, inv + i as usize, 2);
            } else {
                self.set_out(rop, outv.unwrap() + i as usize);
            }
            byte_pos += self.description.size(skip + i) as i64;
        }
        true
    }

    fn build_shift(
        &mut self,
        fd: &mut Funcdata,
        op: OpId,
        outv: usize,
        n: i32,
        skip: i32,
        right: bool,
    ) -> bool {
        let sa = fd.op(op).input(1);
        if !fd.vn(sa).is_constant() {
            return false;
        }
        let mut shift = fd.vn(sa).loc.offset as i32;
        if shift & 7 != 0 {
            return false;
        }
        shift /= 8;
        let start_pos = shift + self.description.position(skip);
        let start_lane = self.description.boundary(start_pos);
        if start_lane < 0 {
            return false;
        }
        if right {
            let (mut src, mut dst) = (start_lane, skip);
            while src - skip < n {
                if self.description.size(src) != self.description.size(dst) {
                    return false;
                }
                src += 1;
                dst += 1;
            }
        } else {
            let (mut dst, mut src) = (start_lane, skip);
            while dst - skip < n {
                if self.description.size(src) != self.description.size(dst) {
                    return false;
                }
                src += 1;
                dst += 1;
            }
        }
        let v0 = fd.op(op).input(0);
        let Some(inv) = self.set_replacement(fd, v0, n, skip) else {
            return false;
        };
        let d = start_lane - skip;
        if right {
            self.build_unary(Opcode::Copy, op, inv + d as usize, outv, n - d);
            for z in (n - d)..n {
                let rop = self.new_op_replace(1, Opcode::Copy, op);
                self.set_out(rop, outv + z as usize);
                let k = self.new_constant(self.description.size(z), 0, 0);
                self.set_in(rop, k, 0);
            }
        } else {
            for z in 0..d {
                let rop = self.new_op_replace(1, Opcode::Copy, op);
                self.set_out(rop, outv + z as usize);
                let k = self.new_constant(self.description.size(z), 0, 0);
                self.set_in(rop, k, 0);
            }
            self.build_unary(Opcode::Copy, op, inv, outv + d as usize, n - d);
        }
        true
    }

    fn build_zext(&mut self, fd: &mut Funcdata, op: OpId, outv: usize, n: i32, skip: i32) -> bool {
        let invn = fd.op(op).input(0);
        let Some((il, is)) = self.description.restriction(skip, 0, fd.vn(invn).size) else {
            return false;
        };
        if il == 1 {
            let rop = self.new_op_replace(1, Opcode::Copy, op);
            let v = self.get_preexisting(fd, invn);
            self.set_in(rop, v, 0);
            self.set_out(rop, outv);
        } else {
            let Some(r) = self.set_replacement(fd, invn, il, is) else {
                return false;
            };
            for i in 0..il as usize {
                let rop = self.new_op_replace(1, Opcode::Copy, op);
                self.set_in(rop, r + i, 0);
                self.set_out(rop, outv + i);
            }
        }
        for i in 0..(n - il) {
            let rop = self.new_op_replace(1, Opcode::Copy, op);
            let k = self.new_constant(self.description.size(skip + il + i), 0, 0);
            self.set_in(rop, k, 0);
            self.set_out(rop, outv + (il + i) as usize);
        }
        true
    }

    /// As `LaneDivide::traceForward`.
    fn trace_forward(&mut self, fd: &mut Funcdata, rvn: usize, n: i32, skip: i32) -> bool {
        let origvn = self.vars[rvn].vn.unwrap();
        for op in fd.vn(origvn).descend.clone() {
            let outvn = fd.op(op).output;
            if let Some(o) = outvn {
                if fd.vn(o).is_mark() {
                    continue;
                }
            }
            match fd.op(op).opcode {
                Opcode::SubPiece => {
                    let outvn = outvn.unwrap();
                    let bp = fd.vn(fd.op(op).input(1)).loc.offset as i32;
                    let osz = fd.vn(outvn).size;
                    match self.description.restriction(skip, bp, osz) {
                        None => {
                            if self.allow_subpiece_terminator {
                                let li = self.description.boundary(bp);
                                if li < 0 || li >= self.description.num_lanes() {
                                    return false;
                                }
                                if self.description.size(li) <= osz {
                                    return false;
                                }
                                let rop = self.new_preexisting_op(2, Opcode::SubPiece, op);
                                self.set_in(rop, rvn + (li - skip) as usize, 0);
                                let k = self.new_constant(4, 0, 0);
                                self.set_in(rop, k, 1);
                                continue;
                            }
                            return false;
                        }
                        Some((ol, os)) => {
                            if ol == 1 {
                                let rop = self.new_preexisting_op(1, Opcode::Copy, op);
                                self.set_in(rop, rvn + (os - skip) as usize, 0);
                            } else if self.set_replacement(fd, outvn, ol, os).is_none() {
                                return false;
                            }
                        }
                    }
                }
                Opcode::Piece => {
                    let outvn = outvn.unwrap();
                    let bp = if fd.op(op).input(0) == origvn {
                        fd.vn(fd.op(op).input(1)).size
                    } else {
                        0
                    };
                    let Some((ol, os)) = self.description.extension(skip, bp, fd.vn(outvn).size)
                    else {
                        return false;
                    };
                    if self.set_replacement(fd, outvn, ol, os).is_none() {
                        return false;
                    }
                }
                Opcode::Copy
                | Opcode::IntNegate
                | Opcode::IntAnd
                | Opcode::IntOr
                | Opcode::IntXor
                | Opcode::MultiEqual
                | Opcode::Indirect => {
                    if self.set_replacement(fd, outvn.unwrap(), n, skip).is_none() {
                        return false;
                    }
                }
                Opcode::IntRight => {
                    if !fd.vn(fd.op(op).input(1)).is_constant() {
                        return false;
                    }
                    if self.set_replacement(fd, outvn.unwrap(), n, skip).is_none() {
                        return false;
                    }
                }
                Opcode::Store => {
                    if fd.op(op).input(2) != origvn {
                        return false;
                    }
                    if !self.build_load_store(fd, op, None, n, skip) {
                        return false;
                    }
                }
                _ => return false,
            }
        }
        true
    }

    /// As `LaneDivide::traceBackward`.
    fn trace_backward(&mut self, fd: &mut Funcdata, rvn: usize, n: i32, skip: i32) -> bool {
        let Some(op) = fd.vn(self.vars[rvn].vn.unwrap()).def else {
            return true;
        };
        match fd.op(op).opcode {
            Opcode::IntNegate | Opcode::Copy => {
                let v0 = fd.op(op).input(0);
                let Some(inv) = self.set_replacement(fd, v0, n, skip) else {
                    return false;
                };
                let opc = fd.op(op).opcode;
                self.build_unary(opc, op, inv, rvn, n);
            }
            Opcode::IntAnd | Opcode::IntOr | Opcode::IntXor => {
                let v0 = fd.op(op).input(0);
                let Some(i0) = self.set_replacement(fd, v0, n, skip) else {
                    return false;
                };
                let v1 = fd.op(op).input(1);
                let Some(i1) = self.set_replacement(fd, v1, n, skip) else {
                    return false;
                };
                let opc = fd.op(op).opcode;
                self.build_binary(opc, op, i0, i1, rvn, n);
            }
            Opcode::MultiEqual => return self.build_multiequal(fd, op, rvn, n, skip),
            Opcode::Indirect => return self.build_indirect(fd, op, rvn, n, skip),
            Opcode::SubPiece => {
                let invn = fd.op(op).input(0);
                let bp = fd.vn(fd.op(op).input(1)).loc.offset as i32;
                let Some((il, is)) = self.description.extension(skip, bp, fd.vn(invn).size) else {
                    return false;
                };
                let Some(inv) = self.set_replacement(fd, invn, il, is) else {
                    return false;
                };
                self.build_unary(Opcode::Copy, op, inv + (skip - is) as usize, rvn, n);
            }
            Opcode::Piece => return self.build_piece(fd, op, rvn, n, skip),
            Opcode::Load => return self.build_load_store(fd, op, Some(rvn), n, skip),
            Opcode::IntRight => return self.build_shift(fd, op, rvn, n, skip, true),
            Opcode::IntLeft => return self.build_shift(fd, op, rvn, n, skip, false),
            Opcode::IntZext => return self.build_zext(fd, op, rvn, n, skip),
            _ => return false,
        }
        true
    }

    /// As `LaneDivide::doTrace`.
    fn do_trace(&mut self, fd: &mut Funcdata) -> bool {
        if self.work.is_empty() {
            return false;
        }
        let mut ok = true;
        while let Some((rvn, n, skip)) = self.work.pop() {
            if !self.trace_backward(fd, rvn, n, skip) || !self.trace_forward(fd, rvn, n, skip) {
                ok = false;
                break;
            }
        }
        // clearVarnodeMarks
        for &(k, _) in self.piece_map.values() {
            if let Some(vn) = self.vars[k].vn {
                fd.vn_mut(vn).flags &= !vf::MARK;
            }
        }
        ok
    }

    fn create_var(&mut self, fd: &mut Funcdata, k: usize) -> Result<()> {
        if self.vars[k].replacement.is_some() {
            return Ok(());
        }
        let v = self.vars[k].clone();
        let def_rep = v.def.and_then(|d| self.ops[d].replacement);
        let r = match v.kind {
            VarType::Preexisting => v.vn.unwrap(),
            VarType::Constant => fd.new_constant(v.byte_size, v.val),
            VarType::NormalTemp | VarType::PieceTemp => match def_rep {
                None => fd.new_unique(v.byte_size),
                Some(d) => fd.new_unique_out(v.byte_size, d),
            },
            VarType::Piece => {
                let mut bp = v.val as i32;
                if bp & 7 != 0 {
                    return Err("Varnode piece is not byte aligned".into());
                }
                bp >>= 3;
                let vn = v.vn.unwrap();
                if fd.space(fd.vn(vn).loc.space).is_big_endian() {
                    bp = fd.vn(vn).size - bp - v.byte_size;
                }
                let addr = fd.glb.spaces.add(&fd.vn(vn).loc, bp as i64);
                let nv = match def_rep {
                    None => fd.new_varnode(v.byte_size, addr),
                    Some(d) => fd.new_varnode_out(v.byte_size, addr, d),
                };
                // transferVarnodeProperties
                let mut consume = u64::MAX;
                if bp < 8 {
                    let fill = if bp != 0 {
                        u64::MAX << (8 * (8 - bp))
                    } else {
                        0
                    };
                    consume = ((fd.vn(vn).consumed >> (8 * bp)) | fill) & calc_mask(v.byte_size);
                }
                let fl = fd.vn(vn).flags & (vf::DIRECTWRITE | vf::ADDRFORCE);
                fd.vn_mut(nv).flags |= fl;
                fd.vn_mut(nv).consumed = consume;
                nv
            }
            VarType::ConstantIop => fd.new_varnode_iop(v.val as OpId),
        };
        self.vars[k].replacement = Some(r);
        Ok(())
    }

    /// As `TransformManager::apply`.
    fn apply(&mut self, fd: &mut Funcdata) -> Result<()> {
        // createOps
        for k in 0..self.ops.len() {
            let t = self.ops[k].clone();
            if t.special & OP_PREEXISTING != 0 {
                let op = t.op;
                fd.op_set_opcode(op, t.opc);
                while t.input.len() < fd.op(op).num_input() {
                    let n = fd.op(op).num_input();
                    fd.op_remove_input(op, n - 1);
                }
                for i in 0..fd.op(op).num_input() {
                    fd.op_unset_input(op, i);
                }
                while fd.op(op).num_input() < t.input.len() {
                    let n = fd.op(op).num_input();
                    fd.op_mut(op).inrefs.insert(n.saturating_sub(1), None);
                }
                self.ops[k].replacement = Some(op);
            } else {
                let pc = fd.op(t.op).addr();
                let r = fd.new_op(t.input.len(), pc);
                fd.op_set_opcode(r, t.opc);
                self.ops[k].replacement = Some(r);
                if let Some(o) = t.output {
                    self.create_var(fd, o)?;
                }
                if t.follow.is_none() {
                    if t.opc == Opcode::MultiEqual {
                        let bl = fd.op(t.op).parent.unwrap();
                        fd.op_insert_begin(r, bl);
                    } else {
                        fd.op_insert_before(r, t.op);
                    }
                }
            }
        }
        loop {
            let mut follow_count = 0;
            for k in 0..self.ops.len() {
                if let Some(f) = self.ops[k].follow {
                    if self.ops[f].follow.is_none() {
                        let r = self.ops[k].replacement.unwrap();
                        let fr = self.ops[f].replacement.unwrap();
                        if self.ops[k].opc == Opcode::MultiEqual {
                            let bl = fd.op(fr).parent.unwrap();
                            fd.op_insert_begin(r, bl);
                        } else {
                            fd.op_insert_before(r, fr);
                        }
                        self.ops[k].follow = None;
                    } else {
                        follow_count += 1;
                    }
                }
            }
            if follow_count == 0 {
                break;
            }
        }
        // createVarnodes
        let mut input_list = Vec::new();
        let groups: Vec<(usize, usize)> = self.piece_map.values().copied().collect();
        for (first, count) in groups {
            for k in first..first + count {
                if self.vars[k].kind == VarType::Piece {
                    let vn = self.vars[k].vn.unwrap();
                    if fd.vn(vn).is_input() {
                        input_list.push(k);
                        if fd.vn(vn).is_mark() {
                            self.vars[k].flags |= INPUT_DUPLICATE;
                        } else {
                            fd.vn_mut(vn).flags |= vf::MARK;
                        }
                    }
                }
                self.create_var(fd, k)?;
                if self.vars[k].flags & SPLIT_TERMINATOR != 0 {
                    break;
                }
            }
        }
        for k in self.new_vars.clone() {
            self.create_var(fd, k)?;
        }
        // removeOld
        for t in &self.ops {
            if t.special & OP_REPLACEMENT != 0 && !fd.op(t.op).is_dead() {
                fd.op_destroy(t.op);
            }
        }
        // transformInputVarnodes
        for k in input_list {
            let vn = self.vars[k].vn.unwrap();
            if self.vars[k].flags & INPUT_DUPLICATE == 0 {
                fd.delete_varnode(vn);
            }
            let r = self.vars[k].replacement.unwrap();
            let r = fd.set_input_varnode(r)?;
            self.vars[k].replacement = Some(r);
        }
        // placeInputs
        for k in 0..self.ops.len() {
            let op = self.ops[k].replacement.unwrap();
            for i in 0..self.ops[k].input.len() {
                let rv = self.ops[k].input[i].unwrap();
                let v = self.vars[rv].replacement.unwrap();
                fd.op_set_input(op, v, i);
            }
            let sp = self.ops[k].special;
            if sp & (INDIRECT_CREATION | INDIRECT_CREATION_POSSIBLE_OUT) != 0 {
                let possible = sp & INDIRECT_CREATION_POSSIBLE_OUT != 0;
                fd.mark_indirect_creation(op, possible);
            }
        }
        Ok(())
    }
}

impl Funcdata {
    /// As `Funcdata::markIndirectCreation`.
    pub fn mark_indirect_creation(&mut self, indop: OpId, possible_output: bool) {
        let outvn = self.op(indop).output.unwrap();
        let in0 = self.op(indop).input(0);
        self.op_mut(indop).flags |= of::INDIRECT_CREATION;
        if !possible_output {
            self.vn_mut(in0).flags |= vf::INDIRECT_CREATION;
        }
        self.vn_mut(outvn).flags |= vf::INDIRECT_CREATION;
    }

    /// As `Funcdata::checkForLanedRegister`.
    pub fn check_for_laned_register(&mut self, sz: i32, addr: Address) {
        if self.min_laned_size < 0 || sz < self.min_laned_size {
            return;
        }
        if let Some(r) = self.glb.laned_register(sz) {
            let storage = VarnodeData {
                space: addr.space,
                offset: addr.offset,
                size: sz as u32,
            };
            self.laned_map.insert(storage, r);
        }
    }
}

/// As `ActionLaneDivide::collectLaneSizes`.
fn collect_lane_sizes(fd: &Funcdata, vn: VarnodeId, allowed: &LanedRegister) -> LanedRegister {
    let mut check = LanedRegister::default();
    for &op in &fd.vn(vn).descend {
        if fd.op(op).opcode != Opcode::SubPiece {
            continue;
        }
        let cur = fd.vn(fd.op(op).output.unwrap()).size;
        if allowed.allowed_lane(cur) {
            check.add_lane_size(cur);
        }
    }
    if let Some(d) = fd.vn(vn).def {
        if fd.op(d).opcode == Opcode::Piece {
            let mut cur = fd.vn(fd.op(d).input(0)).size;
            let t = fd.vn(fd.op(d).input(1)).size;
            if t < cur {
                cur = t;
            }
            if allowed.allowed_lane(cur) {
                check.add_lane_size(cur);
            }
        }
    }
    check
}

fn process_varnode(
    fd: &mut Funcdata,
    vn: VarnodeId,
    laned: &LanedRegister,
    mode: i32,
) -> Result<bool> {
    let allow_downcast = mode > 0;
    let check = if mode < 2 {
        collect_lane_sizes(fd, vn, laned)
    } else {
        let mut c = LanedRegister::default();
        let d = if fd.glb.types.borrow().size_of_pointer != 4 {
            8
        } else {
            4
        };
        c.add_lane_size(d);
        c
    };
    for cur in check.sizes() {
        let mut ld = LaneDivide {
            vars: Vec::new(),
            piece_map: BTreeMap::new(),
            new_vars: Vec::new(),
            ops: Vec::new(),
            description: LaneDescription::new(laned.whole_size, cur),
            work: Vec::new(),
            allow_subpiece_terminator: allow_downcast,
        };
        let n = ld.description.num_lanes();
        ld.set_replacement(fd, vn, n, 0);
        if ld.do_trace(fd) {
            ld.apply(fd)?;
            return Ok(true);
        }
    }
    Ok(false)
}

/// As `ActionLaneDivide::apply`; returns how many changes were made.
pub fn lane_divide(fd: &mut Funcdata) -> Result<i32> {
    fd.min_laned_size = 1000000; // setLanedRegGenerated
    let mut count = 0;
    let entries: Vec<(VarnodeData, LanedRegister)> =
        fd.laned_map.iter().map(|(a, b)| (*a, *b)).collect();
    for mode in 0..3 {
        let mut all_storage = true;
        for (storage, laned) in &entries {
            let addr = storage.addr();
            let sz = storage.size as i32;
            let mut all_vns = true;
            let mut idx = 0;
            loop {
                let list = fd.loc_size_addr(sz, addr);
                let Some(&vn) = list.get(idx) else { break };
                if fd.vn(vn).has_no_descend() {
                    idx += 1;
                    continue;
                }
                if process_varnode(fd, vn, laned, mode)? {
                    count += 1;
                    idx = 0;
                    all_vns = true;
                } else {
                    idx += 1;
                    all_vns = false;
                }
            }
            if !all_vns {
                all_storage = false;
            }
        }
        if all_storage {
            break;
        }
    }
    fd.laned_map.clear();
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lane_sizes_and_boundaries_follow_ghidra() {
        let r = LanedRegister::parse_sizes(16, "1,2,4,8").unwrap();
        assert_eq!(r.sizes(), vec![1, 2, 4, 8]);
        assert!(r.allowed_lane(4) && !r.allowed_lane(16));
        assert!(LanedRegister::parse_sizes(16, "17").is_err());
        let s = "1,2,4,8,0x10";
        for cut in 0..s.len() {
            let _ = LanedRegister::parse_sizes(16, &s[..cut]);
        }
        for junk in ["", ",", "x", "-1", "99999999999999999999", "4,,8"] {
            let _ = LanedRegister::parse_sizes(16, junk);
        }
        let d = LaneDescription::new(16, 4);
        assert_eq!(d.boundary(8), 2);
        assert_eq!(d.boundary(16), 4);
        assert_eq!(d.boundary(6), -1);
        assert_eq!(d.restriction(0, 4, 8), Some((2, 1)));
        assert_eq!(d.restriction(0, 2, 4), None);
        assert_eq!(d.extension(1, 4, 16), Some((4, 0)));
    }
}
