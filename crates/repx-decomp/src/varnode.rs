// Ported from Ghidra 12.0.3's varnode.hh and varnode.cc (Varnode's
// analysis methods), address.cc (Address::overlapJoin) and space.cc
// (AddrSpace::overlapJoin, JoinSpace::overlapJoin) (Apache-2.0); see
// third_party/ghidra/NOTICE.
//! What a varnode can say about itself: how its storage overlaps
//! another's, whether it is (or will become) a constant, and whether it
//! holds the same value as another varnode.

use crate::address::*;
use crate::funcdata::Funcdata;
use crate::ir::*;
use repx_core::pcode::Opcode;

impl Funcdata {
    /// As `Varnode::contains`: -1 if `b` starts before `a`, 0 if `a`
    /// contains `b`, 1 if `b` starts in `a` but runs past it, 2 if `b`
    /// starts after `a`, 3 if they can't be compared.
    pub fn vn_contains(&self, a: VarnodeId, b: VarnodeId) -> i32 {
        let (va, vb) = (self.vn(a), self.vn(b));
        if va.loc.space != vb.loc.space {
            return 3;
        }
        if self.space(va.loc.space).kind == SpaceType::Constant {
            return 3;
        }
        let x = va.loc.offset;
        let y = vb.loc.offset;
        if y < x {
            return -1;
        }
        if y >= x.wrapping_add(va.size as u64) {
            return 2;
        }
        if y.wrapping_add(vb.size as u64) > x.wrapping_add(va.size as u64) {
            return 1;
        }
        0
    }

    /// As `Varnode::intersects(const Varnode &)`.
    pub fn vn_intersects(&self, a: VarnodeId, b: VarnodeId) -> bool {
        let vb = self.vn(b);
        self.vn_intersects_addr(a, &vb.loc, vb.size)
    }

    /// As `Varnode::intersects(const Address &,int4)`.
    pub fn vn_intersects_addr(&self, a: VarnodeId, loc: &Address, size: i32) -> bool {
        let va = self.vn(a);
        if va.loc.space != loc.space {
            return false;
        }
        if self.space(va.loc.space).kind == SpaceType::Constant {
            return false;
        }
        let x = va.loc.offset;
        let y = loc.offset;
        if y < x {
            return x < y.wrapping_add(size as u64);
        }
        y < x.wrapping_add(va.size as u64)
    }

    /// As `Varnode::characterizeOverlap`: 0 no overlap, 1 partial, 2 the
    /// same storage.
    pub fn vn_characterize_overlap(&self, a: VarnodeId, b: VarnodeId) -> i32 {
        let (va, vb) = (self.vn(a), self.vn(b));
        if va.loc.space != vb.loc.space {
            return 0;
        }
        let (x, y) = (va.loc.offset, vb.loc.offset);
        if x == y {
            return if va.size == vb.size { 2 } else { 1 };
        }
        if x < y {
            let right = x.wrapping_add((va.size - 1) as u64);
            if right < y {
                0
            } else {
                1
            }
        } else {
            let right = y.wrapping_add((vb.size - 1) as u64);
            if right < x {
                0
            } else {
                1
            }
        }
    }

    /// As `Varnode::overlap(const Varnode &)`: where the least significant
    /// byte of `a` falls within `b`, or -1.
    pub fn vn_overlap(&self, a: VarnodeId, b: VarnodeId) -> i32 {
        let vb = self.vn(b);
        let (loc, size) = (vb.loc, vb.size);
        self.vn_overlap_addr(a, &loc, size)
    }

    /// As `Varnode::overlap(const Address &,int4)`.
    pub fn vn_overlap_addr(&self, a: VarnodeId, addr: &Address, size: i32) -> i32 {
        let va = self.vn(a);
        let sp = &self.glb.spaces;
        if !self.addr_is_big_endian(&va.loc) {
            sp.overlap(&va.loc, 0, addr, size)
        } else {
            let over = sp.overlap(&va.loc, va.size - 1, addr, size);
            if over != -1 {
                return size - 1 - over;
            }
            -1
        }
    }

    /// As `Varnode::overlapJoin`.
    pub fn vn_overlap_join(&self, a: VarnodeId, b: VarnodeId) -> i32 {
        let (va, vb) = (self.vn(a), self.vn(b));
        if !self.addr_is_big_endian(&va.loc) {
            self.addr_overlap_join(&va.loc, 0, &vb.loc, vb.size)
        } else {
            let over = self.addr_overlap_join(&va.loc, va.size - 1, &vb.loc, vb.size);
            if over != -1 {
                return vb.size - 1 - over;
            }
            -1
        }
    }

    /// As `Address::isBigEndian`.
    pub fn addr_is_big_endian(&self, a: &Address) -> bool {
        if a.is_invalid() || a.space == MAXIMAL_SPACE {
            return false;
        }
        self.space(a.space).is_big_endian()
    }

    /// As `Address::overlapJoin`.
    pub fn addr_overlap_join(&self, point: &Address, skip: i32, op: &Address, size: i32) -> i32 {
        let spaces = &self.glb.spaces;
        if op.space == spaces.join {
            let mut point_space = point.space;
            let mut point_offset = point.offset;
            if point.space == spaces.join {
                let Some(rec) = self.glb.find_join_internal(point.offset) else {
                    return -1;
                };
                let off = point.offset.wrapping_add(skip as i64 as u64);
                match join_equivalent(spaces, &rec, off) {
                    Some(a) => {
                        point_space = a.space;
                        point_offset = a.offset;
                    }
                    None => return -1,
                }
            } else {
                if spaces.get(point.space).kind == SpaceType::Constant {
                    return -1;
                }
                point_offset = spaces
                    .get(point.space)
                    .wrap_offset(point_offset.wrapping_add(skip as i64 as u64));
            }
            let Some(rec) = self.glb.find_join_internal(op.offset) else {
                return -1;
            };
            let n = rec.pieces.len() as i32;
            let (start, end, dir) = if spaces.get(spaces.join).is_big_endian() {
                (0, n, 1)
            } else {
                (n - 1, -1, -1)
            };
            let mut acc = 0;
            let mut i = start;
            while i != end {
                let v = &rec.pieces[i as usize];
                if v.space == point_space
                    && point_offset >= v.offset
                    && point_offset <= v.offset + (v.size as u64 - 1)
                {
                    let res = (point_offset - v.offset) as i32 + acc;
                    if res >= size {
                        return -1;
                    }
                    return res;
                }
                acc += v.size as i32;
                i += dir;
            }
            return -1;
        }
        if op.space != point.space {
            return -1;
        }
        let dist = spaces.get(op.space).wrap_offset(
            point
                .offset
                .wrapping_add(skip as i64 as u64)
                .wrapping_sub(op.offset),
        );
        if dist >= size as u64 {
            return -1;
        }
        dist as i32
    }

    /// As `Varnode::isConstantExtended`: the value, up to 128 bits, of a
    /// constant or a constant extended by ZEXT, SEXT or PIECE.
    pub fn is_constant_extended(&self, vn: VarnodeId) -> Option<[u64; 2]> {
        let v = self.vn(vn);
        if v.is_constant() {
            return Some([v.loc.offset, 0]);
        }
        if !v.is_written() || v.size <= 8 || v.size > 16 {
            return None;
        }
        let def = v.def?;
        match self.code(def) {
            Opcode::IntZext => {
                let vn0 = self.inp(def, 0);
                if self.is_const(vn0) {
                    return Some([self.off(vn0), 0]);
                }
            }
            Opcode::IntSext => {
                let vn0 = self.inp(def, 0);
                if self.is_const(vn0) {
                    let mut lo = self.off(vn0);
                    if self.size(vn0) < 8 {
                        lo = sign_extend(lo, self.size(vn0), v.size);
                    }
                    let hi = if signbit_negative(lo, 8) { u64::MAX } else { 0 };
                    return Some([lo, hi]);
                }
            }
            Opcode::Piece => {
                let vnlo = self.inp(def, 1);
                if self.is_const(vnlo) {
                    let mut lo = self.off(vnlo);
                    let vnhi = self.inp(def, 0);
                    if self.is_const(vnhi) {
                        let mut hi = self.off(vnhi);
                        let ls = self.size(vnlo);
                        if ls == 8 {
                            return Some([lo, hi]);
                        }
                        lo |= hi.wrapping_shl((8 * ls) as u32);
                        hi = hi.wrapping_shr((8 * (8 - ls)) as u32);
                        return Some([lo, hi]);
                    }
                }
            }
            _ => {}
        }
        None
    }

    /// As `Varnode::isEventualConstant`.
    pub fn is_eventual_constant(&self, vn: VarnodeId, max_binary: i32, mut max_load: i32) -> bool {
        let mut cur = vn;
        let mut guard = 0;
        while !self.is_const(cur) {
            guard += 1;
            if guard > 10000 {
                return false;
            }
            let Some(op) = self.def(cur) else {
                return false;
            };
            match self.code(op) {
                Opcode::Load => {
                    if max_load == 0 {
                        return false;
                    }
                    max_load -= 1;
                    cur = self.inp(op, 1);
                }
                Opcode::IntAdd
                | Opcode::IntSub
                | Opcode::IntXor
                | Opcode::IntOr
                | Opcode::IntAnd => {
                    if max_binary == 0 {
                        return false;
                    }
                    if !self.is_eventual_constant(self.inp(op, 0), max_binary - 1, max_load) {
                        return false;
                    }
                    return self.is_eventual_constant(self.inp(op, 1), max_binary - 1, max_load);
                }
                Opcode::IntZext | Opcode::IntSext | Opcode::Copy => cur = self.inp(op, 0),
                Opcode::IntLeft | Opcode::IntRight | Opcode::IntSRight | Opcode::IntMult => {
                    if !self.is_const(self.inp(op, 1)) {
                        return false;
                    }
                    cur = self.inp(op, 0);
                }
                _ => return false,
            }
        }
        true
    }

    /// As `Varnode::isBooleanValue`.
    pub fn is_boolean_value(&self, vn: VarnodeId, use_annotation: bool) -> bool {
        let v = self.vn(vn);
        if v.is_written() {
            return self.op(v.def.unwrap()).is_calculated_bool();
        }
        if !use_annotation {
            return false;
        }
        if v.flags & (vf::INPUT | vf::TYPELOCK) == vf::INPUT | vf::TYPELOCK && v.size == 1 {
            if let Some(t) = v.ty {
                return self.glb.types.borrow().get(t).meta == crate::types::Meta::Bool;
            }
        }
        false
    }

    /// As `Varnode::isZeroExtended`.
    pub fn is_zero_extended(&self, vn: VarnodeId, base_size: i32) -> bool {
        let v = self.vn(vn);
        if base_size >= v.size {
            return false;
        }
        if v.size > 8 {
            let Some(d) = self.def(vn) else { return false };
            if self.code(d) != Opcode::IntZext {
                return false;
            }
            return self.size(self.inp(d, 0)) <= base_size;
        }
        v.nzm >> (8 * base_size) == 0
    }

    /// As `Varnode::copyShadow`.
    pub fn copy_shadow(&self, a: VarnodeId, mut b: VarnodeId) -> bool {
        if a == b {
            return true;
        }
        let mut vn = a;
        let mut guard = 0;
        while let Some(d) = self.def_code(vn, Opcode::Copy) {
            vn = self.inp(d, 0);
            if vn == b {
                return true;
            }
            guard += 1;
            if guard > 10000 {
                return false;
            }
        }
        while let Some(d) = self.def_code(b, Opcode::Copy) {
            b = self.inp(d, 0);
            if vn == b {
                return true;
            }
            guard += 1;
            if guard > 20000 {
                return false;
            }
        }
        false
    }

    fn skip_copies(&self, mut vn: VarnodeId) -> VarnodeId {
        let mut guard = 0;
        while let Some(d) = self.def_code(vn, Opcode::Copy) {
            vn = self.inp(d, 0);
            guard += 1;
            if guard > 10000 {
                break;
            }
        }
        vn
    }

    /// As `Varnode::findSubpieceShadow`.
    pub fn find_subpiece_shadow(
        &self,
        this: VarnodeId,
        least_byte: i32,
        mut whole: VarnodeId,
        mut recurse: i32,
    ) -> bool {
        let vn = self.skip_copies(this);
        let Some(def) = self.def(vn) else {
            if self.is_const(vn) {
                whole = self.skip_copies(whole);
                if !self.is_const(whole) {
                    return false;
                }
                let off = self.off(whole).wrapping_shr((least_byte * 8) as u32)
                    & calc_mask(self.size(vn));
                return off == self.off(vn);
            }
            return false;
        };
        match self.code(def) {
            Opcode::SubPiece => {
                let mut tmp = self.inp(def, 0);
                let off = self.off(self.inp(def, 1)) as i32;
                if off != least_byte || self.size(tmp) != self.size(whole) {
                    return false;
                }
                if tmp == whole {
                    return true;
                }
                let mut guard = 0;
                while let Some(d) = self.def_code(tmp, Opcode::Copy) {
                    tmp = self.inp(d, 0);
                    if tmp == whole {
                        return true;
                    }
                    guard += 1;
                    if guard > 10000 {
                        break;
                    }
                }
            }
            Opcode::MultiEqual => {
                recurse += 1;
                if recurse > 1 {
                    return false;
                }
                whole = self.skip_copies(whole);
                let Some(big) = self.def(whole) else {
                    return false;
                };
                if self.code(big) != Opcode::MultiEqual {
                    return false;
                }
                if self.op(big).parent != self.op(def).parent {
                    return false;
                }
                for i in 0..self.op(def).num_input() {
                    if i >= self.op(big).num_input() {
                        return false;
                    }
                    if !self.find_subpiece_shadow(
                        self.inp(def, i),
                        least_byte,
                        self.inp(big, i),
                        recurse,
                    ) {
                        return false;
                    }
                }
                return true;
            }
            _ => {}
        }
        false
    }

    /// As `Varnode::findPieceShadow`.
    pub fn find_piece_shadow(
        &self,
        this: VarnodeId,
        mut least_byte: i32,
        piece: VarnodeId,
    ) -> bool {
        let vn = self.skip_copies(this);
        let Some(def) = self.def(vn) else {
            return false;
        };
        if self.code(def) != Opcode::Piece {
            return false;
        }
        let mut tmp = self.inp(def, 1);
        if least_byte >= self.size(tmp) {
            least_byte -= self.size(tmp);
            tmp = self.inp(def, 0);
        } else if self.size(piece) + least_byte > self.size(tmp) {
            return false;
        }
        if least_byte == 0 && self.size(tmp) == self.size(piece) {
            if tmp == piece {
                return true;
            }
            let mut guard = 0;
            while let Some(d) = self.def_code(tmp, Opcode::Copy) {
                tmp = self.inp(d, 0);
                if tmp == piece {
                    return true;
                }
                guard += 1;
                if guard > 10000 {
                    break;
                }
            }
            return false;
        }
        self.find_piece_shadow(tmp, least_byte, piece)
    }

    /// As `Varnode::partialCopyShadow`.
    pub fn partial_copy_shadow(&self, this: VarnodeId, op2: VarnodeId, mut rel_off: i32) -> bool {
        let (vn, op2) = if self.size(this) < self.size(op2) {
            (this, op2)
        } else if self.size(this) > self.size(op2) {
            rel_off = -rel_off;
            (op2, this)
        } else {
            return false;
        };
        if rel_off < 0 {
            return false;
        }
        if rel_off + self.size(vn) > self.size(op2) {
            return false;
        }
        let big_endian = self.space(self.vn(this).loc.space).is_big_endian();
        let least_byte = if big_endian {
            (self.size(op2) - self.size(vn)) - rel_off
        } else {
            rel_off
        };
        if self.find_subpiece_shadow(vn, least_byte, op2, 0) {
            return true;
        }
        self.find_piece_shadow(op2, least_byte, vn)
    }

    /// As `Varnode::termOrder`.
    pub fn term_order(&self, a: VarnodeId, b: VarnodeId) -> i32 {
        if self.is_const(a) {
            if !self.is_const(b) {
                return 1;
            }
        } else {
            if self.is_const(b) {
                return -1;
            }
            let mut vn = a;
            let mut op = b;
            if let Some(d) = self.def_code(vn, Opcode::IntMult) {
                if self.is_const(self.inp(d, 1)) {
                    vn = self.inp(d, 0);
                }
            }
            if let Some(d) = self.def_code(op, Opcode::IntMult) {
                if self.is_const(self.inp(d, 1)) {
                    op = self.inp(d, 0);
                }
            }
            let (la, lb) = (self.vn(vn).loc, self.vn(op).loc);
            if la < lb {
                return -1;
            }
            if lb < la {
                return 1;
            }
        }
        0
    }

    /// As `Varnode::getUsePoint`.
    pub fn get_use_point(&self, vn: VarnodeId) -> Address {
        if let Some(d) = self.def(vn) {
            return self.op(d).addr();
        }
        self.glb.spaces.add(&self.baseaddr, -1)
    }
}

/// As `JoinRecord::getEquivalentAddress` (the position is dropped).
pub fn join_equivalent(spaces: &SpaceManager, rec: &JoinRecord, offset: u64) -> Option<Address> {
    if offset < rec.unified.offset {
        return None;
    }
    let mut small = (offset - rec.unified.offset) as i64;
    if spaces.get(rec.pieces.first()?.space).is_big_endian() {
        for p in &rec.pieces {
            if small < p.size as i64 {
                return Some(Address::new(p.space, p.offset + small as u64));
            }
            small -= p.size as i64;
        }
        None
    } else {
        for p in rec.pieces.iter().rev() {
            if small < p.size as i64 {
                return Some(Address::new(p.space, p.offset + small as u64));
            }
            small -= p.size as i64;
        }
        None
    }
}
