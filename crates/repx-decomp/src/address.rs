// Ported from Ghidra 12.0.3's address.hh, address.cc, space.hh, space.cc and
// pcoderaw.hh (Apache-2.0); see third_party/ghidra/NOTICE.
//! Address spaces, addresses, sequence numbers and ranges, and the bit
//! helpers the rest of the decompiler shares.

use std::cmp::Ordering;
use std::fmt::Write;

/// The kind of an address space (Ghidra's `spacetype`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SpaceType {
    Constant,
    Processor,
    Spacebase,
    Internal,
    Fspec,
    Iop,
    Join,
}

/// An index into the [`SpaceManager`]'s list; Ghidra's `AddrSpace::getIndex`.
pub type SpaceId = u16;
/// No space: an invalid address.
pub const INVALID_SPACE: SpaceId = u16::MAX;
/// Past every space: Ghidra's `m_maximal` address.
pub const MAXIMAL_SPACE: SpaceId = u16::MAX - 1;

// AddrSpace flags.
pub const BIG_ENDIAN: u32 = 1;
pub const HERITAGED: u32 = 2;
pub const DOES_DEADCODE: u32 = 4;
pub const PROGRAMSPECIFIC: u32 = 8;
pub const REVERSE_JUSTIFICATION: u32 = 16;
pub const FORMAL_STACKSPACE: u32 = 0x20;
pub const OVERLAY: u32 = 0x40;
pub const OVERLAYBASE: u32 = 0x80;
pub const TRUNCATED: u32 = 0x100;
pub const HASPHYSICAL: u32 = 0x200;
pub const IS_OTHERSPACE: u32 = 0x400;
pub const HAS_NEARPOINTERS: u32 = 0x800;

/// A raw storage location: space, offset and size (Ghidra's `VarnodeData`).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default)]
pub struct VarnodeData {
    pub space: SpaceId,
    pub offset: u64,
    pub size: u32,
}

impl VarnodeData {
    pub fn addr(&self) -> Address {
        Address::new(self.space, self.offset)
    }
}

impl Ord for VarnodeData {
    /// As `VarnodeData::operator<`: space, offset, then bigger sizes first.
    fn cmp(&self, o: &Self) -> Ordering {
        self.space
            .cmp(&o.space)
            .then(self.offset.cmp(&o.offset))
            .then(o.size.cmp(&self.size))
    }
}

impl PartialOrd for VarnodeData {
    fn partial_cmp(&self, o: &Self) -> Option<Ordering> {
        Some(self.cmp(o))
    }
}

/// An address space.
#[derive(Clone, Debug)]
pub struct AddrSpace {
    pub name: String,
    pub kind: SpaceType,
    pub index: SpaceId,
    pub flags: u32,
    /// Bytes in an address.
    pub addr_size: u32,
    pub word_size: u32,
    pub highest: u64,
    pub pointer_lower_bound: u64,
    pub pointer_upper_bound: u64,
    pub shortcut: char,
    pub delay: i32,
    pub deadcode_delay: i32,
    pub minimum_ptr_size: u32,
    /// For a spacebase space: the space it lives in, and its base register.
    pub contain: Option<SpaceId>,
    pub spacebase: Vec<VarnodeData>,
    pub stack_grows_negative: bool,
}

impl AddrSpace {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        name: &str,
        kind: SpaceType,
        index: SpaceId,
        big_endian: bool,
        addr_size: u32,
        word_size: u32,
        flags: u32,
        delay: i32,
        deadcode_delay: i32,
    ) -> AddrSpace {
        let mut s = AddrSpace {
            name: name.to_string(),
            kind,
            index,
            flags: flags | if big_endian { BIG_ENDIAN } else { 0 },
            addr_size,
            word_size,
            highest: 0,
            pointer_lower_bound: 0,
            pointer_upper_bound: 0,
            shortcut: ' ',
            delay,
            deadcode_delay,
            minimum_ptr_size: 0,
            contain: None,
            spacebase: Vec::new(),
            stack_grows_negative: true,
        };
        s.flags |= HERITAGED | DOES_DEADCODE;
        s.calc_scale_mask();
        s
    }

    /// As `AddrSpace::calcScaleMask`.
    pub fn calc_scale_mask(&mut self) {
        self.highest = calc_mask(self.addr_size as i32);
        self.highest = self
            .highest
            .wrapping_mul(self.word_size as u64)
            .wrapping_add(self.word_size as u64 - 1);
        self.pointer_lower_bound = 0;
        self.pointer_upper_bound = self.highest;
        let buffer_size = if self.addr_size < 3 { 0x100 } else { 0x1000 };
        if self.kind == SpaceType::Processor && !self.is_other_space() {
            self.pointer_upper_bound = self.pointer_upper_bound.wrapping_sub(buffer_size);
            self.pointer_lower_bound = buffer_size;
        }
    }

    pub fn is_big_endian(&self) -> bool {
        self.flags & BIG_ENDIAN != 0
    }
    pub fn is_heritaged(&self) -> bool {
        self.flags & HERITAGED != 0
    }
    pub fn does_deadcode(&self) -> bool {
        self.flags & DOES_DEADCODE != 0
    }
    pub fn is_reverse_justified(&self) -> bool {
        self.flags & REVERSE_JUSTIFICATION != 0
    }
    pub fn is_formal_stack_space(&self) -> bool {
        self.flags & FORMAL_STACKSPACE != 0
    }
    pub fn is_other_space(&self) -> bool {
        self.flags & IS_OTHERSPACE != 0
    }
    pub fn is_overlay(&self) -> bool {
        self.flags & OVERLAY != 0
    }
    pub fn is_truncated(&self) -> bool {
        self.flags & TRUNCATED != 0
    }
    pub fn has_physical(&self) -> bool {
        self.flags & HASPHYSICAL != 0
    }
    pub fn has_near_pointers(&self) -> bool {
        self.flags & HAS_NEARPOINTERS != 0
    }

    /// As `AddrSpace::wrapOffset`.
    pub fn wrap_offset(&self, off: u64) -> u64 {
        if off <= self.highest {
            return off;
        }
        let m = self.highest.wrapping_add(1) as i128;
        if m == 0 {
            return off;
        }
        let mut res = (off as i64 as i128) % m;
        if res < 0 {
            res += m;
        }
        res as u64
    }

    /// As `AddrSpace::printRaw` and its overrides (constant, other, unique).
    pub fn print_raw(&self, s: &mut String, offset: u64) {
        match self.kind {
            SpaceType::Constant => {
                let _ = write!(s, "0x{offset:x}");
            }
            _ if self.is_other_space() => {
                let _ = write!(s, "0x{offset:x}");
            }
            _ => {
                let mut sz = self.addr_size;
                if sz > 4 {
                    if offset >> 32 == 0 {
                        sz = 4;
                    } else if offset >> 48 == 0 {
                        sz = 6;
                    }
                }
                let v = byte_to_address(offset, self.word_size);
                let _ = write!(s, "0x{:0w$x}", v, w = (2 * sz) as usize);
                if self.word_size > 1 {
                    let cut = offset % self.word_size as u64;
                    if cut != 0 {
                        let _ = write!(s, "+{cut}");
                    }
                }
            }
        }
    }

    pub fn num_spacebase(&self) -> usize {
        self.spacebase.len()
    }
}

pub fn address_to_byte(val: u64, ws: u32) -> u64 {
    val.wrapping_mul(ws as u64)
}

pub fn byte_to_address(val: u64, ws: u32) -> u64 {
    val / ws as u64
}

pub fn address_to_byte_int(val: i64, ws: u32) -> i64 {
    val.wrapping_mul(ws as i64)
}

pub fn byte_to_address_int(val: i64, ws: u32) -> i64 {
    val / ws as i64
}

/// One piece-wise ("join") location: its pieces, most significant first,
/// and the offset it was given in the join space.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JoinRecord {
    pub pieces: Vec<VarnodeData>,
    pub unified: VarnodeData,
}

impl JoinRecord {
    pub fn is_float_extension(&self) -> bool {
        self.pieces.len() == 1
    }
}

/// The spaces of a program, and join records (Ghidra's `AddrSpaceManager`).
#[derive(Clone, Debug, Default)]
pub struct SpaceManager {
    pub spaces: Vec<AddrSpace>,
    pub constant: SpaceId,
    pub unique: SpaceId,
    pub default_code: SpaceId,
    pub default_data: SpaceId,
    pub iop: SpaceId,
    pub fspec: SpaceId,
    pub join: SpaceId,
    pub stack: Option<SpaceId>,
    pub joins: Vec<JoinRecord>,
    pub join_alloc: u64,
    pub big_endian: bool,
}

impl SpaceManager {
    pub fn get(&self, id: SpaceId) -> &AddrSpace {
        &self.spaces[id as usize]
    }
    pub fn get_mut(&mut self, id: SpaceId) -> &mut AddrSpace {
        &mut self.spaces[id as usize]
    }
    pub fn by_name(&self, name: &str) -> Option<SpaceId> {
        self.spaces.iter().find(|s| s.name == name).map(|s| s.index)
    }
    pub fn by_shortcut(&self, c: char) -> Option<SpaceId> {
        self.spaces
            .iter()
            .find(|s| s.shortcut == c)
            .map(|s| s.index)
    }
    pub fn num_spaces(&self) -> usize {
        self.spaces.len()
    }
    pub fn kind(&self, id: SpaceId) -> SpaceType {
        self.get(id).kind
    }

    /// Find or make the join record for the given pieces, as
    /// `AddrSpaceManager::findAddJoin`.
    pub fn find_add_join(&mut self, pieces: &[VarnodeData], logical: u32) -> Address {
        if pieces.is_empty() {
            return Address::invalid();
        }
        let mut totalsize = 0u32;
        let mut pieces = pieces.to_vec();
        if pieces.len() == 1 {
            if logical == 0 {
                return Address::new(pieces[0].space, pieces[0].offset);
            }
            totalsize = logical;
        } else {
            for p in &pieces {
                totalsize += p.size;
            }
            if logical != 0 && logical != totalsize {
                // Not allowed; keep the pieces.
            }
        }
        // Ghidra keeps pieces as given (most significant first).
        for (k, r) in self.joins.iter().enumerate() {
            if r.pieces == pieces && r.unified.size == totalsize {
                let _ = k;
                return Address::new(self.join, r.unified.offset);
            }
        }
        let off = self.join_alloc;
        self.join_alloc += round_up(totalsize as u64, 16);
        pieces.shrink_to_fit();
        self.joins.push(JoinRecord {
            pieces,
            unified: VarnodeData {
                space: self.join,
                offset: off,
                size: totalsize,
            },
        });
        Address::new(self.join, off)
    }

    pub fn find_join(&self, offset: u64) -> Option<&JoinRecord> {
        self.joins.iter().find(|r| r.unified.offset == offset)
    }

    /// As `Address::printRaw` without a size.
    pub fn print_raw_addr(&self, s: &mut String, a: &Address) {
        if a.is_invalid() {
            s.push_str("invalid_addr");
            return;
        }
        if a.space == MAXIMAL_SPACE {
            s.push_str("maximal_addr");
            return;
        }
        let sp = self.get(a.space);
        match sp.kind {
            SpaceType::Join => {
                if let Some(rec) = self.find_join(a.offset) {
                    s.push('{');
                    for (i, p) in rec.pieces.iter().enumerate() {
                        if i != 0 {
                            s.push(',');
                        }
                        self.get(p.space).print_raw(s, p.offset);
                    }
                    if rec.pieces.len() == 1 {
                        let _ = write!(s, ":{}", rec.unified.size);
                    }
                    s.push('}');
                } else {
                    s.push_str("{?}");
                }
            }
            _ => sp.print_raw(s, a.offset),
        }
    }

    /// Construct an address in `space`, wrapping the offset.
    pub fn addr(&self, space: SpaceId, off: u64) -> Address {
        Address::new(space, self.get(space).wrap_offset(off))
    }

    pub fn const_addr(&self, v: u64) -> Address {
        Address::new(self.constant, v)
    }

    pub fn is_constant(&self, a: &Address) -> bool {
        a.space == self.constant
    }

    pub fn is_join(&self, a: &Address) -> bool {
        a.space == self.join
    }

    /// As `Address::overlap`.
    pub fn overlap(&self, a: &Address, skip: i32, op: &Address, size: i32) -> i32 {
        if a.space != op.space {
            return -1;
        }
        let sp = self.get(a.space);
        if sp.kind == SpaceType::Constant {
            return -1;
        }
        let dist = sp.wrap_offset(
            a.offset
                .wrapping_add(skip as i64 as u64)
                .wrapping_sub(op.offset),
        );
        if dist >= size as u64 {
            return -1;
        }
        dist as i32
    }

    /// As `Address::justifiedContain`.
    pub fn justified_contain(
        &self,
        a: &Address,
        sz: i32,
        op2: &Address,
        sz2: i32,
        forceleft: bool,
    ) -> i32 {
        if a.space != op2.space {
            return -1;
        }
        if op2.offset < a.offset {
            return -1;
        }
        let off1 = a.offset.wrapping_add((sz - 1) as i64 as u64);
        let off2 = op2.offset.wrapping_add((sz2 - 1) as i64 as u64);
        if off2 > off1 {
            return -1;
        }
        if self.get(a.space).is_big_endian() && !forceleft {
            return off1.wrapping_sub(off2) as i32;
        }
        op2.offset.wrapping_sub(a.offset) as i32
    }

    /// As `Address::isContiguous`.
    pub fn is_contiguous(&self, hi: &Address, sz: i32, loaddr: &Address, losz: i32) -> bool {
        if hi.space != loaddr.space {
            return false;
        }
        let sp = self.get(hi.space);
        if sp.is_big_endian() {
            let next = sp.wrap_offset(hi.offset.wrapping_add(sz as u64));
            next == loaddr.offset
        } else {
            let next = sp.wrap_offset(loaddr.offset.wrapping_add(losz as u64));
            next == hi.offset
        }
    }

    /// As `Address::operator+` (wrapping within the space).
    pub fn add(&self, a: &Address, off: i64) -> Address {
        if a.is_invalid() || a.space == MAXIMAL_SPACE {
            return *a;
        }
        Address::new(
            a.space,
            self.get(a.space)
                .wrap_offset(a.offset.wrapping_add(off as u64)),
        )
    }

    /// As `AddrSpaceManager::constructJoinAddress` without the float case:
    /// the pieces given high to low.
    pub fn join_address(&mut self, hi: VarnodeData, lo: VarnodeData) -> Address {
        self.find_add_join(&[hi, lo], 0)
    }

    /// Is the space the formal stack space?
    pub fn is_stack(&self, id: SpaceId) -> bool {
        self.stack == Some(id)
    }
}

pub fn round_up(v: u64, align: u64) -> u64 {
    v.div_ceil(align) * align
}

/// A place in an address space.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct Address {
    pub space: SpaceId,
    pub offset: u64,
}

impl Address {
    pub const fn new(space: SpaceId, offset: u64) -> Address {
        Address { space, offset }
    }
    pub const fn invalid() -> Address {
        Address {
            space: INVALID_SPACE,
            offset: 0,
        }
    }
    pub const fn maximal() -> Address {
        Address {
            space: MAXIMAL_SPACE,
            offset: u64::MAX,
        }
    }
    pub fn is_invalid(&self) -> bool {
        self.space == INVALID_SPACE
    }
    fn rank(&self) -> i64 {
        match self.space {
            INVALID_SPACE => -1,
            MAXIMAL_SPACE => i64::MAX,
            s => s as i64,
        }
    }
    /// As `Address::containedBy`.
    pub fn contained_by(&self, sz: i32, op2: &Address, sz2: i32) -> bool {
        if self.space != op2.space || op2.offset > self.offset {
            return false;
        }
        let off1 = self.offset.wrapping_add((sz - 1) as i64 as u64);
        let off2 = op2.offset.wrapping_add((sz2 - 1) as i64 as u64);
        off2 >= off1
    }
}

impl Ord for Address {
    fn cmp(&self, o: &Self) -> Ordering {
        if self.space != o.space {
            return self.rank().cmp(&o.rank());
        }
        self.offset.cmp(&o.offset)
    }
}

impl PartialOrd for Address {
    fn partial_cmp(&self, o: &Self) -> Option<Ordering> {
        Some(self.cmp(o))
    }
}

/// A p-code operation's place: its instruction's address and a number
/// unique within the function (Ghidra's `SeqNum`), ordered by both.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct SeqNum {
    pub pc: Address,
    pub uniq: u32,
}

impl Ord for SeqNum {
    fn cmp(&self, o: &Self) -> Ordering {
        self.pc.cmp(&o.pc).then(self.uniq.cmp(&o.uniq))
    }
}

impl PartialOrd for SeqNum {
    fn partial_cmp(&self, o: &Self) -> Option<Ordering> {
        Some(self.cmp(o))
    }
}

/// A range of addresses in one space, inclusive at both ends.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Range {
    pub space: SpaceId,
    pub first: u64,
    pub last: u64,
}

impl Range {
    pub fn contains(&self, a: &Address) -> bool {
        self.space == a.space && self.first <= a.offset && self.last >= a.offset
    }
}

/// Disjoint ranges, sorted (Ghidra's `RangeList`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RangeList {
    pub ranges: Vec<Range>,
}

impl RangeList {
    fn sort(&mut self) {
        self.ranges
            .sort_by(|a, b| Address::new(a.space, a.first).cmp(&Address::new(b.space, b.first)));
    }

    /// As `RangeList::insertRange`: merge with what overlaps.
    pub fn insert(&mut self, space: SpaceId, mut first: u64, mut last: u64) {
        let mut keep = Vec::new();
        for r in self.ranges.drain(..) {
            if r.space == space && r.first <= last.saturating_add(0) && first <= r.last {
                first = first.min(r.first);
                last = last.max(r.last);
            } else {
                keep.push(r);
            }
        }
        keep.push(Range { space, first, last });
        self.ranges = keep;
        self.sort();
    }

    /// As `RangeList::removeRange`.
    pub fn remove(&mut self, space: SpaceId, first: u64, last: u64) {
        let mut keep = Vec::new();
        for r in self.ranges.drain(..) {
            if r.space != space || r.last < first || r.first > last {
                keep.push(r);
                continue;
            }
            if r.first < first {
                keep.push(Range {
                    space,
                    first: r.first,
                    last: first - 1,
                });
            }
            if r.last > last {
                keep.push(Range {
                    space,
                    first: last + 1,
                    last: r.last,
                });
            }
        }
        self.ranges = keep;
        self.sort();
    }

    /// As `RangeList::inRange`: is all of `[addr, addr+size)` covered?
    pub fn in_range(&self, addr: &Address, size: i32) -> bool {
        if addr.is_invalid() {
            return true;
        }
        for r in &self.ranges {
            if r.space == addr.space && r.first <= addr.offset && r.last >= addr.offset {
                let end = addr.offset.wrapping_add(size.max(1) as u64 - 1);
                return r.last >= end;
            }
        }
        false
    }

    pub fn get_range(&self, space: SpaceId, offset: u64) -> Option<&Range> {
        self.ranges
            .iter()
            .find(|r| r.space == space && r.first <= offset && r.last >= offset)
    }

    /// As `RangeList::longestFit`.
    pub fn longest_fit(&self, addr: &Address, maxsize: u64) -> u64 {
        if addr.is_invalid() {
            return 0;
        }
        let mut offset = addr.offset;
        let mut sizeres = 0u64;
        let mut idx = match self
            .ranges
            .iter()
            .position(|r| r.space == addr.space && r.first <= offset && r.last >= offset)
        {
            Some(k) => k,
            None => return 0,
        };
        while idx < self.ranges.len() {
            let r = self.ranges[idx];
            if r.space != addr.space || r.first > offset {
                break;
            }
            sizeres += r.last.wrapping_add(1).wrapping_sub(offset);
            offset = r.last.wrapping_add(1);
            if sizeres >= maxsize || offset == 0 {
                break;
            }
            idx += 1;
        }
        sizeres
    }

    pub fn is_empty(&self) -> bool {
        self.ranges.is_empty()
    }
}

// Bit helpers (address.cc, address.hh).

/// A mask of the low `size` bytes.
pub fn calc_mask(size: i32) -> u64 {
    if (size as u32) >= 8 {
        u64::MAX
    } else {
        (1u64 << (8 * size)) - 1
    }
}

pub fn pcode_right(val: u64, sa: i64) -> u64 {
    // As address.hh: shifts of 64 or more give 0; a negative amount is
    // what x86-64's shift does with it (modulo 64).
    if sa >= 64 {
        return 0;
    }
    val.wrapping_shr(sa as u32)
}

pub fn pcode_left(val: u64, sa: i64) -> u64 {
    if sa >= 64 {
        return 0;
    }
    val.wrapping_shl(sa as u32)
}

pub fn minimal_mask(val: u64) -> u64 {
    if val > 0xffffffff {
        u64::MAX
    } else if val > 0xffff {
        0xffffffff
    } else if val > 0xff {
        0xffff
    } else {
        0xff
    }
}

pub fn signbit_negative(val: u64, size: i32) -> bool {
    let mask = 0x80u64.wrapping_shl((8 * (size - 1)) as u32);
    val & mask != 0
}

pub fn uintb_negate(v: u64, size: i32) -> u64 {
    !v & calc_mask(size)
}

/// Sign-extend from `sizein` bytes to `sizeout` bytes, as `sign_extend`
/// (shift amounts as x86-64 takes them, modulo 64).
pub fn sign_extend(v: u64, sizein: i32, sizeout: i32) -> u64 {
    let sizein = sizein.min(8) as i64;
    let sizeout = sizeout.min(8) as i64;
    let sval = (v as i64).wrapping_shl(((8 - sizein) * 8) as u32);
    let res = sval.wrapping_shr(((sizeout - sizein) * 8) as u32) as u64;
    res.wrapping_shr(((8 - sizeout) * 8) as u32)
}

/// Sign-extend above `bit`, as the `intb sign_extend(intb,int4)` overload.
pub fn sign_extend_bit(val: i64, bit: i32) -> i64 {
    let sa = (64 - (bit + 1)) as u32;
    val.wrapping_shl(sa).wrapping_shr(sa)
}

/// As `zero_extend(intb,int4)`: clear the bits above `bit`.
pub fn zero_extend_bit(val: i64, bit: i32) -> i64 {
    let sa = (64 - (bit + 1)) as u32;
    (val as u64).wrapping_shl(sa).wrapping_shr(sa) as i64
}

pub fn byte_swap(mut val: u64, mut size: i32) -> u64 {
    let mut res = 0u64;
    while size > 0 {
        res <<= 8;
        res |= val & 0xff;
        val >>= 8;
        size -= 1;
    }
    res
}

pub fn leastsigbit_set(val: u64) -> i32 {
    if val == 0 {
        -1
    } else {
        val.trailing_zeros() as i32
    }
}

pub fn mostsigbit_set(val: u64) -> i32 {
    if val == 0 {
        -1
    } else {
        63 - val.leading_zeros() as i32
    }
}

pub fn popcount(val: u64) -> i32 {
    val.count_ones() as i32
}

pub fn count_leading_zeros(val: u64) -> i32 {
    val.leading_zeros() as i32
}

pub fn coveringmask(val: u64) -> u64 {
    if val == 0 {
        0
    } else {
        u64::MAX >> val.leading_zeros()
    }
}

pub fn bit_transitions(mut val: u64, sz: i32) -> i32 {
    let mut res = 0;
    let mut last = val & 1;
    for _ in 1..8 * sz {
        val >>= 1;
        let cur = val & 1;
        if cur != last {
            res += 1;
            last = cur;
        }
        if val == 0 {
            break;
        }
    }
    res
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bit_helpers_match_ghidras() {
        assert_eq!(calc_mask(1), 0xff);
        assert_eq!(calc_mask(8), u64::MAX);
        assert_eq!(calc_mask(9), u64::MAX);
        assert_eq!(sign_extend(0x80, 1, 4), 0xffffff80);
        assert_eq!(sign_extend(0x7f, 1, 8), 0x7f);
        assert_eq!(sign_extend(0x8000, 2, 8), 0xffffffffffff8000);
        assert_eq!(byte_swap(0x1234, 2), 0x3412);
        assert_eq!(leastsigbit_set(0x10), 4);
        assert_eq!(mostsigbit_set(0x10), 4);
        assert_eq!(coveringmask(0x10), 0x1f);
        assert_eq!(bit_transitions(0b0110, 1), 2);
        assert_eq!(sign_extend_bit(0x80, 7), -128);
    }

    #[test]
    fn addresses_order_as_ghidras() {
        let a = Address::new(3, 10);
        let b = Address::new(4, 0);
        assert!(Address::invalid() < a);
        assert!(a < b);
        assert!(b < Address::maximal());
        let v1 = VarnodeData {
            space: 4,
            offset: 0,
            size: 8,
        };
        let v2 = VarnodeData {
            space: 4,
            offset: 0,
            size: 4,
        };
        assert!(v1 < v2, "bigger sizes come first");
    }

    #[test]
    fn raw_addresses_print_as_ghidras() {
        let sp = AddrSpace::new("ram", SpaceType::Processor, 3, false, 8, 1, 0, 1, 1);
        let mut s = String::new();
        sp.print_raw(&mut s, 0x400517);
        assert_eq!(s, "0x00400517");
        let mut s = String::new();
        sp.print_raw(&mut s, 0x1_0000_0000);
        assert_eq!(s, "0x000100000000");
    }
}
