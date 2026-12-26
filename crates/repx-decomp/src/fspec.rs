// Ported from Ghidra 12.0.3's fspec.hh and fspec.cc (Apache-2.0); see
// third_party/ghidra/NOTICE.
//! Calling conventions (prototype models), function prototypes, and what
//! each call site knows about the function it calls.
//!
//! So far: models as the compiler spec declares them (parameter entries,
//! effects, extra pop, local and parameter ranges), effect lookups, and
//! the call-site records flow and heritage need. Parameter recovery
//! (`ParamActive` trials and `fillinMap`) and the model rules of
//! modelrules.cc are still to come.

use crate::address::*;
use crate::arch::{read_int, Architecture};
use crate::ir::OpId;
use crate::types::TypeId;
use repx_core::pcode::Opcode;
use repx_core::xml::Element;

/// What a call does to a storage location (`EffectRecord`).
pub mod effect {
    pub const UNAFFECTED: u32 = 1;
    pub const KILLEDBYCALL: u32 = 2;
    pub const RETURN_ADDRESS: u32 = 3;
    pub const UNKNOWN_EFFECT: u32 = 4;
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct EffectRecord {
    pub range: VarnodeData,
    pub kind: u32,
}

/// Ghidra's `type_class` for parameter storage.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum TypeClass {
    General = 0,
    Float = 1,
    Ptr = 2,
    HiddenRet = 3,
    Vector = 4,
    Class1 = 100,
    Class2 = 101,
    Class3 = 102,
    Class4 = 103,
}

pub fn string2typeclass(s: &str) -> TypeClass {
    match s {
        "general" => TypeClass::General,
        "float" => TypeClass::Float,
        "ptr" | "pointer" => TypeClass::Ptr,
        "hiddenret" => TypeClass::HiddenRet,
        "vector" => TypeClass::Vector,
        "class1" => TypeClass::Class1,
        "class2" => TypeClass::Class2,
        "class3" => TypeClass::Class3,
        "class4" => TypeClass::Class4,
        _ => TypeClass::General,
    }
}

// ParamEntry flags (Ghidra's numbers).
pub const FORCE_LEFT_JUSTIFY: u32 = 1;
pub const REVERSE_STACK: u32 = 2;
pub const SMALLSIZE_ZEXT: u32 = 4;
pub const SMALLSIZE_SEXT: u32 = 8;
pub const SMALLSIZE_INTTYPE: u32 = 0x20;
pub const SMALLSIZE_FLOATEXT: u32 = 0x40;
pub const EXTRACHECK_HIGH: u32 = 0x80;
pub const EXTRACHECK_LOW: u32 = 0x100;
pub const IS_GROUPED: u32 = 0x200;
pub const OVERLAPPING: u32 = 0x400;
pub const FIRST_STORAGE: u32 = 0x800;

/// How a range relates to a parameter entry (`ParamEntry` containment).
pub mod contain {
    pub const NO_CONTAINMENT: i32 = 0;
    pub const CONTAINS_UNJUSTIFIED: i32 = 1;
    pub const CONTAINS_JUSTIFIED: i32 = 2;
    pub const CONTAINED_BY: i32 = 3;
}

/// One place parameters can be passed (`ParamEntry`).
#[derive(Clone, Debug)]
pub struct ParamEntry {
    pub flags: u32,
    pub kind: TypeClass,
    pub groups: Vec<i32>,
    pub space: SpaceId,
    pub addressbase: u64,
    pub size: i32,
    pub minsize: i32,
    pub alignment: i32,
    pub numslots: i32,
    pub join: Option<JoinRecord>,
    /// Whether the entry's space is big endian.
    pub big_endian: bool,
}

impl ParamEntry {
    pub fn is_grouped(&self) -> bool {
        self.flags & IS_GROUPED != 0
    }
    pub fn is_exclusion(&self) -> bool {
        self.alignment == 0
    }
    pub fn is_overlap(&self) -> bool {
        self.flags & OVERLAPPING != 0
    }
    pub fn is_first_in_class(&self) -> bool {
        self.flags & FIRST_STORAGE != 0
    }
    pub fn is_param_check_high(&self) -> bool {
        self.flags & EXTRACHECK_HIGH != 0
    }
    pub fn is_param_check_low(&self) -> bool {
        self.flags & EXTRACHECK_LOW != 0
    }
    pub fn group(&self) -> i32 {
        self.groups[0]
    }
    pub fn is_reverse_stack(&self) -> bool {
        self.flags & REVERSE_STACK != 0
    }
    /// `isLeftJustified`.
    pub fn is_left_justified(&self) -> bool {
        self.flags & FORCE_LEFT_JUSTIFY != 0 || !self.big_endian
    }
    pub fn base_addr(&self) -> Address {
        Address::new(self.space, self.addressbase)
    }

    /// As `ParamEntry::groupOverlap`.
    pub fn group_overlap(&self, op2: &ParamEntry) -> bool {
        let (mut i, mut j) = (0, 0);
        let mut vt = self.groups[i];
        let mut vo = op2.groups[j];
        while vt != vo {
            if vt < vo {
                i += 1;
                if i >= self.groups.len() {
                    return false;
                }
                vt = self.groups[i];
            } else {
                j += 1;
                if j >= op2.groups.len() {
                    return false;
                }
                vo = op2.groups[j];
            }
        }
        true
    }

    /// As `ParamEntry::subsumesDefinition`.
    pub fn subsumes_definition(&self, op2: &ParamEntry) -> bool {
        if self.kind != TypeClass::General && op2.kind != self.kind {
            return false;
        }
        if self.space != op2.space || op2.addressbase < self.addressbase {
            return false;
        }
        if op2.addressbase + (op2.size - 1) as u64 > self.addressbase + (self.size - 1) as u64 {
            return false;
        }
        self.alignment == op2.alignment
    }

    /// As `ParamEntry::containedBy`.
    pub fn contained_by(&self, addr: &Address, sz: i32) -> bool {
        if self.space != addr.space || self.addressbase < addr.offset {
            return false;
        }
        let entryoff = self.addressbase.wrapping_add((self.size - 1) as u64);
        let rangeoff = addr.offset.wrapping_add((sz - 1) as i64 as u64);
        entryoff <= rangeoff
    }

    /// As `ParamEntry::intersects`.
    pub fn intersects(&self, addr: &Address, sz: i32) -> bool {
        if let Some(j) = &self.join {
            let rangeend = addr.offset.wrapping_add((sz - 1) as i64 as u64);
            for v in &j.pieces {
                if addr.space != v.space {
                    continue;
                }
                let vend = v.offset + v.size as u64 - 1;
                if addr.offset < v.offset && rangeend < vend {
                    continue;
                }
                if addr.offset > v.offset && rangeend > vend {
                    continue;
                }
                return true;
            }
        }
        if self.space != addr.space {
            return false;
        }
        let rangeend = addr.offset.wrapping_add((sz - 1) as i64 as u64);
        let thisend = self.addressbase + (self.size - 1) as u64;
        if addr.offset < self.addressbase && rangeend < thisend {
            return false;
        }
        if addr.offset > self.addressbase && rangeend > thisend {
            return false;
        }
        true
    }

    /// As `ParamEntry::justifiedContain`.
    pub fn justified_contain(&self, arch: &Architecture, addr: &Address, sz: i32) -> i32 {
        if let Some(j) = &self.join {
            let mut res = 0;
            for p in j.pieces.iter().rev() {
                let cur = arch
                    .spaces
                    .justified_contain(&p.addr(), p.size as i32, addr, sz, false);
                if cur < 0 {
                    res += p.size as i32;
                } else {
                    return res + cur;
                }
            }
            return -1;
        }
        if self.alignment == 0 {
            return arch.spaces.justified_contain(
                &self.base_addr(),
                self.size,
                addr,
                sz,
                self.flags & FORCE_LEFT_JUSTIFY != 0,
            );
        }
        if self.space != addr.space {
            return -1;
        }
        let mut startaddr = addr.offset;
        if startaddr < self.addressbase {
            return -1;
        }
        let mut endaddr = startaddr.wrapping_add((sz - 1) as i64 as u64);
        if endaddr < startaddr {
            return -1;
        }
        if endaddr > self.addressbase + (self.size - 1) as u64 {
            return -1;
        }
        startaddr -= self.addressbase;
        endaddr -= self.addressbase;
        if !self.is_left_justified() {
            let res = ((endaddr + 1) % self.alignment as u64) as i32;
            if res == 0 {
                return 0;
            }
            return self.alignment - res;
        }
        (startaddr % self.alignment as u64) as i32
    }

    /// As `ParamEntry::getContainer`.
    pub fn get_container(
        &self,
        arch: &Architecture,
        addr: &Address,
        sz: i32,
    ) -> Option<VarnodeData> {
        let endaddr = arch.spaces.add(addr, (sz - 1) as i64);
        if let Some(j) = &self.join {
            for p in j.pieces.iter().rev() {
                if arch.spaces.overlap(addr, 0, &p.addr(), p.size as i32) >= 0
                    && arch.spaces.overlap(&endaddr, 0, &p.addr(), p.size as i32) >= 0
                {
                    return Some(*p);
                }
            }
            return None;
        }
        let entry = self.base_addr();
        if arch.spaces.overlap(addr, 0, &entry, self.size) < 0 {
            return None;
        }
        if arch.spaces.overlap(&endaddr, 0, &entry, self.size) < 0 {
            return None;
        }
        if self.alignment == 0 {
            return Some(VarnodeData {
                space: self.space,
                offset: self.addressbase,
                size: self.size as u32,
            });
        }
        let al = (addr.offset - self.addressbase) % self.alignment as u64;
        let offset = addr.offset - al;
        let mut size = (endaddr.offset - offset) as i32 + 1;
        let al2 = size % self.alignment;
        if al2 != 0 {
            size += self.alignment - al2;
        }
        Some(VarnodeData {
            space: self.space,
            offset,
            size: size as u32,
        })
    }

    /// As `ParamEntry::contains`.
    pub fn contains(&self, op2: &ParamEntry) -> bool {
        if op2.join.is_some() {
            return false;
        }
        match &self.join {
            None => op2.contained_by(&self.base_addr(), self.size),
            Some(j) => j
                .pieces
                .iter()
                .any(|v| op2.contained_by(&v.addr(), v.size as i32)),
        }
    }

    /// As `ParamEntry::assumedExtension`.
    pub fn assumed_extension(
        &self,
        arch: &Architecture,
        addr: &Address,
        sz: i32,
    ) -> (Opcode, VarnodeData) {
        let none = (
            Opcode::Copy,
            VarnodeData {
                space: 0,
                offset: 0,
                size: 0,
            },
        );
        if self.flags & (SMALLSIZE_ZEXT | SMALLSIZE_SEXT | SMALLSIZE_INTTYPE) == 0 {
            return none;
        }
        if self.alignment != 0 {
            if sz >= self.alignment {
                return none;
            }
        } else if sz >= self.size {
            return none;
        }
        if self.join.is_some() || self.justified_contain(arch, addr, sz) != 0 {
            return none;
        }
        let res = if self.alignment == 0 {
            VarnodeData {
                space: self.space,
                offset: self.addressbase,
                size: self.size as u32,
            }
        } else {
            let adj = (addr.offset - self.addressbase) % self.alignment as u64;
            VarnodeData {
                space: self.space,
                offset: addr.offset - adj,
                size: self.alignment as u32,
            }
        };
        let opc = if self.flags & SMALLSIZE_ZEXT != 0 {
            Opcode::IntZext
        } else if self.flags & SMALLSIZE_INTTYPE != 0 {
            Opcode::Piece
        } else {
            Opcode::IntSext
        };
        (opc, res)
    }

    /// As `ParamEntry::getSlot`.
    pub fn get_slot(&self, addr: &Address, skip: i32) -> i32 {
        let mut res = self.groups[0];
        if self.alignment != 0 {
            let diff = addr
                .offset
                .wrapping_add(skip as i64 as u64)
                .wrapping_sub(self.addressbase);
            let baseslot = (diff as i32) / self.alignment;
            if self.is_reverse_stack() {
                res += (self.numslots - 1) - baseslot;
            } else {
                res += baseslot;
            }
        } else if skip != 0 {
            res = *self.groups.last().unwrap();
        }
        res
    }

    /// As `ParamEntry::getAddrBySlot`.
    pub fn get_addr_by_slot(
        &self,
        arch: &Architecture,
        slotnum: &mut i32,
        sz: i32,
        type_align: i32,
    ) -> Address {
        self.get_addr_by_slot_just(arch, slotnum, sz, type_align, !self.is_left_justified())
    }

    pub fn get_addr_by_slot_just(
        &self,
        arch: &Architecture,
        slotnum: &mut i32,
        sz: i32,
        type_align: i32,
        justify_right: bool,
    ) -> Address {
        if sz < self.minsize {
            return Address::invalid();
        }
        let mut res;
        let spaceused;
        if self.alignment == 0 {
            if *slotnum != 0 || sz > self.size {
                return Address::invalid();
            }
            res = self.base_addr();
            spaceused = self.size;
            if self.flags & SMALLSIZE_FLOATEXT != 0 && sz != self.size {
                // constructFloatExtensionAddress
                let piece = VarnodeData {
                    space: res.space,
                    offset: res.offset,
                    size: self.size as u32,
                };
                return arch.find_add_join(&[piece], sz as u32);
            }
        } else {
            if type_align > self.alignment {
                let tmp = (*slotnum * self.alignment) % type_align;
                if tmp != 0 {
                    *slotnum += (type_align - tmp) / self.alignment;
                }
            }
            let mut slotsused = sz / self.alignment;
            if sz % self.alignment != 0 {
                slotsused += 1;
            }
            if *slotnum + slotsused > self.numslots {
                return Address::invalid();
            }
            spaceused = slotsused * self.alignment;
            let index = if self.is_reverse_stack() {
                self.numslots - *slotnum - slotsused
            } else {
                *slotnum
            };
            res = Address::new(
                self.space,
                self.addressbase + (index * self.alignment) as u64,
            );
            *slotnum += slotsused;
        }
        if justify_right {
            res = arch.spaces.add(&res, (spaceused - sz) as i64);
        }
        res
    }

    /// As `ParamEntry::decode` (with resolveFirst, resolveJoin and
    /// resolveOverlap against the entries before it).
    fn decode(
        arch: &Architecture,
        el: &Element,
        normalstack: bool,
        grouped: bool,
        group: i32,
        cur: &[ParamEntry],
    ) -> Result<ParamEntry, String> {
        let mut flags = 0;
        let mut kind = TypeClass::General;
        let mut size = -1i32;
        let mut minsize = -1i32;
        let mut alignment = 0i32;
        for (k, v) in &el.attrs {
            let num = || {
                read_int(v)
                    .map(|x| x as i64 as i32)
                    .ok_or(format!("bad {k}"))
            };
            match k.as_str() {
                "minsize" => minsize = num()?,
                "size" | "align" => alignment = num()?,
                "maxsize" => size = num()?,
                "storage" | "metatype" => kind = string2typeclass(v),
                "extension" => {
                    flags &= !(SMALLSIZE_ZEXT | SMALLSIZE_SEXT | SMALLSIZE_INTTYPE);
                    match v.as_str() {
                        "sign" => flags |= SMALLSIZE_SEXT,
                        "zero" => flags |= SMALLSIZE_ZEXT,
                        "inttype" => flags |= SMALLSIZE_INTTYPE,
                        "float" => flags |= SMALLSIZE_FLOATEXT,
                        "none" => {}
                        _ => return Err("Bad extension attribute".into()),
                    }
                }
                _ => return Err(format!("Unknown <pentry> attribute {k}")),
            }
        }
        if size == -1 || minsize == -1 {
            return Err("ParamEntry not fully specified".into());
        }
        if alignment == size {
            alignment = 0;
        }
        let st = el.elements().next().ok_or("pentry without storage")?;
        let v = arch.decode_varnode(st)?;
        let sp = arch.spaces.get(v.space);
        let mut e = ParamEntry {
            flags,
            kind,
            groups: vec![group],
            space: v.space,
            addressbase: v.offset,
            size,
            minsize,
            alignment,
            numslots: 1,
            join: None,
            big_endian: sp.is_big_endian(),
        };
        if alignment != 0 {
            e.numslots = size / alignment;
        }
        if sp.is_reverse_justified() {
            if sp.is_big_endian() {
                e.flags |= FORCE_LEFT_JUSTIFY;
            } else {
                return Err("No support for right justification in little endian encoding".into());
            }
        }
        if !normalstack {
            e.flags |= REVERSE_STACK;
            if alignment != 0 && size % alignment != 0 {
                return Err("For positive stack growth, <pentry> size must match alignment".into());
            }
        }
        if grouped {
            e.flags |= IS_GROUPED;
        }
        // resolveFirst
        match cur.last() {
            None => e.flags |= FIRST_STORAGE,
            Some(prev) => {
                if e.kind != prev.kind {
                    e.flags |= FIRST_STORAGE;
                }
            }
        }
        // resolveJoin
        if sp.kind == SpaceType::Join {
            let rec = arch
                .find_join(e.addressbase)
                .ok_or("pentry in the join space without a join record")?;
            e.groups.clear();
            for (i, piece) in rec.pieces.iter().enumerate() {
                let found = cur.iter().rev().find(|x| {
                    x.space == piece.space
                        && x.addressbase == piece.offset
                        && x.size == piece.size as i32
                });
                if let Some(x) = found {
                    e.groups.extend(x.groups.iter().copied());
                    e.flags |= if i == 0 {
                        EXTRACHECK_LOW
                    } else {
                        EXTRACHECK_HIGH
                    };
                }
            }
            if e.groups.is_empty() {
                return Err("<pentry> join must overlap at least one previous entry".into());
            }
            e.groups.sort();
            e.flags |= OVERLAPPING;
            e.join = Some(rec);
        } else {
            // resolveOverlap
            let addr = e.base_addr();
            let mut overlap_set = Vec::new();
            for x in cur {
                if !x.intersects(&addr, e.size) {
                    continue;
                }
                if e.contains(x) {
                    if x.is_overlap() {
                        continue;
                    }
                    overlap_set.extend(x.groups.iter().copied());
                    if e.addressbase == x.addressbase {
                        e.flags |= if sp.is_big_endian() {
                            EXTRACHECK_LOW
                        } else {
                            EXTRACHECK_HIGH
                        };
                    } else {
                        e.flags |= if sp.is_big_endian() {
                            EXTRACHECK_HIGH
                        } else {
                            EXTRACHECK_LOW
                        };
                    }
                } else {
                    return Err("Illegal overlap of <pentry> in compiler spec".into());
                }
            }
            if !overlap_set.is_empty() {
                overlap_set.sort();
                e.groups = overlap_set;
                e.flags |= OVERLAPPING;
            }
        }
        Ok(e)
    }

    /// As `ParamEntry::orderWithinGroup`.
    fn order_within_group(e1: &ParamEntry, e2: &ParamEntry) -> Result<(), String> {
        if e2.minsize > e1.size || e1.minsize > e2.size {
            return Ok(());
        }
        if e1.kind != e2.kind {
            if e1.kind == TypeClass::General {
                return Err(
                    "<pentry> tags with a specific type must come before the general type".into(),
                );
            }
            return Ok(());
        }
        Err("<pentry> tags within a group must be distinguished by size or type".into())
    }
}

/// A model's list of parameter (or return value) entries
/// (`ParamListStandard`, `ParamListStandardOut`, `ParamListRegister`,
/// `ParamListRegisterOut`, `ParamListMerged`).
#[derive(Clone, Debug, Default)]
pub struct ParamList {
    pub entries: Vec<ParamEntry>,
    pub numgroup: i32,
    pub spacebase: Option<SpaceId>,
    pub pointermax: i32,
    pub thisbeforeret: bool,
    pub auto_killed_by_call: bool,
    pub resource_start: Vec<i32>,
    pub maxdelay: i32,
    pub is_output: bool,
    /// The "register" strategy (`ParamListRegister` and its output).
    pub strategy_register: bool,
    /// The list's `<rule>` elements, then any pointermax rule.
    pub rules: Vec<crate::modelrules::ModelRule>,
    /// `ParamListStandardOut::useFillinFallback`.
    pub use_fillin_fallback: bool,
}

impl ParamList {
    fn decode(
        arch: &Architecture,
        el: &Element,
        effects: &mut Vec<EffectRecord>,
        normalstack: bool,
        is_output: bool,
    ) -> Result<ParamList, String> {
        let mut pl = ParamList {
            is_output,
            ..ParamList::default()
        };
        let mut split_float = true;
        for (k, v) in &el.attrs {
            match k.as_str() {
                "pointermax" => pl.pointermax = read_int(v).unwrap_or(0) as i32,
                "thisbeforeretpointer" => pl.thisbeforeret = crate::arch::read_bool(v),
                "killedbycall" => pl.auto_killed_by_call = crate::arch::read_bool(v),
                "separatefloat" => split_float = crate::arch::read_bool(v),
                _ => {}
            }
        }
        let mut seen_rule = false;
        let mut rule_els = Vec::new();
        for sub in el.elements() {
            match sub.name.as_str() {
                "pentry" if !seen_rule => {
                    let g = pl.numgroup;
                    pl.parse_pentry(arch, sub, effects, g, normalstack, split_float, false)?;
                }
                "group" if !seen_rule => {
                    let base = pl.numgroup;
                    let start = pl.entries.len();
                    for p in sub.all("pentry") {
                        pl.parse_pentry(arch, p, effects, base, normalstack, split_float, true)?;
                        let n = pl.entries.len();
                        if pl.entries[n - 1].space == arch.spaces.join {
                            return Err(
                                "<pentry> in the join space not allowed in <group> tag".into()
                            );
                        }
                        if n - 1 > start {
                            ParamEntry::order_within_group(&pl.entries[n - 2], &pl.entries[n - 1])?;
                            if n - 2 > start {
                                ParamEntry::order_within_group(
                                    &pl.entries[n - 3],
                                    &pl.entries[n - 1],
                                )?;
                            }
                        }
                    }
                }
                "rule" => {
                    seen_rule = true;
                    rule_els.push(sub);
                }
                _ => {
                    if seen_rule {
                        return Err(
                            "<pentry> and <group> elements must come before any <modelrule>".into(),
                        );
                    }
                }
            }
        }
        for r in rule_els {
            let rule = crate::modelrules::ModelRule::decode(r, &pl, arch)?;
            pl.rules.push(rule);
        }
        pl.resource_start.push(pl.numgroup);
        pl.maxdelay = pl
            .entries
            .iter()
            .map(|e| arch.spaces.get(e.space).delay)
            .max()
            .unwrap_or(0)
            .max(0);
        if pl.pointermax > 0 {
            let rule = crate::modelrules::ModelRule::pointer_max(&pl, pl.pointermax);
            pl.rules.push(rule);
        }
        if is_output {
            // ParamListStandardOut::initialize
            pl.use_fillin_fallback = !pl.rules.iter().any(|r| r.can_affect_fillin_output());
            if pl.use_fillin_fallback {
                pl.auto_killed_by_call = true;
            }
        }
        Ok(pl)
    }

    /// As `ParamListStandard::parsePentry`.
    #[allow(clippy::too_many_arguments)]
    fn parse_pentry(
        &mut self,
        arch: &Architecture,
        el: &Element,
        effects: &mut Vec<EffectRecord>,
        groupid: i32,
        normalstack: bool,
        split_float: bool,
        grouped: bool,
    ) -> Result<(), String> {
        let last_class = match self.entries.last() {
            Some(e) if e.is_grouped() => TypeClass::General,
            Some(e) => e.kind,
            None => TypeClass::Class4,
        };
        let e = ParamEntry::decode(arch, el, normalstack, grouped, groupid, &self.entries)?;
        if split_float {
            let cur = if grouped { TypeClass::General } else { e.kind };
            if last_class != cur {
                if last_class < cur {
                    return Err("parameter list entries must be ordered by storage class".into());
                }
                self.resource_start.push(groupid);
            }
        }
        let sp = arch.spaces.get(e.space);
        if sp.kind == SpaceType::Spacebase {
            self.spacebase = Some(e.space);
        } else if self.auto_killed_by_call {
            effects.push(EffectRecord {
                range: VarnodeData {
                    space: e.space,
                    offset: e.addressbase,
                    size: e.size as u32,
                },
                kind: effect::KILLEDBYCALL,
            });
        }
        let maxgroup = e.groups.last().copied().unwrap_or(0) + 1;
        if maxgroup > self.numgroup {
            self.numgroup = maxgroup;
        }
        self.entries.push(e);
        Ok(())
    }

    /// Entries whose resolver range contains `offset` in `space`, in list
    /// order (`ParamEntryResolver::find`).
    fn resolve(&self, space: SpaceId, offset: u64) -> Vec<usize> {
        let mut v = Vec::new();
        for (k, e) in self.entries.iter().enumerate() {
            match &e.join {
                Some(j) => {
                    if j.pieces.iter().any(|p| {
                        p.space == space && p.offset <= offset && offset < p.offset + p.size as u64
                    }) {
                        v.push(k);
                    }
                }
                None => {
                    if e.space == space
                        && e.addressbase <= offset
                        && offset <= e.addressbase + (e.size - 1) as u64
                    {
                        v.push(k);
                    }
                }
            }
        }
        v
    }

    /// Entries whose resolver range meets `[first, last]`, ordered by where
    /// they start (`find_begin`..`find_end`).
    fn resolve_range(&self, space: SpaceId, first: u64, last: u64) -> Vec<usize> {
        let mut v: Vec<(u64, usize)> = Vec::new();
        for (k, e) in self.entries.iter().enumerate() {
            let ranges: Vec<(SpaceId, u64, u64)> = match &e.join {
                Some(j) => j
                    .pieces
                    .iter()
                    .map(|p| (p.space, p.offset, p.offset + p.size as u64 - 1))
                    .collect(),
                None => vec![(e.space, e.addressbase, e.addressbase + (e.size - 1) as u64)],
            };
            for (s, f, l) in ranges {
                if s == space && f <= last && l >= first {
                    v.push((l, k));
                }
            }
        }
        v.sort();
        v.into_iter().map(|x| x.1).collect()
    }

    /// As `ParamListStandard::findEntry`.
    pub fn find_entry(
        &self,
        arch: &Architecture,
        loc: &Address,
        size: i32,
        just: bool,
    ) -> Option<usize> {
        for k in self.resolve(loc.space, loc.offset) {
            let e = &self.entries[k];
            if e.minsize > size {
                continue;
            }
            if !just || e.justified_contain(arch, loc, size) == 0 {
                return Some(k);
            }
        }
        None
    }

    /// As `ParamListStandard::characterizeAsParam`.
    pub fn characterize_as_param(&self, arch: &Architecture, loc: &Address, size: i32) -> i32 {
        let hits = self.resolve(loc.space, loc.offset);
        let mut res_contains = false;
        let mut res_contained_by = false;
        for &k in &hits {
            let e = &self.entries[k];
            let off = e.justified_contain(arch, loc, size);
            if off == 0 {
                return contain::CONTAINS_JUSTIFIED;
            } else if off > 0 {
                res_contains = true;
            }
            if e.is_exclusion() && e.contained_by(loc, size) {
                res_contained_by = true;
            }
        }
        if res_contains {
            return contain::CONTAINS_UNJUSTIFIED;
        }
        if res_contained_by {
            return contain::CONTAINED_BY;
        }
        let end = loc.offset.wrapping_add((size - 1) as i64 as u64);
        for k in self.resolve_range(loc.space, loc.offset, end) {
            let e = &self.entries[k];
            if e.is_exclusion() && e.contained_by(loc, size) {
                return contain::CONTAINED_BY;
            }
        }
        contain::NO_CONTAINMENT
    }

    /// As `ParamListStandard::selectUnreferenceEntry`.
    fn select_unreference_entry(&self, grp: i32, pref: TypeClass) -> Option<usize> {
        let mut best_score = -1;
        let mut best = None;
        for (k, e) in self.entries.iter().enumerate() {
            if e.group() != grp {
                continue;
            }
            let score = if e.kind == pref {
                2
            } else if pref == TypeClass::General {
                1
            } else {
                0
            };
            if score > best_score {
                best_score = score;
                best = Some(k);
            }
        }
        best
    }

    /// As `ParamListStandard::buildTrialMap`.
    fn build_trial_map(&self, arch: &Architecture, active: &mut ParamActive) {
        let mut hitlist: Vec<Option<usize>> = Vec::new();
        let (mut float_count, mut int_count) = (0, 0);
        for i in 0..active.trial.len() {
            let (a, s) = (active.trial[i].addr, active.trial[i].size);
            match self.find_entry(arch, &a, s, true) {
                None => active.trial[i].mark_no_use(),
                Some(k) => {
                    active.trial[i].entry = Some(k);
                    active.trial[i].offset = 0;
                    if active.trial[i].is_active() {
                        if self.entries[k].kind == TypeClass::Float {
                            float_count += 1;
                        } else {
                            int_count += 1;
                        }
                    }
                    let grp = self.entries[k].group() as usize;
                    while hitlist.len() <= grp {
                        hitlist.push(None);
                    }
                    if hitlist[grp].is_none() {
                        hitlist[grp] = Some(k);
                    }
                }
            }
        }
        for i in 0..hitlist.len() {
            match hitlist[i] {
                None => {
                    let pref = if float_count > int_count {
                        TypeClass::Float
                    } else {
                        TypeClass::General
                    };
                    let Some(k) = self.select_unreference_entry(i as i32, pref) else {
                        continue;
                    };
                    let e = &self.entries[k];
                    let sz = if e.is_exclusion() {
                        e.size
                    } else {
                        e.alignment
                    };
                    let mut nextslot = 0;
                    let addr = e.get_addr_by_slot(arch, &mut nextslot, sz, 1);
                    let pos = active.trial.len();
                    active.register_trial(arch, addr, sz);
                    active.trial[pos].mark_unref();
                    active.trial[pos].entry = Some(k);
                    active.trial[pos].offset = 0;
                }
                Some(k) if !self.entries[k].is_exclusion() => {
                    let e = &self.entries[k];
                    let mut slotlist: Vec<i32> = Vec::new();
                    for t in &active.trial {
                        if t.entry != Some(k) {
                            continue;
                        }
                        let mut slot = e.get_slot(&t.addr, 0) - e.group();
                        let mut endslot = e.get_slot(&t.addr, t.size - 1) - e.group();
                        if endslot < slot {
                            std::mem::swap(&mut slot, &mut endslot);
                        }
                        while slotlist.len() as i32 <= endslot {
                            slotlist.push(0);
                        }
                        while slot <= endslot {
                            if slot >= 0 {
                                slotlist[slot as usize] = 1;
                            }
                            slot += 1;
                        }
                    }
                    for (j, &v) in slotlist.iter().enumerate() {
                        if v == 0 {
                            let mut nextslot = j as i32;
                            let addr = e.get_addr_by_slot(arch, &mut nextslot, e.alignment, 1);
                            let pos = active.trial.len();
                            active.register_trial(arch, addr, e.alignment);
                            active.trial[pos].mark_unref();
                            active.trial[pos].entry = Some(k);
                            active.trial[pos].offset = 0;
                        }
                    }
                }
                _ => {}
            }
        }
        active.sort_trials(self);
    }

    /// As `ParamListStandard::separateSections`.
    fn separate_sections(&self, active: &ParamActive) -> Result<Vec<usize>, String> {
        let num = active.trial.len();
        let mut starts = vec![0usize];
        let mut next_group = *self.resource_start.get(1).unwrap_or(&i32::MAX);
        let mut next_section = 2;
        for (cur, t) in active.trial.iter().enumerate() {
            let Some(k) = t.entry else { continue };
            if self.entries[k].group() >= next_group {
                if next_section > self.resource_start.len() {
                    return Err("Missing next resource start".into());
                }
                next_group = *self.resource_start.get(next_section).unwrap_or(&i32::MAX);
                next_section += 1;
                starts.push(cur);
            }
        }
        starts.push(num);
        Ok(starts)
    }

    /// As `ParamListStandard::markGroupNoUse`.
    fn mark_group_no_use(&self, active: &mut ParamActive, active_trial: usize, trial_start: usize) {
        let ae = active.trial[active_trial].entry.unwrap();
        for i in trial_start..active.trial.len() {
            if i == active_trial {
                continue;
            }
            if active.trial[i].is_definitely_not_used() {
                continue;
            }
            let oe = active.trial[i].entry.unwrap();
            if !self.entries[oe].group_overlap(&self.entries[ae]) {
                break;
            }
            active.trial[i].mark_no_use();
        }
    }

    /// As `ParamListStandard::markBestInactive`.
    fn mark_best_inactive(
        &self,
        active: &mut ParamActive,
        group: i32,
        group_start: usize,
        pref: TypeClass,
    ) {
        let mut best_trial: i32 = -1;
        let mut best_score = -1;
        for i in group_start..active.trial.len() {
            let t = &active.trial[i];
            if t.is_definitely_not_used() {
                continue;
            }
            let e = &self.entries[t.entry.unwrap()];
            if e.group() != group {
                break;
            }
            if e.groups.len() > 1 {
                continue;
            }
            let mut score = 0;
            if t.has_ancestor_realistic() {
                score += 5;
                if t.has_ancestor_solid() {
                    score += 5;
                }
            }
            if e.kind == pref {
                score += 1;
            }
            if score > best_score {
                best_score = score;
                best_trial = i as i32;
            }
        }
        if best_trial >= 0 {
            self.mark_group_no_use(active, best_trial as usize, group_start);
        }
    }

    /// As `ParamListStandard::forceExclusionGroup`.
    fn force_exclusion_group(&self, active: &mut ParamActive) {
        let mut cur_group = -1;
        let mut group_start = 0usize;
        let mut inactive_count = 0;
        for i in 0..active.trial.len() {
            let t = &active.trial[i];
            if t.is_definitely_not_used() || !self.entries[t.entry.unwrap()].is_exclusion() {
                continue;
            }
            let grp = self.entries[t.entry.unwrap()].group();
            if grp != cur_group {
                if inactive_count > 1 {
                    self.mark_best_inactive(active, cur_group, group_start, TypeClass::General);
                }
                cur_group = grp;
                group_start = i;
                inactive_count = 0;
            }
            if active.trial[i].is_active() {
                self.mark_group_no_use(active, i, group_start);
            } else {
                inactive_count += 1;
            }
        }
        if inactive_count > 1 {
            self.mark_best_inactive(active, cur_group, group_start, TypeClass::General);
        }
    }

    /// As `ParamListStandard::forceNoUse`.
    fn force_no_use(&self, active: &mut ParamActive, start: usize, stop: usize) {
        let mut seendefnouse = false;
        let mut curgroup = -1;
        let mut alldefnouse = false;
        for i in start..stop {
            let Some(k) = active.trial[i].entry else {
                continue;
            };
            let grp = self.entries[k].group();
            let exclusion = self.entries[k].is_exclusion();
            if grp <= curgroup && exclusion {
                if !active.trial[i].is_definitely_not_used() {
                    alldefnouse = false;
                }
            } else {
                if alldefnouse {
                    seendefnouse = true;
                }
                alldefnouse = active.trial[i].is_definitely_not_used();
                curgroup = grp;
            }
            if seendefnouse {
                active.trial[i].mark_inactive();
            }
        }
    }

    /// `ParamTrial::slotGroup`.
    fn slot_group(&self, t: &ParamTrial) -> i32 {
        self.entries[t.entry.unwrap()].get_slot(&t.addr, t.size - 1)
    }

    /// As `ParamListStandard::forceInactiveChain`.
    fn force_inactive_chain(
        &self,
        arch: &Architecture,
        active: &mut ParamActive,
        maxchain: i32,
        start: usize,
        stop: usize,
        groupstart: i32,
    ) {
        let mut seenchain = false;
        let mut chainlength = 0;
        let mut max: i64 = -1;
        for i in start..stop {
            if active.trial[i].is_definitely_not_used() {
                continue;
            }
            if !active.trial[i].is_active() {
                if active.trial[i].is_unref()
                    && active.recoversubcall
                    && arch.spaces.get(active.trial[i].addr.space).kind == SpaceType::Spacebase
                {
                    seenchain = true;
                }
                if i == start {
                    chainlength += self.slot_group(&active.trial[i]) - groupstart + 1;
                } else {
                    chainlength +=
                        self.slot_group(&active.trial[i]) - self.slot_group(&active.trial[i - 1]);
                }
                if chainlength > maxchain {
                    seenchain = true;
                }
            } else {
                chainlength = 0;
                if !seenchain {
                    max = i as i64;
                }
            }
            if seenchain {
                active.trial[i].mark_inactive();
            }
        }
        if max >= start as i64 {
            for i in start..=max as usize {
                if active.trial[i].is_definitely_not_used() {
                    continue;
                }
                if !active.trial[i].is_active() {
                    active.trial[i].mark_active();
                }
            }
        }
    }

    /// As `ParamList::fillinMap` for each kind of list.
    pub fn fillin_map(&self, arch: &Architecture, active: &mut ParamActive) -> Result<(), String> {
        if active.trial.is_empty() {
            return Ok(());
        }
        if self.is_output {
            // ParamListStandardOut::fillinMap (RegisterOut inherits it).
            if self.use_fillin_fallback {
                self.fillin_map_fallback(arch, active, false);
                return Ok(());
            }
            for i in 0..active.trial.len() {
                active.trial[i].entry = None;
                active.trial[i].offset = 0;
                if !active.trial[i].is_active() {
                    continue;
                }
                let (a, sz) = (active.trial[i].addr, active.trial[i].size);
                let Some(k) = self.find_entry(arch, &a, sz, false) else {
                    active.trial[i].mark_no_use();
                    continue;
                };
                let res = self.entries[k].justified_contain(arch, &a, sz);
                let t = &active.trial[i];
                if (t.is_rem_formed() || t.is_ind_create_formed())
                    && !self.entries[k].is_first_in_class()
                {
                    active.trial[i].mark_no_use();
                    continue;
                }
                active.trial[i].entry = Some(k);
                active.trial[i].offset = res;
            }
            active.sort_trials(self);
            for r in &self.rules {
                if r.fillin_output_map(self, active) {
                    for t in active.trial.iter_mut() {
                        if t.is_active() {
                            t.mark_used();
                        } else {
                            t.mark_no_use();
                            t.entry = None;
                            t.offset = 0;
                        }
                    }
                    return Ok(());
                }
            }
            self.fillin_map_fallback(arch, active, true);
            return Ok(());
        }
        if self.strategy_register {
            // ParamListRegister::fillinMap
            for i in 0..active.trial.len() {
                let (a, s) = (active.trial[i].addr, active.trial[i].size);
                match self.find_entry(arch, &a, s, true) {
                    None => active.trial[i].mark_no_use(),
                    Some(k) => {
                        active.trial[i].entry = Some(k);
                        active.trial[i].offset = 0;
                        if active.trial[i].is_active() {
                            active.trial[i].mark_used();
                        }
                    }
                }
            }
            active.sort_trials(self);
            return Ok(());
        }
        if self.entries.is_empty() {
            return Err(
                "Cannot derive parameter storage for prototype model without parameter entries"
                    .into(),
            );
        }
        self.build_trial_map(arch, active);
        self.force_exclusion_group(active);
        let starts = self.separate_sections(active)?;
        let num_section = starts.len() - 1;
        for i in 0..num_section {
            self.force_no_use(active, starts[i], starts[i + 1]);
        }
        for i in 0..num_section {
            let gs = *self.resource_start.get(i).unwrap_or(&0);
            self.force_inactive_chain(arch, active, 2, starts[i], starts[i + 1], gs);
        }
        for t in active.trial.iter_mut() {
            if t.is_active() {
                t.mark_used();
            }
        }
        Ok(())
    }

    /// As `ParamListStandardOut::fillinMapFallback`.
    fn fillin_map_fallback(&self, arch: &Architecture, active: &mut ParamActive, first_only: bool) {
        let mut bestentry: Option<usize> = None;
        let mut bestcover = 0;
        let mut bestclass = TypeClass::Ptr;
        for (k, cur) in self.entries.iter().enumerate() {
            if first_only && !cur.is_first_in_class() && cur.is_exclusion() && cur.groups.len() == 1
            {
                continue;
            }
            let mut putativematch = false;
            for t in active.trial.iter_mut() {
                if t.is_active() {
                    let res = cur.justified_contain(arch, &t.addr, t.size);
                    if res >= 0 {
                        t.entry = Some(k);
                        t.offset = res;
                        putativematch = true;
                    } else {
                        t.entry = None;
                        t.offset = 0;
                    }
                } else {
                    t.entry = None;
                    t.offset = 0;
                }
            }
            if !putativematch {
                continue;
            }
            active.sort_trials(self);
            let mut offmatch = 0;
            let mut k2 = 0;
            while k2 < active.trial.len() {
                let t = &active.trial[k2];
                if t.entry.is_none() {
                    k2 += 1;
                    continue;
                }
                if offmatch != t.offset {
                    break;
                }
                if ((offmatch == 0 && cur.is_param_check_low())
                    || (offmatch != 0 && cur.is_param_check_high()))
                    && (t.is_rem_formed() || t.is_ind_create_formed())
                {
                    break;
                }
                offmatch += t.size;
                k2 += 1;
            }
            if offmatch < cur.minsize {
                k2 = 0;
            }
            if k2 == active.trial.len() && (cur.kind < bestclass || offmatch > bestcover) {
                bestentry = Some(k);
                bestcover = offmatch;
                bestclass = cur.kind;
            }
        }
        match bestentry {
            None => {
                for t in active.trial.iter_mut() {
                    t.mark_no_use();
                }
            }
            Some(b) => {
                let be = &self.entries[b];
                for t in active.trial.iter_mut() {
                    if t.is_active() {
                        let res = be.justified_contain(arch, &t.addr, t.size);
                        if res >= 0 {
                            t.mark_used();
                            t.entry = Some(b);
                            t.offset = res;
                        } else {
                            t.mark_no_use();
                            t.entry = None;
                            t.offset = 0;
                        }
                    } else {
                        t.mark_no_use();
                        t.entry = None;
                        t.offset = 0;
                    }
                }
                active.sort_trials(self);
            }
        }
    }

    /// As `ParamList::possibleParam`.
    pub fn possible_param(&self, arch: &Architecture, loc: &Address, size: i32) -> bool {
        if self.is_output {
            return self
                .entries
                .iter()
                .any(|e| e.justified_contain(arch, loc, size) >= 0);
        }
        self.find_entry(arch, loc, size, true).is_some()
    }

    /// As `ParamListStandard::possibleParamWithSlot`.
    pub fn possible_param_with_slot(
        &self,
        arch: &Architecture,
        loc: &Address,
        size: i32,
    ) -> Option<(i32, i32)> {
        let k = self.find_entry(arch, loc, size, true)?;
        let e = &self.entries[k];
        let slot = e.get_slot(loc, 0);
        let slotsize = if e.is_exclusion() {
            e.groups.len() as i32
        } else {
            ((size - 1) / e.alignment) + 1
        };
        Some((slot, slotsize))
    }

    /// As `ParamListStandard::checkJoin`.
    pub fn check_join(
        &self,
        arch: &Architecture,
        hiaddr: &Address,
        hisize: i32,
        loaddr: &Address,
        losize: i32,
    ) -> bool {
        let Some(hi) = self.find_entry(arch, hiaddr, hisize, true) else {
            return false;
        };
        let Some(lo) = self.find_entry(arch, loaddr, losize, true) else {
            return false;
        };
        let (eh, el) = (&self.entries[hi], &self.entries[lo]);
        if eh.group() == el.group() {
            if eh.is_exclusion() || el.is_exclusion() {
                return false;
            }
            if !arch.spaces.is_contiguous(hiaddr, hisize, loaddr, losize) {
                return false;
            }
            if (hiaddr.offset - eh.addressbase) % eh.alignment as u64 != 0 {
                return false;
            }
            if (loaddr.offset - el.addressbase) % el.alignment as u64 != 0 {
                return false;
            }
            return true;
        }
        let sizesum = hisize + losize;
        self.entries.iter().any(|e| {
            e.size >= sizesum
                && e.justified_contain(arch, loaddr, losize) == 0
                && e.justified_contain(arch, hiaddr, hisize) == losize
        })
    }

    /// As `ParamListStandard::checkSplit`.
    pub fn check_split(
        &self,
        arch: &Architecture,
        loc: &Address,
        size: i32,
        splitpoint: i32,
    ) -> bool {
        let loc2 = arch.spaces.add(loc, splitpoint as i64);
        self.find_entry(arch, loc, splitpoint, true).is_some()
            && self
                .find_entry(arch, &loc2, size - splitpoint, true)
                .is_some()
    }

    /// As `ParamListStandard::getBiggestContainedParam`.
    pub fn get_biggest_contained_param(
        &self,
        _arch: &Architecture,
        loc: &Address,
        size: i32,
    ) -> Option<VarnodeData> {
        let end = loc.offset.wrapping_add((size - 1) as i64 as u64);
        if end < loc.offset {
            return None;
        }
        let mut max: Option<usize> = None;
        for k in self.resolve_range(loc.space, loc.offset, end) {
            let e = &self.entries[k];
            if e.contained_by(loc, size) {
                match max {
                    None => max = Some(k),
                    Some(m) if e.size > self.entries[m].size => max = Some(k),
                    _ => {}
                }
            }
        }
        let m = &self.entries[max?];
        if !m.is_exclusion() {
            return None;
        }
        Some(VarnodeData {
            space: m.space,
            offset: m.addressbase,
            size: m.size as u32,
        })
    }

    /// As `ParamListStandard::unjustifiedContainer`.
    pub fn unjustified_container(
        &self,
        arch: &Architecture,
        loc: &Address,
        size: i32,
    ) -> Option<VarnodeData> {
        for e in &self.entries {
            if e.minsize > size {
                continue;
            }
            let just = e.justified_contain(arch, loc, size);
            if just < 0 {
                continue;
            }
            if just == 0 {
                return None;
            }
            return e.get_container(arch, loc, size);
        }
        None
    }

    /// As `ParamListStandard::assumedExtension`.
    pub fn assumed_extension(
        &self,
        arch: &Architecture,
        addr: &Address,
        size: i32,
    ) -> (Opcode, VarnodeData) {
        for e in &self.entries {
            if e.minsize > size {
                continue;
            }
            let r = e.assumed_extension(arch, addr, size);
            if r.0 != Opcode::Copy {
                return r;
            }
        }
        (
            Opcode::Copy,
            VarnodeData {
                space: 0,
                offset: 0,
                size: 0,
            },
        )
    }

    /// The stack ranges entries can occupy (`getRangeList`).
    pub fn stack_ranges(&self, stack: SpaceId, out: &mut RangeList) {
        for e in &self.entries {
            if e.space != stack {
                continue;
            }
            let first = e.addressbase;
            let last = first + e.size as u64 - 1;
            out.insert(stack, first, last);
        }
    }

    /// As `ParamListStandard::getStackEntry`.
    /// As `ParamListStandard::isBigEndian`.
    pub fn is_big_endian(&self, arch: &Architecture) -> bool {
        self.entries
            .first()
            .is_some_and(|e| arch.spaces.get(e.space).is_big_endian())
    }

    /// As `ParamListStandard::extractTiles`.
    pub fn extract_tiles(&self, ty: TypeClass) -> Vec<usize> {
        (0..self.entries.len())
            .filter(|&k| {
                let e = &self.entries[k];
                e.is_exclusion() && e.kind == ty && e.groups.len() == 1
            })
            .collect()
    }

    /// As `ParamListStandard::assignAddressFallback`.
    pub fn assign_address_fallback(
        &self,
        arch: &Architecture,
        resource: TypeClass,
        tp: TypeId,
        match_exact: bool,
        status: &mut [i32],
        param: &mut crate::modelrules::ParameterPieces,
    ) -> u32 {
        let (asize, align) = {
            let t = arch.types.borrow();
            let d = t.get(tp);
            (d.align_size, d.alignment)
        };
        for e in &self.entries {
            let grp = e.groups[0] as usize;
            if grp >= status.len() || status[grp] < 0 {
                continue;
            }
            if resource != e.kind && (match_exact || e.kind != TypeClass::General) {
                continue;
            }
            param.addr = e.get_addr_by_slot(arch, &mut status[grp], asize, align);
            if param.addr.is_invalid() {
                continue;
            }
            if e.is_exclusion() {
                for &g in &e.groups {
                    if let Some(s) = status.get_mut(g as usize) {
                        *s = -1;
                    }
                }
            }
            param.ty = tp;
            param.flags = 0;
            return crate::modelrules::resp::SUCCESS;
        }
        crate::modelrules::resp::FAIL
    }

    /// As `ParamListStandard::assignAddress`.
    pub fn assign_address(
        &self,
        arch: &Architecture,
        dt: TypeId,
        proto: &crate::types::ProtoPieces,
        pos: i32,
        status: &mut Vec<i32>,
        res: &mut crate::modelrules::ParameterPieces,
    ) -> u32 {
        for r in &self.rules {
            let code = r.assign_address(self, arch, dt, proto, pos, status, res);
            if code != crate::modelrules::resp::FAIL {
                return code;
            }
        }
        let store = crate::modelrules::metatype2typeclass(arch.types.borrow().meta(dt));
        self.assign_address_fallback(arch, store, dt, false, status, res)
    }

    /// As `assignMap` of `ParamListStandard` (inputs), and of
    /// `ParamListStandardOut` and `ParamListRegisterOut` (outputs).
    pub fn assign_map(
        &self,
        arch: &Architecture,
        proto: &crate::types::ProtoPieces,
        res: &mut Vec<crate::modelrules::ParameterPieces>,
    ) -> Result<(), String> {
        use crate::modelrules::{resp, ParameterPieces};
        let mut status = vec![0i32; self.numgroup.max(0) as usize];
        let void = arch.types.borrow_mut().get_type_void();
        let name = |t: TypeId| arch.types.borrow().get(t).name.clone();
        if self.is_output {
            let outtype = proto.outtype.unwrap_or(void);
            res.push(ParameterPieces::new(outtype));
            let is_void = arch.types.borrow().meta(outtype) == crate::types::Meta::Void;
            if self.strategy_register {
                if !is_void {
                    let k = res.len() - 1;
                    self.assign_address(arch, outtype, proto, -1, &mut status, &mut res[k]);
                    if res[k].addr.is_invalid() {
                        return Err(format!(
                            "Cannot assign parameter address for {}",
                            name(outtype)
                        ));
                    }
                }
                return Ok(());
            }
            if is_void {
                return Ok(());
            }
            let k = res.len() - 1;
            let mut code = self.assign_address(arch, outtype, proto, -1, &mut status, &mut res[k]);
            if code == resp::FAIL {
                code = resp::HIDDENRET_PTRPARAM;
            }
            if matches!(
                code,
                resp::HIDDENRET_PTRPARAM
                    | resp::HIDDENRET_SPECIALREG
                    | resp::HIDDENRET_SPECIALREG_VOID
            ) {
                let spc = self.spacebase.unwrap_or(arch.spaces.default_data);
                let sp = arch.spaces.get(spc);
                let (ps, ws) = (sp.addr_size as i32, sp.word_size);
                let ptr = arch.types.borrow_mut().get_type_pointer(ps, outtype, ws);
                if code == resp::HIDDENRET_SPECIALREG_VOID {
                    res[k].ty = void;
                } else {
                    res[k].ty = ptr;
                    if self.assign_address(arch, ptr, proto, -1, &mut status, &mut res[k])
                        == resp::FAIL
                    {
                        return Err("Cannot assign return value as a pointer".into());
                    }
                }
                res[k].flags = pp::INDIRECTSTORAGE;
                let special =
                    code == resp::HIDDENRET_SPECIALREG || code == resp::HIDDENRET_SPECIALREG_VOID;
                let mut hidden = ParameterPieces::new(ptr);
                hidden.flags = if special { pp::HIDDENRETPARM } else { 0 };
                res.push(hidden);
            }
            return Ok(());
        }
        if res.len() == 2 {
            let dt = res[1].ty;
            if res[1].flags & pp::HIDDENRETPARM != 0 {
                if self.assign_address_fallback(
                    arch,
                    TypeClass::HiddenRet,
                    dt,
                    false,
                    &mut status,
                    &mut res[1],
                ) == resp::FAIL
                {
                    return Err(format!("Cannot assign parameter address for {}", name(dt)));
                }
            } else if self.assign_address(arch, dt, proto, 0, &mut status, &mut res[1])
                == resp::FAIL
            {
                return Err(format!("Cannot assign parameter address for {}", name(dt)));
            }
            res[1].flags |= pp::HIDDENRETPARM;
        }
        for (i, &dt) in proto.intypes.iter().enumerate() {
            res.push(ParameterPieces::new(dt));
            let k = res.len() - 1;
            let code = self.assign_address(arch, dt, proto, i as i32, &mut status, &mut res[k]);
            if code == resp::FAIL || code == resp::NO_ASSIGNMENT {
                return Err(format!("Cannot assign parameter address for {}", name(dt)));
            }
        }
        Ok(())
    }

    pub fn get_stack_entry(&self, arch: &Architecture) -> Option<usize> {
        let k = self.entries.len().checked_sub(1)?;
        let e = &self.entries[k];
        if !e.is_exclusion() && arch.spaces.get(e.space).kind == SpaceType::Spacebase {
            return Some(k);
        }
        None
    }
}

/// A calling convention (`ProtoModel`).
#[derive(Clone, Debug)]
pub struct ProtoModel {
    pub name: String,
    pub extrapop: i32,
    pub input: ParamList,
    pub output: ParamList,
    pub effects: Vec<EffectRecord>,
    pub likelytrash: Vec<VarnodeData>,
    pub internalstorage: Vec<VarnodeData>,
    pub localrange: RangeList,
    pub paramrange: RangeList,
    pub stackgrowsnegative: bool,
    pub has_this: bool,
    pub is_construct: bool,
}

/// Extra pop is unknown (`ProtoModel::extrapop_unknown`).
pub const EXTRAPOP_UNKNOWN: i32 = 0x8000;

fn effect_cmp(a: &VarnodeData, b: &VarnodeData) -> std::cmp::Ordering {
    // EffectRecord::compareByAddress: by space index then offset.
    a.space.cmp(&b.space).then(a.offset.cmp(&b.offset))
}

impl ProtoModel {
    /// As `ProtoModel::assignParameterStorage`.
    pub fn assign_parameter_storage(
        &self,
        arch: &Architecture,
        proto: &crate::types::ProtoPieces,
        res: &mut Vec<crate::modelrules::ParameterPieces>,
        ignore_output_error: bool,
    ) -> Result<(), String> {
        if ignore_output_error {
            if self.output.assign_map(arch, proto, res).is_err() {
                res.clear();
                let void = arch.types.borrow_mut().get_type_void();
                res.push(crate::modelrules::ParameterPieces::new(void));
            }
        } else {
            self.output.assign_map(arch, proto, res)?;
        }
        self.input.assign_map(arch, proto, res)?;
        if self.has_this && res.len() > 1 {
            let mut this_index = 1;
            if res[1].flags & pp::HIDDENRETPARM != 0 && res.len() > 2 {
                if self.input.thisbeforeret {
                    // ParameterPieces::swapMarkup
                    let (a, b) = (res[1].clone(), res[2].clone());
                    res[1].ty = b.ty;
                    res[1].flags = b.flags;
                    res[2].ty = a.ty;
                    res[2].flags = a.flags;
                } else {
                    this_index = 2;
                }
            }
            res[this_index].flags |= pp::ISTHIS;
        }
        Ok(())
    }

    pub fn decode(arch: &Architecture, el: &Element) -> Result<ProtoModel, String> {
        let stack = arch.stack_space();
        let stackgrowsnegative = stack.map_or(true, |s| arch.spaces.get(s).stack_grows_negative);
        let mut m = ProtoModel {
            name: String::new(),
            extrapop: -300,
            input: ParamList::default(),
            output: ParamList::default(),
            effects: Vec::new(),
            likelytrash: Vec::new(),
            internalstorage: Vec::new(),
            localrange: RangeList::default(),
            paramrange: RangeList::default(),
            stackgrowsnegative,
            has_this: false,
            is_construct: false,
        };
        let mut strategy = String::new();
        for (k, v) in &el.attrs {
            match k.as_str() {
                "name" => m.name = v.clone(),
                "extrapop" => {
                    m.extrapop = if v == "unknown" {
                        EXTRAPOP_UNKNOWN
                    } else {
                        read_int(v).ok_or("bad extrapop")? as i64 as i32
                    }
                }
                "stackshift" => {}
                "strategy" => strategy = v.clone(),
                "hasthis" => m.has_this = v == "true",
                "constructor" => m.is_construct = v == "true",
                _ => return Err(format!("Unknown prototype attribute {k}")),
            }
        }
        if m.name == "__thiscall" {
            m.has_this = true;
        }
        if m.extrapop == -300 {
            return Err("Missing prototype attributes".into());
        }
        let mut sawlocal = false;
        let mut sawparam = false;
        let mut sawret = false;
        for sub in el.elements() {
            match sub.name.as_str() {
                "input" => {
                    m.input =
                        ParamList::decode(arch, sub, &mut m.effects, stackgrowsnegative, false)?;
                    m.input.strategy_register = strategy == "register";
                    if let Some(s) = stack {
                        m.input.stack_ranges(s, &mut m.paramrange);
                        if !m.paramrange.is_empty() {
                            sawparam = true;
                        }
                    }
                }
                "output" => {
                    m.output =
                        ParamList::decode(arch, sub, &mut m.effects, stackgrowsnegative, true)?;
                    m.output.strategy_register = strategy == "register";
                }
                "unaffected" | "killedbycall" | "returnaddress" => {
                    let kind = match sub.name.as_str() {
                        "unaffected" => effect::UNAFFECTED,
                        "killedbycall" => effect::KILLEDBYCALL,
                        _ => {
                            sawret = true;
                            effect::RETURN_ADDRESS
                        }
                    };
                    for v in sub.elements() {
                        let range = arch.decode_varnode(v)?;
                        m.effects.push(EffectRecord { range, kind });
                    }
                }
                "localrange" => {
                    sawlocal = true;
                    for r in sub.elements() {
                        let range = arch.decode_range(r)?;
                        m.localrange.insert(range.space, range.first, range.last);
                    }
                }
                "paramrange" => {
                    sawparam = true;
                    for r in sub.elements() {
                        let range = arch.decode_range(r)?;
                        m.paramrange.insert(range.space, range.first, range.last);
                    }
                }
                "likelytrash" => {
                    for v in sub.elements() {
                        m.likelytrash.push(arch.decode_varnode(v)?);
                    }
                }
                "internal_storage" => {
                    for v in sub.elements() {
                        m.internalstorage.push(arch.decode_varnode(v)?);
                    }
                }
                "pcode" => {}
                other => return Err(format!("Unknown element in prototype: {other}")),
            }
        }
        if !sawret {
            if let Some(r) = arch.default_return_addr {
                m.effects.push(EffectRecord {
                    range: r,
                    kind: effect::RETURN_ADDRESS,
                });
            }
        }
        m.effects.sort_by(|a, b| effect_cmp(&a.range, &b.range));
        // (Ghidra's std::sort; no two effects here share an address.)
        m.likelytrash.sort();
        m.internalstorage.sort();
        if !sawlocal {
            m.default_local_range(arch);
        }
        if !sawparam {
            m.default_param_range(arch);
        }
        Ok(m)
    }

    fn default_local_range(&mut self, arch: &Architecture) {
        let Some(spc) = arch.stack_space() else {
            return;
        };
        let s = arch.spaces.get(spc);
        if self.stackgrowsnegative {
            let last = s.highest;
            let first = if s.addr_size >= 4 {
                last - 999999
            } else if s.addr_size >= 2 {
                last - 9999
            } else {
                last - 99
            };
            self.localrange.insert(spc, first, last);
        } else {
            let last = if s.addr_size >= 4 {
                999999
            } else if s.addr_size >= 2 {
                9999
            } else {
                99
            };
            self.localrange.insert(spc, 0, last);
        }
    }

    fn default_param_range(&mut self, arch: &Architecture) {
        let Some(spc) = arch.stack_space() else {
            return;
        };
        let s = arch.spaces.get(spc);
        if self.stackgrowsnegative {
            let last = if s.addr_size >= 4 {
                511
            } else if s.addr_size >= 2 {
                255
            } else {
                15
            };
            self.paramrange.insert(spc, 0, last);
        } else {
            let last = s.highest;
            let first = if s.addr_size >= 4 {
                last - 511
            } else if s.addr_size >= 2 {
                last - 255
            } else {
                last - 15
            };
            self.paramrange.insert(spc, first, last);
        }
    }

    /// As `ProtoModel::lookupEffect`.
    pub fn lookup_effect(
        arch: &Architecture,
        list: &[EffectRecord],
        addr: &Address,
        size: i32,
    ) -> u32 {
        if arch.spaces.get(addr.space).kind == SpaceType::Internal {
            return effect::UNAFFECTED;
        }
        let cur = VarnodeData {
            space: addr.space,
            offset: addr.offset,
            size: size as u32,
        };
        // upper_bound by address.
        let k = list.partition_point(|e| effect_cmp(&e.range, &cur) != std::cmp::Ordering::Greater);
        if k == 0 {
            return effect::UNKNOWN_EFFECT;
        }
        let e = &list[k - 1];
        let hit = e.range.addr();
        let sz = e.range.size as i32;
        if sz == 0 && hit.space == addr.space {
            return effect::UNAFFECTED;
        }
        let where_ = arch.spaces.overlap(addr, 0, &hit, sz);
        if where_ >= 0 && where_ + size <= sz {
            return e.kind;
        }
        effect::UNKNOWN_EFFECT
    }

    pub fn has_effect(&self, arch: &Architecture, addr: &Address, size: i32) -> u32 {
        Self::lookup_effect(arch, &self.effects, addr, size)
    }

    /// As `ProtoModelMerged::decode` and `foldIn`: one model standing for
    /// several, keeping only the effects they share. (The merged input
    /// list, `ParamListMerged`, keeps the first model's entries for now.)
    pub fn merged(arch: &Architecture, el: &Element) -> Result<ProtoModel, String> {
        let name = el.attr("name").ok_or("resolveprototype without a name")?;
        let mut res: Option<ProtoModel> = None;
        for m in el.all("model") {
            let mname = m.attr("name").unwrap_or("");
            let k = arch
                .model_by_name(mname)
                .ok_or_else(|| format!("Missing prototype model: {mname}"))?;
            let model = &arch.models[k];
            match res.as_mut() {
                None => {
                    let mut c = model.clone();
                    c.name = name.to_string();
                    res = Some(c);
                }
                Some(r) => {
                    if r.extrapop != model.extrapop {
                        r.extrapop = EXTRAPOP_UNKNOWN;
                    }
                    let mut newlist = Vec::new();
                    let (mut i, mut j) = (0, 0);
                    while i < r.effects.len() && j < model.effects.len() {
                        let (e1, e2) = (r.effects[i], model.effects[j]);
                        match effect_cmp(&e1.range, &e2.range) {
                            std::cmp::Ordering::Less => i += 1,
                            std::cmp::Ordering::Greater => j += 1,
                            std::cmp::Ordering::Equal => {
                                if e1 == e2 {
                                    newlist.push(e1);
                                }
                                i += 1;
                                j += 1;
                            }
                        }
                    }
                    r.effects = newlist;
                    intersect_registers(&mut r.likelytrash, &model.likelytrash);
                    intersect_registers(&mut r.internalstorage, &model.internalstorage);
                    for x in &model.localrange.ranges {
                        r.localrange.insert(x.space, x.first, x.last);
                    }
                    for x in &model.paramrange.ranges {
                        r.paramrange.insert(x.space, x.first, x.last);
                    }
                }
            }
        }
        res.ok_or_else(|| "resolveprototype without models".to_string())
    }
}

fn intersect_registers(a: &mut Vec<VarnodeData>, b: &[VarnodeData]) {
    let mut newlist = Vec::new();
    let (mut i, mut j) = (0, 0);
    while i < a.len() && j < b.len() {
        if a[i] < b[j] {
            i += 1;
        } else if b[j] < a[i] {
            j += 1;
        } else {
            newlist.push(a[i]);
            i += 1;
            j += 1;
        }
    }
    *a = newlist;
}

// FuncProto flags.
pub mod fp {
    pub const DOTDOTDOT: u32 = 1;
    pub const VOIDINPUTLOCK: u32 = 2;
    pub const MODELLOCK: u32 = 4;
    pub const IS_INLINE: u32 = 8;
    pub const NO_RETURN: u32 = 16;
    pub const PARAMSHIFT_APPLIED: u32 = 32;
    pub const ERROR_INPUTPARAM: u32 = 64;
    pub const ERROR_OUTPUTPARAM: u32 = 128;
    pub const CUSTOM_STORAGE: u32 = 256;
    pub const IS_CONSTRUCTOR: u32 = 0x200;
    pub const IS_DESTRUCTOR: u32 = 0x400;
    pub const HAS_THISPTR: u32 = 0x800;
    pub const IS_OVERRIDE: u32 = 0x1000;
    pub const AUTO_KILLEDBYCALL: u32 = 0x2000;
}

/// `ParameterPieces` flags.
pub mod pp {
    pub const ISTHIS: u32 = 1;
    pub const HIDDENRETPARM: u32 = 2;
    pub const INDIRECTSTORAGE: u32 = 4;
    pub const NAMELOCK: u32 = 8;
    pub const TYPELOCK: u32 = 16;
    pub const SIZELOCK: u32 = 32;
}

/// A parameter kept in the prototype itself (`ParameterBasic`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParamBasic {
    pub name: String,
    pub addr: Address,
    pub ty: TypeId,
    pub flags: u32,
}

/// Where a prototype's parameters live (`ProtoStoreInternal`, or
/// `ProtoStoreSymbol`: the function_parameter symbols of a scope).
#[derive(Clone, Debug)]
pub enum ProtoStore {
    Internal {
        inparam: Vec<Option<ParamBasic>>,
        outparam: ParamBasic,
    },
    Symbol {
        scope: crate::database::ScopeId,
        usepoint: Address,
        outparam: ParamBasic,
    },
}

/// A snapshot of one parameter (`ProtoParameter`'s getters).
#[derive(Clone, Debug)]
pub struct ParamView {
    pub name: String,
    pub addr: Address,
    pub size: i32,
    pub ty: TypeId,
    pub type_locked: bool,
    pub name_locked: bool,
    pub size_type_locked: bool,
    pub this_pointer: bool,
    pub indirect_storage: bool,
    pub hidden_return: bool,
    pub name_undefined: bool,
    /// The backing symbol, for a symbol-backed parameter.
    pub sym: Option<crate::database::SymbolId>,
}

fn basic_view(arch: &Architecture, p: &ParamBasic) -> ParamView {
    let size = arch.types.borrow().size(p.ty);
    ParamView {
        name: p.name.clone(),
        addr: p.addr,
        size,
        ty: p.ty,
        type_locked: p.flags & pp::TYPELOCK != 0,
        name_locked: p.flags & pp::NAMELOCK != 0,
        size_type_locked: p.flags & pp::SIZELOCK != 0,
        this_pointer: p.flags & pp::ISTHIS != 0,
        indirect_storage: p.flags & pp::INDIRECTSTORAGE != 0,
        hidden_return: p.flags & pp::HIDDENRETPARM != 0,
        name_undefined: false,
        sym: None,
    }
}

/// `ParameterBasic::setTypeLock`.
fn basic_set_type_lock(arch: &Architecture, p: &mut ParamBasic, val: bool) {
    if val {
        p.flags |= pp::TYPELOCK;
        if arch.types.borrow().meta(p.ty) == crate::types::Meta::Unknown {
            p.flags |= pp::SIZELOCK;
        }
    } else {
        p.flags &= !(pp::TYPELOCK | pp::SIZELOCK);
    }
}

/// A function's prototype (`FuncProto`).
#[derive(Clone, Debug, Default)]
pub struct FuncProto {
    /// Index of its model in the architecture, if it has one.
    pub model: Option<usize>,
    pub store: Option<ProtoStore>,
    pub flags: u32,
    pub extrapop: i32,
    pub effects: Vec<EffectRecord>,
    pub likelytrash: Vec<VarnodeData>,
    pub injectid: i32,
    pub return_bytes_consumed: i32,
}

impl FuncProto {
    /// A prototype with a model and internal storage
    /// (`FuncProto` then `setInternal`).
    pub fn new_with_model(arch: &Architecture, model: usize) -> FuncProto {
        let mut f = FuncProto {
            injectid: -1,
            ..FuncProto::default()
        };
        f.set_internal(arch, Some(model));
        f
    }

    pub fn has_model(&self) -> bool {
        self.model.is_some()
    }
    pub fn is_inline(&self) -> bool {
        self.flags & fp::IS_INLINE != 0
    }
    pub fn is_no_return(&self) -> bool {
        self.flags & fp::NO_RETURN != 0
    }
    pub fn is_dotdotdot(&self) -> bool {
        self.flags & fp::DOTDOTDOT != 0
    }
    pub fn set_dotdotdot(&mut self, val: bool) {
        if val {
            self.flags |= fp::DOTDOTDOT;
        } else {
            self.flags &= !fp::DOTDOTDOT;
        }
    }
    pub fn is_model_locked(&self) -> bool {
        self.flags & fp::MODELLOCK != 0
    }
    pub fn set_model_lock(&mut self, val: bool) {
        if val {
            self.flags |= fp::MODELLOCK;
        } else {
            self.flags &= !fp::MODELLOCK;
        }
    }
    pub fn set_no_return(&mut self, val: bool) {
        if val {
            self.flags |= fp::NO_RETURN;
        } else {
            self.flags &= !fp::NO_RETURN;
        }
    }

    /// As `FuncProto::setModel`.
    pub fn set_model(&mut self, arch: &Architecture, m: Option<usize>) {
        match m {
            Some(k) => {
                let model = &arch.models[k];
                let expop = model.extrapop;
                if self.model.is_none() || expop != EXTRAPOP_UNKNOWN {
                    self.extrapop = expop;
                }
                if model.has_this {
                    self.flags |= fp::HAS_THISPTR;
                }
                if model.is_construct {
                    self.flags |= fp::IS_CONSTRUCTOR;
                }
                if model.output.auto_killed_by_call {
                    self.flags |= fp::AUTO_KILLEDBYCALL;
                }
                self.model = Some(k);
            }
            None => {
                self.model = None;
                self.extrapop = EXTRAPOP_UNKNOWN;
            }
        }
    }

    /// As `FuncProto::setInternal`.
    pub fn set_internal(&mut self, arch: &Architecture, m: Option<usize>) {
        let void = arch.types.borrow_mut().get_type_void();
        self.store = Some(ProtoStore::Internal {
            inparam: Vec::new(),
            outparam: ParamBasic {
                name: String::new(),
                addr: Address::invalid(),
                ty: void,
                flags: 0,
            },
        });
        if self.model.is_none() {
            self.set_model(arch, m);
        }
    }

    /// As `FuncProto::setScope`.
    pub fn set_scope(
        &mut self,
        arch: &Architecture,
        scope: crate::database::ScopeId,
        startpoint: Address,
    ) {
        let void = arch.types.borrow_mut().get_type_void();
        self.store = Some(ProtoStore::Symbol {
            scope,
            usepoint: startpoint,
            outparam: ParamBasic {
                name: String::new(),
                addr: Address::invalid(),
                ty: void,
                flags: 0,
            },
        });
        if self.model.is_none() {
            self.set_model(arch, Some(arch.default_model));
        }
    }

    /// As `FuncProto::copyFlowEffects`.
    pub fn copy_flow_effects(&mut self, op2: &FuncProto) {
        self.flags &= !(fp::IS_INLINE | fp::NO_RETURN);
        self.flags |= op2.flags & (fp::IS_INLINE | fp::NO_RETURN);
        self.injectid = op2.injectid;
    }

    /// As `ProtoStore::getNumInputs`.
    pub fn num_params(&self, arch: &Architecture) -> usize {
        match &self.store {
            None => 0,
            Some(ProtoStore::Internal { inparam, .. }) => inparam.len(),
            Some(ProtoStore::Symbol { scope, .. }) => arch
                .symboltab
                .borrow()
                .get_category_size(*scope, crate::database::cat::FUNCTION_PARAMETER),
        }
    }

    /// As `FuncProto::getParam`.
    pub fn get_param(&self, arch: &Architecture, i: usize) -> Option<ParamView> {
        match self.store.as_ref()? {
            ProtoStore::Internal { inparam, .. } => {
                inparam.get(i)?.as_ref().map(|p| basic_view(arch, p))
            }
            ProtoStore::Symbol { scope, .. } => {
                let db = arch.symboltab.borrow();
                let sym = db.get_category_symbol(
                    *scope,
                    crate::database::cat::FUNCTION_PARAMETER,
                    i as i32,
                )?;
                let s = db.sym(sym);
                let e = db.first_whole_map(sym)?;
                let en = db.entry(e);
                Some(ParamView {
                    name: s.name.clone(),
                    addr: en.addr,
                    size: en.size,
                    ty: s.ty,
                    type_locked: s.is_type_locked(),
                    name_locked: s.is_name_locked(),
                    size_type_locked: s.is_size_type_locked(),
                    this_pointer: s.is_this_pointer(),
                    indirect_storage: s.is_indirect_storage(),
                    hidden_return: s.is_hidden_return(),
                    name_undefined: s.is_name_undefined(),
                    sym: Some(sym),
                })
            }
        }
    }

    fn outparam(&self) -> Option<&ParamBasic> {
        match self.store.as_ref()? {
            ProtoStore::Internal { outparam, .. } | ProtoStore::Symbol { outparam, .. } => {
                Some(outparam)
            }
        }
    }

    fn outparam_mut(&mut self) -> Option<&mut ParamBasic> {
        match self.store.as_mut()? {
            ProtoStore::Internal { outparam, .. } | ProtoStore::Symbol { outparam, .. } => {
                Some(outparam)
            }
        }
    }

    /// As `FuncProto::getOutput`.
    pub fn get_output(&self, arch: &Architecture) -> Option<ParamView> {
        self.outparam().map(|p| basic_view(arch, p))
    }

    /// As `FuncProto::getOutputType`.
    pub fn output_type(&self) -> Option<TypeId> {
        self.outparam().map(|p| p.ty)
    }

    /// As `FuncProto::isInputLocked`.
    pub fn is_input_locked(&self, arch: &Architecture) -> bool {
        if self.flags & fp::VOIDINPUTLOCK != 0 {
            return true;
        }
        match self.get_param(arch, 0) {
            Some(p) => p.type_locked,
            None => false,
        }
    }

    /// As `FuncProto::isOutputLocked`.
    pub fn is_output_locked(&self) -> bool {
        self.outparam().is_some_and(|p| p.flags & pp::TYPELOCK != 0)
    }

    /// As `FuncProto::setInputLock`.
    pub fn set_input_lock(&mut self, arch: &Architecture, val: bool) {
        if val {
            self.flags |= fp::MODELLOCK;
        }
        let num = self.num_params(arch);
        if num == 0 {
            if val {
                self.flags |= fp::VOIDINPUTLOCK;
            } else {
                self.flags &= !fp::VOIDINPUTLOCK;
            }
            return;
        }
        match self.store.as_mut() {
            Some(ProtoStore::Internal { inparam, .. }) => {
                for p in inparam.iter_mut().flatten() {
                    basic_set_type_lock(arch, p, val);
                }
            }
            Some(ProtoStore::Symbol { scope, .. }) => {
                let scope = *scope;
                let mut db = arch.symboltab.borrow_mut();
                for i in 0..num {
                    let Some(sym) = db.get_category_symbol(
                        scope,
                        crate::database::cat::FUNCTION_PARAMETER,
                        i as i32,
                    ) else {
                        continue;
                    };
                    // ParameterSymbol::setTypeLock
                    let mut attrs = crate::ir::vf::TYPELOCK;
                    if !db.sym(sym).is_name_undefined() {
                        attrs |= crate::ir::vf::NAMELOCK;
                    }
                    if val {
                        db.set_attribute(arch, sym, attrs);
                    } else {
                        db.clear_attribute(arch, sym, attrs);
                    }
                }
            }
            None => {}
        }
    }

    /// As `FuncProto::setOutputLock`.
    pub fn set_output_lock(&mut self, arch: &Architecture, val: bool) {
        if val {
            self.flags |= fp::MODELLOCK;
        }
        if let Some(p) = self.outparam_mut() {
            basic_set_type_lock(arch, p, val);
        }
    }

    /// As `FuncProto::copy`.
    pub fn copy_from(&mut self, op2: &FuncProto) {
        self.model = op2.model;
        self.extrapop = op2.extrapop;
        self.flags = op2.flags;
        self.store = op2.store.clone();
        self.effects = op2.effects.clone();
        self.likelytrash = op2.likelytrash.clone();
        self.injectid = op2.injectid;
    }

    /// As `FuncProto::setPieces`: the whole prototype from names and
    /// data-types, locked.
    pub fn set_pieces(
        &mut self,
        arch: &Architecture,
        pieces: &crate::types::ProtoPieces,
    ) -> Result<(), String> {
        if pieces.model.is_some() {
            self.set_model(arch, pieces.model);
        }
        self.update_all_types(arch, pieces)?;
        self.set_input_lock(arch, true);
        self.set_output_lock(arch, true);
        self.set_model_lock(true);
        Ok(())
    }

    /// As `FuncProto::updateAllTypes`.
    pub fn update_all_types(
        &mut self,
        arch: &Architecture,
        proto: &crate::types::ProtoPieces,
    ) -> Result<(), String> {
        let m = self.model;
        self.set_model(arch, m);
        self.clear_all_inputs(arch);
        self.clear_output(arch);
        self.flags &= !fp::VOIDINPUTLOCK;
        self.set_dotdotdot(proto.first_var_arg_slot >= 0);
        let Some(model) = self.model else {
            return Err("Prototype without a model".into());
        };
        let mut pieces = Vec::new();
        match arch.models[model].assign_parameter_storage(arch, proto, &mut pieces, false) {
            Ok(()) => {
                let out = &pieces[0];
                self.set_output(ParamBasic {
                    name: String::new(),
                    addr: out.addr,
                    ty: out.ty,
                    flags: out.flags,
                });
                let mut j = 0;
                for i in 1..pieces.len() {
                    let p = &pieces[i];
                    let basic = ParamBasic {
                        name: String::new(),
                        addr: p.addr,
                        ty: p.ty,
                        flags: p.flags,
                    };
                    if p.flags & pp::HIDDENRETPARM != 0 {
                        self.set_input(arch, i - 1, "rethidden", basic)?;
                        continue;
                    }
                    let nm = proto.innames.get(j).cloned().unwrap_or_default();
                    self.set_input(arch, i - 1, &nm, basic)?;
                    j += 1;
                }
            }
            Err(_) => self.flags |= fp::ERROR_INPUTPARAM,
        }
        self.update_this_pointer(arch);
        Ok(())
    }

    /// As `FuncProto::updateThisPointer`.
    pub fn update_this_pointer(&mut self, arch: &Architecture) {
        let Some(m) = self.model else { return };
        if !arch.models[m].has_this {
            return;
        }
        let num = self.num_params(arch);
        if num == 0 {
            return;
        }
        let mut idx = 0;
        if self.get_param(arch, 0).is_some_and(|p| p.hidden_return) {
            if num < 2 {
                return;
            }
            idx = 1;
        }
        match self.store.as_mut() {
            Some(ProtoStore::Internal { inparam, .. }) => {
                if let Some(Some(p)) = inparam.get_mut(idx) {
                    p.flags |= pp::ISTHIS;
                }
            }
            Some(ProtoStore::Symbol { scope, .. }) => {
                let scope = *scope;
                let mut db = arch.symboltab.borrow_mut();
                if let Some(sym) = db.get_category_symbol(
                    scope,
                    crate::database::cat::FUNCTION_PARAMETER,
                    idx as i32,
                ) {
                    db.set_this_pointer(sym, true);
                }
            }
            None => {}
        }
    }

    /// As `ProtoStore::clearOutput`.
    pub fn clear_output(&mut self, arch: &Architecture) {
        let void = arch.types.borrow_mut().get_type_void();
        if let Some(p) = self.outparam_mut() {
            *p = ParamBasic {
                name: String::new(),
                addr: Address::invalid(),
                ty: void,
                flags: 0,
            };
        }
    }

    /// As `ProtoStore::setOutput`.
    pub fn set_output(&mut self, piece: ParamBasic) {
        if let Some(p) = self.outparam_mut() {
            *p = piece;
        }
    }

    /// As `ProtoStore::clearAllInputs`.
    pub fn clear_all_inputs(&mut self, arch: &Architecture) {
        match self.store.as_mut() {
            Some(ProtoStore::Internal { inparam, .. }) => inparam.clear(),
            Some(ProtoStore::Symbol { scope, .. }) => {
                let scope = *scope;
                arch.symboltab
                    .borrow_mut()
                    .clear_category(scope, crate::database::cat::FUNCTION_PARAMETER);
            }
            None => {}
        }
    }

    /// As `ProtoStore::setInput`.
    pub fn set_input(
        &mut self,
        arch: &Architecture,
        i: usize,
        nm: &str,
        piece: ParamBasic,
    ) -> Result<(), String> {
        match self.store.as_mut() {
            Some(ProtoStore::Internal { inparam, .. }) => {
                while inparam.len() <= i {
                    inparam.push(None);
                }
                inparam[i] = Some(ParamBasic {
                    name: nm.to_string(),
                    ..piece
                });
                Ok(())
            }
            Some(ProtoStore::Symbol {
                scope, usepoint, ..
            }) => {
                let (scope, restricted) = (*scope, *usepoint);
                store_symbol_set_input(arch, scope, restricted, i, nm, &piece)
            }
            None => Ok(()),
        }
    }

    /// As `FuncProto::clearUnlockedInput`.
    pub fn clear_unlocked_input(&mut self, arch: &Architecture) {
        if self.is_input_locked(arch) {
            return;
        }
        self.clear_all_inputs(arch);
    }

    /// As `FuncProto::clearUnlockedOutput`.
    pub fn clear_unlocked_output(&mut self, arch: &Architecture) {
        let locked = self.outparam().is_some_and(|p| p.flags & pp::TYPELOCK != 0);
        if locked {
            let sizelocked = self.outparam().is_some_and(|p| p.flags & pp::SIZELOCK != 0);
            if sizelocked && self.model.is_some() {
                // ParameterBasic::resetSizeLockType
                let ty = self.outparam().unwrap().ty;
                let mut t = arch.types.borrow_mut();
                if t.meta(ty) != crate::types::Meta::Unknown {
                    let sz = t.size(ty);
                    let nt = t.get_base(sz, crate::types::Meta::Unknown);
                    drop(t);
                    self.outparam_mut().unwrap().ty = nt;
                }
            }
        } else {
            self.clear_output(arch);
        }
        self.return_bytes_consumed = 0;
    }

    /// As `FuncProto::setReturnBytesConsumed`.
    pub fn set_return_bytes_consumed(&mut self, val: i32) -> bool {
        if val == 0 {
            return false;
        }
        if self.return_bytes_consumed == 0 || val < self.return_bytes_consumed {
            self.return_bytes_consumed = val;
            return true;
        }
        false
    }

    /// As `FuncProto::hasEffect`.
    pub fn has_effect(&self, arch: &Architecture, addr: &Address, size: i32) -> u32 {
        if self.effects.is_empty() {
            match self.model {
                Some(m) => arch.models[m].has_effect(arch, addr, size),
                None => effect::UNKNOWN_EFFECT,
            }
        } else {
            ProtoModel::lookup_effect(arch, &self.effects, addr, size)
        }
    }

    fn model_ref<'a>(&self, arch: &'a Architecture) -> Option<&'a ProtoModel> {
        self.model.map(|m| &arch.models[m])
    }

    /// The locked parameters, for the tests that consult them first.
    fn locked_params(&self, arch: &Architecture) -> Option<Vec<ParamView>> {
        if self.is_dotdotdot() {
            return None;
        }
        let num = self.num_params(arch);
        if num == 0 {
            return None;
        }
        let v: Vec<ParamView> = (0..num)
            .filter_map(|i| self.get_param(arch, i))
            .filter(|p| p.type_locked)
            .collect();
        if v.is_empty() {
            None
        } else {
            Some(v)
        }
    }

    /// As `FuncProto::characterizeAsInputParam`.
    pub fn characterize_as_input_param(
        &self,
        arch: &Architecture,
        addr: &Address,
        size: i32,
    ) -> i32 {
        if !self.is_dotdotdot() {
            if self.flags & fp::VOIDINPUTLOCK != 0 {
                return 0;
            }
            if let Some(params) = self.locked_params(arch) {
                let (mut contains, mut contained_by) = (false, false);
                for p in &params {
                    let off = arch
                        .spaces
                        .justified_contain(&p.addr, p.size, addr, size, false);
                    if off == 0 {
                        return contain::CONTAINS_JUSTIFIED;
                    } else if off > 0 {
                        contains = true;
                    }
                    if p.addr.contained_by(p.size, addr, size) {
                        contained_by = true;
                    }
                }
                if contains {
                    return contain::CONTAINS_UNJUSTIFIED;
                }
                if contained_by {
                    return contain::CONTAINED_BY;
                }
                return contain::NO_CONTAINMENT;
            }
        }
        match self.model_ref(arch) {
            Some(m) => m.input.characterize_as_param(arch, addr, size),
            None => contain::NO_CONTAINMENT,
        }
    }

    /// As `FuncProto::characterizeAsOutput`.
    pub fn characterize_as_output(&self, arch: &Architecture, addr: &Address, size: i32) -> i32 {
        if self.is_output_locked() {
            let o = self.get_output(arch).unwrap();
            if arch.types.borrow().meta(o.ty) == crate::types::Meta::Void {
                return contain::NO_CONTAINMENT;
            }
            let off = arch
                .spaces
                .justified_contain(&o.addr, o.size, addr, size, false);
            if off == 0 {
                return contain::CONTAINS_JUSTIFIED;
            } else if off > 0 {
                return contain::CONTAINS_UNJUSTIFIED;
            }
            if o.addr.contained_by(o.size, addr, size) {
                return contain::CONTAINED_BY;
            }
            return contain::NO_CONTAINMENT;
        }
        match self.model_ref(arch) {
            Some(m) => m.output.characterize_as_param(arch, addr, size),
            None => contain::NO_CONTAINMENT,
        }
    }

    /// As `FuncProto::possibleInputParam`.
    pub fn possible_input_param(&self, arch: &Architecture, addr: &Address, size: i32) -> bool {
        if !self.is_dotdotdot() {
            if self.flags & fp::VOIDINPUTLOCK != 0 {
                return false;
            }
            if let Some(params) = self.locked_params(arch) {
                return params.iter().any(|p| {
                    arch.spaces
                        .justified_contain(&p.addr, p.size, addr, size, false)
                        == 0
                });
            }
        }
        self.model_ref(arch)
            .is_some_and(|m| m.input.possible_param(arch, addr, size))
    }

    /// As `FuncProto::possibleOutputParam`.
    pub fn possible_output_param(&self, arch: &Architecture, addr: &Address, size: i32) -> bool {
        if self.is_output_locked() {
            let o = self.get_output(arch).unwrap();
            if arch.types.borrow().meta(o.ty) == crate::types::Meta::Void {
                return false;
            }
            return arch
                .spaces
                .justified_contain(&o.addr, o.size, addr, size, false)
                == 0;
        }
        self.model_ref(arch)
            .is_some_and(|m| m.output.possible_param(arch, addr, size))
    }

    /// As `FuncProto::getBiggestContainedInputParam`.
    pub fn get_biggest_contained_input_param(
        &self,
        arch: &Architecture,
        loc: &Address,
        size: i32,
    ) -> Option<VarnodeData> {
        if !self.is_dotdotdot() {
            if self.flags & fp::VOIDINPUTLOCK != 0 {
                return None;
            }
            if let Some(params) = self.locked_params(arch) {
                let mut res: Option<VarnodeData> = None;
                for p in &params {
                    if p.addr.contained_by(p.size, loc, size)
                        && p.size > res.map_or(0, |r| r.size as i32)
                    {
                        res = Some(VarnodeData {
                            space: p.addr.space,
                            offset: p.addr.offset,
                            size: p.size as u32,
                        });
                    }
                }
                // Ghidra returns (res.size == 0) here.
                return if res.is_none() {
                    Some(VarnodeData {
                        space: loc.space,
                        offset: 0,
                        size: 0,
                    })
                } else {
                    None
                };
            }
        }
        self.model_ref(arch)?
            .input
            .get_biggest_contained_param(arch, loc, size)
    }

    /// As `FuncProto::getBiggestContainedOutput`.
    pub fn get_biggest_contained_output(
        &self,
        arch: &Architecture,
        loc: &Address,
        size: i32,
    ) -> Option<VarnodeData> {
        if self.is_output_locked() {
            let o = self.get_output(arch).unwrap();
            if arch.types.borrow().meta(o.ty) == crate::types::Meta::Void {
                return None;
            }
            if o.addr.contained_by(o.size, loc, size) {
                return Some(VarnodeData {
                    space: o.addr.space,
                    offset: o.addr.offset,
                    size: o.size as u32,
                });
            }
            return None;
        }
        self.model_ref(arch)?
            .output
            .get_biggest_contained_param(arch, loc, size)
    }

    /// As `FuncProto::unjustifiedInputParam`.
    pub fn unjustified_input_param(
        &self,
        arch: &Architecture,
        addr: &Address,
        size: i32,
    ) -> Option<VarnodeData> {
        if !self.is_dotdotdot() {
            if self.flags & fp::VOIDINPUTLOCK != 0 {
                return None;
            }
            if let Some(params) = self.locked_params(arch) {
                for p in &params {
                    let just = arch
                        .spaces
                        .justified_contain(&p.addr, p.size, addr, size, false);
                    if just == 0 {
                        return None;
                    }
                    if just > 0 {
                        return Some(VarnodeData {
                            space: p.addr.space,
                            offset: p.addr.offset,
                            size: p.size as u32,
                        });
                    }
                }
                return None;
            }
        }
        self.model_ref(arch)?
            .input
            .unjustified_container(arch, addr, size)
    }

    /// As `FuncProto::assumedInputExtension`.
    pub fn assumed_input_extension(
        &self,
        arch: &Architecture,
        addr: &Address,
        size: i32,
    ) -> (Opcode, VarnodeData) {
        match self.model_ref(arch) {
            Some(m) => m.input.assumed_extension(arch, addr, size),
            None => (Opcode::Copy, VarnodeData::default()),
        }
    }

    /// As `FuncProto::assumedOutputExtension`.
    pub fn assumed_output_extension(
        &self,
        arch: &Architecture,
        addr: &Address,
        size: i32,
    ) -> (Opcode, VarnodeData) {
        match self.model_ref(arch) {
            Some(m) => m.output.assumed_extension(arch, addr, size),
            None => (Opcode::Copy, VarnodeData::default()),
        }
    }

    /// As `FuncProto::getMaxInputDelay`.
    pub fn max_input_delay(&self, arch: &Architecture) -> i32 {
        self.model_ref(arch).map_or(0, |m| m.input.maxdelay)
    }

    /// As `FuncProto::getMaxOutputDelay`.
    pub fn max_output_delay(&self, arch: &Architecture) -> i32 {
        self.model_ref(arch).map_or(0, |m| m.output.maxdelay)
    }

    /// As `FuncProto::deriveInputMap`.
    pub fn derive_input_map(
        &self,
        arch: &Architecture,
        active: &mut ParamActive,
    ) -> Result<(), String> {
        match self.model_ref(arch) {
            Some(m) => m.input.fillin_map(arch, active),
            None => Ok(()),
        }
    }

    /// As `FuncProto::deriveOutputMap`.
    pub fn derive_output_map(
        &self,
        arch: &Architecture,
        active: &mut ParamActive,
    ) -> Result<(), String> {
        match self.model_ref(arch) {
            Some(m) => m.output.fillin_map(arch, active),
            None => Ok(()),
        }
    }

    /// As `FuncProto::isAutoKilledByCall`.
    pub fn is_auto_killed_by_call(&self) -> bool {
        self.flags & fp::AUTO_KILLEDBYCALL != 0
    }

    /// The model's input stack space (`ProtoModel::getSpacebase`).
    pub fn spacebase(&self, arch: &Architecture) -> Option<SpaceId> {
        self.model_ref(arch).and_then(|m| m.input.spacebase)
    }

    /// The likely-trash registers (`trashBegin`..`trashEnd`).
    pub fn likely_trash(&self, arch: &Architecture) -> Vec<VarnodeData> {
        if self.likelytrash.is_empty() {
            match self.model {
                Some(m) => arch.models[m].likelytrash.clone(),
                None => Vec::new(),
            }
        } else {
            self.likelytrash.clone()
        }
    }
}

/// As `ProtoStoreSymbol::setInput`.
fn store_symbol_set_input(
    arch: &Architecture,
    scope: crate::database::ScopeId,
    restricted: Address,
    i: usize,
    nm: &str,
    pieces: &ParamBasic,
) -> Result<(), String> {
    use crate::database::cat;
    use crate::ir::vf;
    let mut db = arch.symboltab.borrow_mut();
    let mut sym = db.get_category_symbol(scope, cat::FUNCTION_PARAMETER, i as i32);
    let isindirect = pieces.flags & pp::INDIRECTSTORAGE != 0;
    let ishidden = pieces.flags & pp::HIDDENRETPARM != 0;
    let istypelock = pieces.flags & pp::TYPELOCK != 0;
    let isnamelock = pieces.flags & pp::NAMELOCK != 0;
    let tsize = arch.types.borrow().size(pieces.ty);
    if let Some(s) = sym {
        let e = db.first_whole_map(s);
        let same = e.is_some_and(|e| db.entry(e).addr == pieces.addr && db.entry(e).size == tsize);
        if !same {
            db.remove_symbol(s);
            sym = None;
        }
    }
    let Some(s) = sym else {
        let mut usepoint = Address::invalid();
        if db
            .discover_scope(arch, scope, &pieces.addr, tsize, &usepoint)
            .is_none()
        {
            usepoint = restricted;
        }
        let e = db.add_symbol(arch, scope, nm, pieces.ty, pieces.addr, usepoint)?;
        let s = db.entry(e).symbol;
        db.set_category(s, cat::FUNCTION_PARAMETER, i as i32);
        if isindirect || ishidden || istypelock || isnamelock {
            let mut mirror = 0;
            if isindirect {
                mirror |= vf::INDIRECTSTORAGE;
            }
            if ishidden {
                mirror |= vf::HIDDENRETPARM;
            }
            if istypelock {
                mirror |= vf::TYPELOCK;
            }
            if isnamelock {
                mirror |= vf::NAMELOCK;
            }
            db.set_attribute(arch, s, mirror);
        }
        return Ok(());
    };
    let toggles = [
        (vf::INDIRECTSTORAGE, isindirect),
        (vf::HIDDENRETPARM, ishidden),
        (vf::TYPELOCK, istypelock),
        (vf::NAMELOCK, isnamelock),
    ];
    for (flag, want) in toggles {
        let has = db.sym(s).flags & flag != 0;
        if has != want {
            if want {
                db.set_attribute(arch, s, flag);
            } else {
                db.clear_attribute(arch, s, flag);
            }
        }
    }
    if !nm.is_empty() && nm != db.sym(s).name {
        db.rename_symbol(s, nm)?;
    }
    if pieces.ty != db.sym(s).ty {
        db.retype_symbol(arch, s, pieces.ty)?;
    }
    Ok(())
}

/// A trial: storage that may hold a parameter (`ParamTrial`).
#[derive(Clone, Debug)]
pub struct ParamTrial {
    pub flags: u32,
    pub addr: Address,
    pub size: i32,
    pub slot: i32,
    /// The model entry matching it: index into the list's entries.
    pub entry: Option<usize>,
    pub offset: i32,
    pub fixed_position: i32,
}

/// `ParamTrial` flags.
pub mod pt {
    pub const CHECKED: u32 = 1;
    pub const USED: u32 = 2;
    pub const DEFNOUSE: u32 = 4;
    pub const ACTIVE: u32 = 8;
    pub const UNREF: u32 = 0x10;
    pub const KILLEDBYCALL: u32 = 0x20;
    pub const REM_FORMED: u32 = 0x40;
    pub const INDCREATE_FORMED: u32 = 0x80;
    pub const CONDEXE_EFFECT: u32 = 0x100;
    pub const ANCESTOR_REALISTIC: u32 = 0x200;
    pub const ANCESTOR_SOLID: u32 = 0x400;
}

impl ParamTrial {
    pub fn new(addr: Address, size: i32, slot: i32) -> ParamTrial {
        ParamTrial {
            flags: 0,
            addr,
            size,
            slot,
            entry: None,
            offset: -1,
            fixed_position: -1,
        }
    }
    pub fn mark_used(&mut self) {
        self.flags |= pt::USED;
    }
    pub fn mark_active(&mut self) {
        self.flags |= pt::ACTIVE | pt::CHECKED;
    }
    pub fn mark_inactive(&mut self) {
        self.flags &= !pt::ACTIVE;
        self.flags |= pt::CHECKED;
    }
    pub fn mark_no_use(&mut self) {
        self.flags &= !(pt::ACTIVE | pt::USED);
        self.flags |= pt::CHECKED | pt::DEFNOUSE;
    }
    pub fn mark_unref(&mut self) {
        self.flags |= pt::UNREF | pt::CHECKED;
        self.slot = -1;
    }
    pub fn is_checked(&self) -> bool {
        self.flags & pt::CHECKED != 0
    }
    pub fn is_active(&self) -> bool {
        self.flags & pt::ACTIVE != 0
    }
    pub fn is_definitely_not_used(&self) -> bool {
        self.flags & pt::DEFNOUSE != 0
    }
    pub fn is_used(&self) -> bool {
        self.flags & pt::USED != 0
    }
    pub fn is_unref(&self) -> bool {
        self.flags & pt::UNREF != 0
    }
    pub fn is_killed_by_call(&self) -> bool {
        self.flags & pt::KILLEDBYCALL != 0
    }
    pub fn is_rem_formed(&self) -> bool {
        self.flags & pt::REM_FORMED != 0
    }
    pub fn is_ind_create_formed(&self) -> bool {
        self.flags & pt::INDCREATE_FORMED != 0
    }
    pub fn has_cond_exe_effect(&self) -> bool {
        self.flags & pt::CONDEXE_EFFECT != 0
    }
    pub fn has_ancestor_realistic(&self) -> bool {
        self.flags & pt::ANCESTOR_REALISTIC != 0
    }
    pub fn has_ancestor_solid(&self) -> bool {
        self.flags & pt::ANCESTOR_SOLID != 0
    }
    /// As `ParamTrial::splitHi`.
    pub fn split_hi(&self, sz: i32) -> ParamTrial {
        let mut r = ParamTrial::new(self.addr, sz, self.slot);
        r.flags = self.flags;
        r
    }
    /// As `ParamTrial::splitLo`.
    pub fn split_lo(&self, arch: &Architecture, sz: i32) -> ParamTrial {
        let a = arch.spaces.add(&self.addr, (self.size - sz) as i64);
        let mut r = ParamTrial::new(a, sz, self.slot + 1);
        r.flags = self.flags;
        r
    }
    /// As `ParamTrial::testShrink`.
    pub fn test_shrink(&self, arch: &Architecture, newaddr: &Address, sz: i32) -> bool {
        let testaddr = if arch.spaces.get(self.addr.space).is_big_endian() {
            arch.spaces.add(&self.addr, (self.size - sz) as i64)
        } else {
            self.addr
        };
        testaddr == *newaddr && self.entry.is_none()
    }
}

/// The trials of a prototype being recovered (`ParamActive`).
#[derive(Clone, Debug)]
pub struct ParamActive {
    pub trial: Vec<ParamTrial>,
    pub slotbase: i32,
    pub stackplaceholder: i32,
    pub numpasses: i32,
    pub maxpass: i32,
    pub isfullychecked: bool,
    pub needsfinalcheck: bool,
    pub recoversubcall: bool,
    pub join_reverse: bool,
}

impl ParamActive {
    pub fn new(recoversub: bool) -> ParamActive {
        ParamActive {
            trial: Vec::new(),
            slotbase: 1,
            stackplaceholder: -1,
            numpasses: 0,
            maxpass: 0,
            isfullychecked: false,
            needsfinalcheck: false,
            recoversubcall: recoversub,
            join_reverse: false,
        }
    }
    /// As `ParamActive::clear`.
    pub fn clear(&mut self) {
        self.trial.clear();
        self.slotbase = 1;
        self.stackplaceholder = -1;
        self.numpasses = 0;
        self.isfullychecked = false;
        self.join_reverse = false;
    }
    /// As `ParamActive::registerTrial`.
    pub fn register_trial(&mut self, arch: &Architecture, addr: Address, sz: i32) {
        let mut t = ParamTrial::new(addr, sz, self.slotbase);
        if arch.spaces.get(addr.space).kind != SpaceType::Spacebase {
            t.flags |= pt::KILLEDBYCALL;
        }
        self.trial.push(t);
        self.slotbase += 1;
    }
    /// As `ParamActive::getTrialForInputVarnode`.
    pub fn trial_for_input_varnode(&self, slot: i32) -> Option<&ParamTrial> {
        let slot = if self.stackplaceholder < 0 || slot < self.stackplaceholder {
            slot - 1
        } else {
            slot - 2
        };
        self.trial.get(slot.max(0) as usize)
    }
    /// As `ParamActive::whichTrial`.
    pub fn which_trial(&self, arch: &Architecture, addr: &Address, sz: i32) -> i32 {
        for (i, t) in self.trial.iter().enumerate() {
            if arch.spaces.overlap(addr, 0, &t.addr, t.size) >= 0 {
                return i as i32;
            }
            if sz <= 1 {
                return -1;
            }
            let endaddr = arch.spaces.add(addr, (sz - 1) as i64);
            if arch.spaces.overlap(&endaddr, 0, &t.addr, t.size) >= 0 {
                return i as i32;
            }
        }
        -1
    }
    pub fn set_placeholder_slot(&mut self) {
        self.stackplaceholder = self.slotbase;
        self.slotbase += 1;
    }
    /// As `ParamActive::freePlaceholderSlot`.
    pub fn free_placeholder_slot(&mut self) {
        for t in self.trial.iter_mut() {
            if t.slot > self.stackplaceholder {
                t.slot -= 1;
            }
        }
        self.stackplaceholder = -2;
        self.slotbase -= 1;
        self.maxpass = 0;
    }
    /// As `ParamActive::deleteUnusedTrials`.
    pub fn delete_unused_trials(&mut self) {
        let mut slot = 1;
        let mut newtrials = Vec::new();
        for t in &self.trial {
            if t.is_used() {
                let mut c = t.clone();
                c.slot = slot;
                slot += 1;
                newtrials.push(c);
            }
        }
        self.trial = newtrials;
    }
    /// As `ParamActive::splitTrial`.
    pub fn split_trial(&mut self, arch: &Architecture, i: usize, sz: i32) -> Result<(), String> {
        if self.stackplaceholder >= 0 {
            return Err(
                "Cannot split parameter when the placeholder has not been recovered".into(),
            );
        }
        let slot = self.trial[i].slot;
        let mut newtrials = Vec::new();
        for t in &self.trial[..i] {
            let mut c = t.clone();
            if c.slot > slot {
                c.slot += 1;
            }
            newtrials.push(c);
        }
        newtrials.push(self.trial[i].split_hi(sz));
        newtrials.push(self.trial[i].split_lo(arch, self.trial[i].size - sz));
        for t in &self.trial[i + 1..] {
            let mut c = t.clone();
            if c.slot > slot {
                c.slot += 1;
            }
            newtrials.push(c);
        }
        self.slotbase += 1;
        self.trial = newtrials;
        Ok(())
    }
    /// As `ParamActive::joinTrial`.
    pub fn join_trial(&mut self, slot: i32, addr: Address, sz: i32) -> Result<(), String> {
        if self.stackplaceholder >= 0 {
            return Err("Cannot join parameters when the placeholder has not been removed".into());
        }
        let mut newtrials = Vec::new();
        let mut sizecheck = 0;
        for t in &self.trial {
            let cur = t.slot;
            if cur < slot {
                newtrials.push(t.clone());
            } else if cur == slot {
                sizecheck += t.size;
                let mut n = ParamTrial::new(addr, sz, slot);
                n.mark_used();
                n.mark_active();
                newtrials.push(n);
            } else if cur == slot + 1 {
                sizecheck += t.size;
            } else {
                let mut c = t.clone();
                c.slot = cur - 1;
                newtrials.push(c);
            }
        }
        if sizecheck != sz {
            return Err("Size mismatch when joining parameters".into());
        }
        self.slotbase -= 1;
        self.trial = newtrials;
        Ok(())
    }
    /// As `ParamActive::getNumUsed`.
    pub fn num_used(&self) -> usize {
        self.trial.iter().take_while(|t| t.is_used()).count()
    }
    /// As `ParamActive::sortTrials`, ordering by the list's entries.
    pub fn sort_trials(&mut self, list: &ParamList) {
        self.trial.sort_by(|a, b| trial_cmp(list, a, b));
    }
    /// As `ParamActive::sortFixedPosition`.
    pub fn sort_fixed_position(&mut self, list: &ParamList) {
        self.trial
            .sort_by(|a, b| match (a.fixed_position, b.fixed_position) {
                (-1, -1) => trial_cmp(list, a, b),
                (-1, _) => std::cmp::Ordering::Greater,
                (_, -1) => std::cmp::Ordering::Less,
                (x, y) => x.cmp(&y),
            });
    }
}

/// `ParamTrial::operator<` as an ordering (entries compared by position
/// in their list, where Ghidra compares their addresses).
fn trial_cmp(list: &ParamList, a: &ParamTrial, b: &ParamTrial) -> std::cmp::Ordering {
    use std::cmp::Ordering::*;
    let less = |a: &ParamTrial, b: &ParamTrial| -> bool {
        let Some(ea) = a.entry else { return false };
        let Some(eb) = b.entry else { return true };
        let (ga, gb) = (list.entries[ea].group(), list.entries[eb].group());
        if ga != gb {
            return ga < gb;
        }
        if ea != eb {
            return ea < eb;
        }
        let e = &list.entries[ea];
        if e.is_exclusion() {
            return a.offset < b.offset;
        }
        if a.addr != b.addr {
            if e.is_reverse_stack() {
                return b.addr < a.addr;
            }
            return a.addr < b.addr;
        }
        a.size < b.size
    };
    if less(a, b) {
        Less
    } else if less(b, a) {
        Greater
    } else {
        Equal
    }
}

/// What is known at one call site (`FuncCallSpecs`).
#[derive(Clone, Debug)]
pub struct FuncCallSpecs {
    /// Creation number: what the op's fspec annotation holds.
    pub id: usize,
    pub proto: FuncProto,
    pub op: OpId,
    pub name: String,
    pub entryaddress: Address,
    /// The called function's symbol, if any (its entry).
    pub fd: Option<Address>,
    pub effective_extrapop: i32,
    pub stackoffset: u64,
    pub paramshift: i32,
    pub match_call_count: i32,
    pub is_input_active: bool,
    pub is_output_active: bool,
    pub bad_jumptable: bool,
    pub is_stack_output_lock: bool,
    pub stack_placeholder_slot: i32,
    pub activeinput: ParamActive,
    pub activeoutput: ParamActive,
    /// Bytes of each input the callee consumes (`inputConsume`).
    pub input_consume: Vec<i32>,
}

/// The stack offset of a call is unknown (`FuncCallSpecs::offset_unknown`).
pub const OFFSET_UNKNOWN: u64 = 0xBADBEEF;

impl FuncCallSpecs {
    pub fn new(op: OpId, id: usize) -> FuncCallSpecs {
        FuncCallSpecs {
            id,
            proto: FuncProto {
                injectid: -1,
                ..FuncProto::default()
            },
            is_stack_output_lock: false,
            stack_placeholder_slot: -1,
            activeinput: ParamActive::new(true),
            activeoutput: ParamActive::new(true),
            input_consume: Vec::new(),
            op,
            name: String::new(),
            entryaddress: Address::invalid(),
            fd: None,
            effective_extrapop: EXTRAPOP_UNKNOWN,
            stackoffset: OFFSET_UNKNOWN,
            paramshift: 0,
            match_call_count: 0,
            is_input_active: false,
            is_output_active: false,
            bad_jumptable: false,
        }
    }

    pub fn extrapop(&self) -> i32 {
        self.proto.extrapop
    }

    /// As `FuncCallSpecs::isInputLocked` (`FuncProto::isInputLocked`).
    pub fn is_input_locked(&self, arch: &Architecture) -> bool {
        self.proto.is_input_locked(arch)
    }

    /// As `FuncCallSpecs::initActiveInput`.
    pub fn init_active_input(&mut self, arch: &Architecture) {
        self.is_input_active = true;
        let mut maxdelay = self.proto.max_input_delay(arch);
        if maxdelay > 0 {
            maxdelay = 3;
        }
        self.activeinput.maxpass = maxdelay;
    }

    /// As `FuncCallSpecs::initActiveOutput`.
    pub fn init_active_output(&mut self, arch: &Architecture) {
        self.is_output_active = true;
        let mut maxdelay = self.proto.max_output_delay(arch);
        if maxdelay > 0 {
            maxdelay = 3;
        }
        self.activeoutput.maxpass = maxdelay;
    }

    /// As `FuncCallSpecs::getInputBytesConsumed`.
    pub fn get_input_bytes_consumed(&self, slot: usize) -> i32 {
        self.input_consume.get(slot).copied().unwrap_or(0)
    }

    /// As `FuncCallSpecs::setInputBytesConsumed`.
    pub fn set_input_bytes_consumed(&mut self, slot: usize, val: i32) -> bool {
        while self.input_consume.len() <= slot {
            self.input_consume.push(0);
        }
        let old = self.input_consume[slot];
        if old == 0 || val < old {
            self.input_consume[slot] = val;
            return true;
        }
        false
    }

    pub fn has_effect(&self, arch: &Architecture, addr: &Address, size: i32) -> u32 {
        self.proto.has_effect(arch, addr, size)
    }

    /// As `FuncCallSpecs::hasEffectTranslate`.
    pub fn has_effect_translate(&self, arch: &Architecture, addr: &Address, size: i32) -> u32 {
        let spc = arch.spaces.get(addr.space);
        if spc.kind != SpaceType::Spacebase {
            return self.has_effect(arch, addr, size);
        }
        if self.stackoffset == OFFSET_UNKNOWN {
            return effect::UNKNOWN_EFFECT;
        }
        let newoff = spc.wrap_offset(addr.offset.wrapping_sub(self.stackoffset));
        self.has_effect(arch, &Address::new(addr.space, newoff), size)
    }
}
