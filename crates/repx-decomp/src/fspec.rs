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

// ParamEntry flags.
pub const SMALLSIZE_ZEXT: u32 = 1;
pub const SMALLSIZE_SEXT: u32 = 2;
pub const IS_BIG_ENDIAN: u32 = 4;
pub const SMALLSIZE_INTTYPE: u32 = 8;
pub const SMALLSIZE_FLOATEXT: u32 = 16;
pub const EXTRACHECK_HIGH: u32 = 32;
pub const EXTRACHECK_LOW: u32 = 64;
pub const IS_GROUPED: u32 = 128;
pub const OVERLAPPING: u32 = 256;
pub const FIRST_SCAN: u32 = 512;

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
}

impl ParamEntry {
    fn decode(
        arch: &Architecture,
        el: &Element,
        normalstack: bool,
        grouped: bool,
        group: i32,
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
        };
        if grouped {
            e.flags |= IS_GROUPED;
        }
        let sp = arch.spaces.get(v.space);
        if sp.is_big_endian() {
            e.flags |= IS_BIG_ENDIAN;
        }
        if alignment != 0 {
            e.numslots = size / alignment;
        }
        if sp.kind == SpaceType::Spacebase && !normalstack {
            // Reverse stacks are not handled yet.
        }
        Ok(e)
    }

    pub fn is_grouped(&self) -> bool {
        self.flags & IS_GROUPED != 0
    }
    pub fn is_exclusion(&self) -> bool {
        self.alignment == 0
    }
    pub fn group(&self) -> i32 {
        self.groups[0]
    }

    /// As `ParamEntry::justifiedContain`.
    pub fn justified_contain(&self, arch: &Architecture, addr: &Address, sz: i32) -> i32 {
        if let Some(j) = &self.join {
            let mut res = 0;
            for p in j.pieces.iter().rev() {
                let r = arch
                    .spaces
                    .justified_contain(&p.addr(), p.size as i32, addr, sz, false);
                if r >= 0 {
                    return res + r;
                }
                res += p.size as i32;
            }
            return -1;
        }
        let entry = Address::new(self.space, self.addressbase);
        if self.alignment == 0 {
            return arch.spaces.justified_contain(
                &entry,
                self.size,
                addr,
                sz,
                self.flags & IS_BIG_ENDIAN == 0,
            );
        }
        if self.space != addr.space {
            return -1;
        }
        let startaddr = addr.offset;
        if startaddr < self.addressbase {
            return -1;
        }
        let endaddr = startaddr + sz as u64 - 1;
        if endaddr < startaddr {
            return -1;
        }
        if endaddr > self.addressbase + self.size as u64 - 1 {
            return -1;
        }
        let rel = startaddr - self.addressbase;
        let rel = rel % self.alignment as u64;
        let mut startaddr = startaddr - rel;
        if self.flags & IS_BIG_ENDIAN != 0 {
            let _ = &mut startaddr;
            let slotlen = (sz as u64 + rel).div_ceil(self.alignment as u64) * self.alignment as u64;
            return (slotlen - sz as u64 - rel) as i32;
        }
        rel as i32
    }

    /// As `ParamEntry::containedBy`.
    pub fn contained_by(&self, addr: &Address, sz: i32) -> bool {
        if self.join.is_some() {
            return false;
        }
        if self.space != addr.space {
            return false;
        }
        if self.addressbase < addr.offset {
            return false;
        }
        let entryoff = self.addressbase + self.size as u64 - 1;
        let rangeoff = addr.offset + sz as u64 - 1;
        entryoff <= rangeoff
    }

    /// As `ParamEntry::intersects`.
    pub fn intersects(&self, addr: &Address, sz: i32) -> bool {
        if self.join.is_some() {
            return false;
        }
        if self.space != addr.space {
            return false;
        }
        let rangeend = addr.offset + sz as u64 - 1;
        let thisend = self.addressbase + self.size as u64 - 1;
        addr.offset <= thisend && self.addressbase <= rangeend
    }
}

/// A model's list of parameter (or return value) entries
/// (`ParamListStandard`).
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
    pub strategy_register: bool,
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
                "thisbeforeretpointer" => pl.thisbeforeret = v == "true",
                "killedbycall" => pl.auto_killed_by_call = v == "true",
                "separatefloat" => split_float = v == "true",
                _ => {}
            }
        }
        for sub in el.elements() {
            match sub.name.as_str() {
                "pentry" => {
                    let g = pl.numgroup;
                    pl.parse_pentry(arch, sub, effects, g, normalstack, split_float, false)?;
                }
                "group" => {
                    let base = pl.numgroup;
                    for p in sub.all("pentry") {
                        pl.parse_pentry(arch, p, effects, base, normalstack, split_float, true)?;
                    }
                    // Members of a group share it; later members also
                    // exclude earlier ones (orderWithinGroup).
                }
                "rule" => {}
                _ => {}
            }
        }
        pl.resource_start.push(pl.numgroup);
        pl.maxdelay = pl
            .entries
            .iter()
            .map(|e| arch.spaces.get(e.space).delay)
            .max()
            .unwrap_or(0);
        Ok(pl)
    }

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
        let e = ParamEntry::decode(arch, el, normalstack, grouped, groupid)?;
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

    /// As `ParamListStandard::characterizeAsParam`.
    pub fn characterize_as_param(&self, arch: &Architecture, addr: &Address, size: i32) -> i32 {
        let mut res = contain::NO_CONTAINMENT;
        for e in &self.entries {
            if e.justified_contain(arch, addr, size) >= 0 {
                // A justified (or unjustified) containment of the range.
                let j = e.justified_contain(arch, addr, size);
                if j == 0 {
                    return contain::CONTAINS_JUSTIFIED;
                }
                res = contain::CONTAINS_UNJUSTIFIED;
            } else if e.contained_by(addr, size) && res == contain::NO_CONTAINMENT {
                res = contain::CONTAINED_BY;
            }
        }
        res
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

/// A function's prototype (`FuncProto`): its model and what is locked.
#[derive(Clone, Debug, Default)]
pub struct FuncProto {
    /// Index of its model in the architecture, if it has one.
    pub model: Option<usize>,
    pub flags: u32,
    pub extrapop: i32,
    pub effects: Vec<EffectRecord>,
    pub injectid: i32,
    pub return_bytes_consumed: i32,
    pub input_lock: bool,
    pub output_lock: bool,
}

impl FuncProto {
    pub fn new_with_model(arch: &Architecture, model: usize) -> FuncProto {
        FuncProto {
            model: Some(model),
            flags: 0,
            extrapop: arch.models[model].extrapop,
            effects: Vec::new(),
            injectid: -1,
            return_bytes_consumed: 0,
            input_lock: false,
            output_lock: false,
        }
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
