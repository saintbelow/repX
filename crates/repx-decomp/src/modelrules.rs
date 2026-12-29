// Ported from Ghidra 12.0.3's modelrules.hh and modelrules.cc, with
// fspec.cc's ParameterPieces::assignAddressFromPieces and translate.cc's
// JoinRecord::mergeSequence (Apache-2.0); see third_party/ghidra/NOTICE.
//! Model rules: the `<rule>` elements of a calling convention's `<input>`
//! and `<output>` lists, which say how a data-type is given storage
//! (filters on the data-type and its position, then an action such as
//! joining registers or going to the stack).

use crate::address::*;
use crate::arch::{read_bool, read_int, Architecture};
use crate::fspec::{string2typeclass, ParamActive, ParamList, TypeClass};
use crate::types::{Kind, Meta, ProtoPieces, TypeFactory, TypeId};
use repx_core::xml::Element;
use std::collections::BTreeSet;

/// `AssignAction` response codes.
pub mod resp {
    pub const SUCCESS: u32 = 0;
    pub const FAIL: u32 = 1;
    pub const NO_ASSIGNMENT: u32 = 2;
    pub const HIDDENRET_PTRPARAM: u32 = 3;
    pub const HIDDENRET_SPECIALREG: u32 = 4;
    pub const HIDDENRET_SPECIALREG_VOID: u32 = 5;
}

/// Storage chosen for one parameter (`ParameterPieces`).
#[derive(Clone, Debug)]
pub struct ParameterPieces {
    pub addr: Address,
    pub ty: TypeId,
    pub flags: u32,
}

impl ParameterPieces {
    pub fn new(ty: TypeId) -> ParameterPieces {
        ParameterPieces {
            addr: Address::invalid(),
            ty,
            flags: 0,
        }
    }

    /// As `ParameterPieces::assignAddressFromPieces`.
    pub fn assign_address_from_pieces(
        &mut self,
        mut pieces: Vec<VarnodeData>,
        most_to_least: bool,
        arch: &Architecture,
    ) {
        if !most_to_least && pieces.len() > 1 {
            pieces.reverse();
        }
        merge_sequence(&mut pieces, arch);
        if pieces.len() == 1 {
            self.addr = pieces[0].addr();
            return;
        }
        self.addr = arch.find_add_join(&pieces, 0);
    }
}

/// As `VarnodeData::isContiguous`.
fn is_contiguous(arch: &Architecture, hi: &VarnodeData, lo: &VarnodeData) -> bool {
    if hi.space != lo.space {
        return false;
    }
    let sp = arch.spaces.get(hi.space);
    if sp.is_big_endian() {
        sp.wrap_offset(hi.offset.wrapping_add(hi.size as u64)) == lo.offset
    } else {
        sp.wrap_offset(lo.offset.wrapping_add(lo.size as u64)) == hi.offset
    }
}

/// As `JoinRecord::mergeSequence`: fold contiguous pieces together, unless
/// the result would be an informal register.
pub fn merge_sequence(seq: &mut Vec<VarnodeData>, arch: &Architecture) {
    let mut i = 1;
    while i < seq.len() {
        if is_contiguous(arch, &seq[i - 1], &seq[i]) {
            break;
        }
        i += 1;
    }
    if i >= seq.len() {
        return;
    }
    let mut res = vec![seq[0]];
    let mut last_is_informal = false;
    for lo in seq.iter().skip(1) {
        let hi = *res.last().unwrap();
        if is_contiguous(arch, &hi, lo) {
            let h = res.last_mut().unwrap();
            if !arch.spaces.get(h.space).is_big_endian() {
                h.offset = lo.offset;
            }
            h.size += lo.size;
            if arch.spaces.get(h.space).kind != SpaceType::Spacebase {
                last_is_informal = arch
                    .regs
                    .exact(h.space, h.offset, h.size)
                    .is_none_or_empty();
            }
        } else {
            if last_is_informal {
                break;
            }
            res.push(*lo);
        }
    }
    if last_is_informal {
        return;
    }
    *seq = res;
}

trait NoneOrEmpty {
    fn is_none_or_empty(&self) -> bool;
}
impl NoneOrEmpty for Option<&str> {
    fn is_none_or_empty(&self) -> bool {
        match self {
            None => true,
            Some(s) => s.is_empty(),
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct Primitive {
    dt: TypeId,
    offset: i32,
}

const UNKNOWN_ELEMENT: u32 = 1;
const UNALIGNED: u32 = 2;
const EXTRA_SPACE: u32 = 4;
const INVALID: u32 = 8;
const UNION_INVALID: u32 = 16;

/// The primitive data-types making up a data-type (`PrimitiveExtractor`).
pub struct PrimitiveExtractor {
    primitives: Vec<Primitive>,
    flags: u32,
}

/// Nesting limit for hostile type graphs.
const MAX_DEPTH: u32 = 64;

impl PrimitiveExtractor {
    pub fn new(t: &TypeFactory, dt: TypeId, union_illegal: bool, offset: i32, max: i32) -> Self {
        let mut p = PrimitiveExtractor {
            primitives: Vec::new(),
            flags: if union_illegal { UNION_INVALID } else { 0 },
        };
        if !p.extract(t, dt, max, offset, 0) {
            p.flags |= INVALID;
        }
        p
    }
    pub fn size(&self) -> usize {
        self.primitives.len()
    }
    pub fn get_type(&self, i: usize) -> TypeId {
        self.primitives[i].dt
    }
    pub fn get_offset(&self, i: usize) -> i32 {
        self.primitives[i].offset
    }
    pub fn is_valid(&self) -> bool {
        self.flags & INVALID == 0
    }
    pub fn contains_unknown(&self) -> bool {
        self.flags & UNKNOWN_ELEMENT != 0
    }
    pub fn is_aligned(&self) -> bool {
        self.flags & UNALIGNED == 0
    }
    pub fn contains_holes(&self) -> bool {
        self.flags & EXTRA_SPACE != 0
    }

    fn handle_union(
        &mut self,
        t: &TypeFactory,
        fields: &[(TypeId, i32)],
        max: i32,
        offset: i32,
        depth: u32,
    ) -> bool {
        if self.flags & UNION_INVALID != 0 {
            return false;
        }
        if fields.is_empty() {
            return false;
        }
        let mut common = PrimitiveExtractor {
            primitives: Vec::new(),
            flags: 0,
        };
        if !common.extract(t, fields[0].0, max, offset + fields[0].1, depth + 1) {
            return false;
        }
        for &(fty, foff) in &fields[1..] {
            let mut next = PrimitiveExtractor {
                primitives: Vec::new(),
                flags: 0,
            };
            if !next.extract(t, fty, max, offset + foff, depth + 1) {
                return false;
            }
            if !common_refinement(t, &mut common.primitives, &next.primitives) {
                return false;
            }
        }
        if (self.primitives.len() + common.primitives.len()) as i64 > max as i64 {
            return false;
        }
        self.primitives.extend(common.primitives);
        true
    }

    fn extract(
        &mut self,
        t: &TypeFactory,
        dt: TypeId,
        max: i32,
        mut offset: i32,
        depth: u32,
    ) -> bool {
        if depth > MAX_DEPTH {
            return false;
        }
        let d = t.get(dt);
        match d.meta {
            Meta::Unknown
            | Meta::Int
            | Meta::Uint
            | Meta::Bool
            | Meta::Code
            | Meta::Float
            | Meta::Ptr
            | Meta::PtrRel => {
                if d.meta == Meta::Unknown {
                    self.flags |= UNKNOWN_ELEMENT;
                }
                if self.primitives.len() as i64 >= max as i64 {
                    return false;
                }
                self.primitives.push(Primitive { dt, offset });
                true
            }
            Meta::Array => {
                let Kind::Array { element, count } = d.kind else {
                    return false;
                };
                let step = t.get(element).align_size;
                for _ in 0..count {
                    if !self.extract(t, element, max, offset, depth + 1) {
                        return false;
                    }
                    offset += step;
                }
                true
            }
            Meta::Union => {
                let fields: Vec<(TypeId, i32)> = match &d.kind {
                    Kind::Union(f) => f.iter().map(|f| (f.ty, f.offset)).collect(),
                    _ => return false,
                };
                self.handle_union(t, &fields, max, offset, depth)
            }
            Meta::Struct => {
                let fields: Vec<(TypeId, i32)> = match &d.kind {
                    Kind::Struct(f) => f.iter().map(|f| (f.ty, f.offset)).collect(),
                    _ => return false,
                };
                let mut expected = offset;
                for (cty, foff) in fields {
                    let cur = foff + offset;
                    let c = t.get(cty);
                    let align = c.alignment.max(1);
                    if cur % align != 0 {
                        self.flags |= UNALIGNED;
                    }
                    let rem = expected % align;
                    if rem != 0 {
                        expected += align - rem;
                    }
                    if expected != cur {
                        self.flags |= EXTRA_SPACE;
                    }
                    if !self.extract(t, cty, max, cur, depth + 1) {
                        return false;
                    }
                    expected = cur + t.get(cty).align_size;
                }
                true
            }
            _ => false,
        }
    }
}

/// `PrimitiveExtractor::checkOverlap`.
fn check_overlap(
    t: &TypeFactory,
    res: &mut Vec<Primitive>,
    small: &[Primitive],
    mut point: usize,
    big: Primitive,
) -> i64 {
    let end_off = big.offset + t.get(big.dt).align_size;
    let use_small = t.get(big.dt).meta == Meta::Float;
    while point < small.len() {
        let mut cur = small[point].offset;
        if cur >= end_off {
            break;
        }
        cur += t.get(small[point].dt).align_size;
        if cur > end_off {
            return -1;
        }
        if use_small {
            res.push(small[point]);
        }
        point += 1;
    }
    if !use_small {
        res.push(big);
    }
    point as i64
}

/// `PrimitiveExtractor::commonRefinement`.
fn common_refinement(t: &TypeFactory, first: &mut Vec<Primitive>, second: &[Primitive]) -> bool {
    let (mut fp, mut sp) = (0usize, 0usize);
    let mut common = Vec::new();
    while fp < first.len() && sp < second.len() {
        let fe = first[fp];
        let se = second[sp];
        let (fa, sa) = (t.get(fe.dt).align_size, t.get(se.dt).align_size);
        if fe.offset < se.offset && fe.offset + fa <= se.offset {
            common.push(fe);
            fp += 1;
            continue;
        }
        if se.offset < fe.offset && se.offset + sa <= fe.offset {
            common.push(se);
            sp += 1;
            continue;
        }
        if fa >= sa {
            let r = check_overlap(t, &mut common, second, sp, fe);
            if r < 0 {
                return false;
            }
            sp = r as usize;
            fp += 1;
        } else {
            let snapshot = first.clone();
            let r = check_overlap(t, &mut common, &snapshot, fp, se);
            if r < 0 {
                return false;
            }
            fp = r as usize;
            sp += 1;
        }
    }
    common.extend_from_slice(&first[fp.min(first.len())..]);
    common.extend_from_slice(&second[sp.min(second.len())..]);
    *first = common;
    true
}

fn read_signed(s: &str) -> Option<i64> {
    let s = s.trim();
    match s.strip_prefix('-') {
        Some(r) => read_int(r).map(|v| (v as i64).wrapping_neg()),
        None => read_int(s).map(|v| v as i64),
    }
}

/// `SizeRestrictedFilter`'s bounds.
#[derive(Clone, Debug, Default)]
pub struct SizeFilter {
    min: i32,
    max: i32,
    sizes: BTreeSet<i32>,
}

impl SizeFilter {
    fn new(min: i32, max: i32) -> SizeFilter {
        let mut f = SizeFilter {
            min,
            max,
            sizes: BTreeSet::new(),
        };
        if f.max == 0 && f.min >= 0 {
            f.max = 0x7fffffff;
        }
        f
    }
    fn filter_on_size(&self, size: i32) -> bool {
        if self.max == 0 {
            return true;
        }
        if !self.sizes.is_empty() {
            return self.sizes.contains(&size);
        }
        size >= self.min && size <= self.max
    }
    fn decode(&mut self, el: &Element) -> Result<(), String> {
        for (k, v) in &el.attrs {
            match k.as_str() {
                "minsize" => {
                    if !self.sizes.is_empty() {
                        return Err("Mixing \"sizes\" with \"minsize\" and \"maxsize\"".into());
                    }
                    self.min = read_int(v).unwrap_or(0) as i32;
                }
                "maxsize" => {
                    if !self.sizes.is_empty() {
                        return Err("Mixing \"sizes\" with \"minsize\" and \"maxsize\"".into());
                    }
                    self.max = read_int(v).unwrap_or(0) as i32;
                }
                "sizes" => {
                    if self.min != 0 || self.max != 0 {
                        return Err("Mixing \"sizes\" with \"minsize\" and \"maxsize\"".into());
                    }
                    for tok in v.split(|c: char| c == ',' || c.is_whitespace()) {
                        if tok.is_empty() {
                            continue;
                        }
                        let val = tok.parse::<i32>().unwrap_or(-1);
                        if val <= 0 {
                            return Err("Bad filter size".into());
                        }
                        self.sizes.insert(val);
                    }
                    if let (Some(&a), Some(&b)) = (self.sizes.first(), self.sizes.last()) {
                        self.min = a;
                        self.max = b;
                    }
                }
                _ => {}
            }
        }
        if self.max == 0 && self.min >= 0 {
            self.max = 0x7fffffff;
        }
        Ok(())
    }
}

/// `DatatypeFilter` and its kinds.
#[derive(Clone, Debug)]
pub enum DatatypeFilter {
    /// `SizeRestrictedFilter`: any data-type in the size bounds.
    Size(SizeFilter),
    /// `MetaTypeFilter`.
    Meta(Meta, SizeFilter),
    /// `HomogeneousAggregate`.
    Homogeneous {
        meta: Meta,
        max_primitives: i32,
        size: SizeFilter,
    },
}

impl DatatypeFilter {
    /// As `DatatypeFilter::decodeFilter`.
    pub fn decode(el: &Element) -> Result<DatatypeFilter, String> {
        if el.name != "datatype" {
            return Err(format!("Expecting <datatype> but got <{}>", el.name));
        }
        let nm = el.attr("name").unwrap_or("");
        let mut f = if nm == "any" {
            DatatypeFilter::Size(SizeFilter::default())
        } else if nm == "homogeneous-float-aggregate" {
            DatatypeFilter::Homogeneous {
                meta: Meta::Float,
                max_primitives: 4,
                size: SizeFilter::new(0, 0),
            }
        } else {
            let meta = crate::types::string2metatype(nm)
                .ok_or_else(|| format!("Unknown metatype: {nm}"))?;
            DatatypeFilter::Meta(meta, SizeFilter::default())
        };
        match &mut f {
            DatatypeFilter::Size(s) | DatatypeFilter::Meta(_, s) => s.decode(el)?,
            DatatypeFilter::Homogeneous {
                max_primitives,
                size,
                ..
            } => {
                size.decode(el)?;
                if let Some(v) = el.attr("maxprimitives") {
                    let m = read_int(v).unwrap_or(0) as i32;
                    if m > 0 {
                        *max_primitives = m;
                    }
                }
            }
        }
        Ok(f)
    }

    pub fn filter(&self, t: &TypeFactory, dt: TypeId) -> bool {
        let d = t.get(dt);
        match self {
            DatatypeFilter::Size(s) => s.filter_on_size(d.size),
            DatatypeFilter::Meta(m, s) => d.meta == *m && s.filter_on_size(d.size),
            DatatypeFilter::Homogeneous {
                meta,
                max_primitives,
                ..
            } => {
                // HomogeneousAggregate::filter (its size bounds are not
                // consulted, as in Ghidra).
                if d.meta != Meta::Array && d.meta != Meta::Struct {
                    return false;
                }
                let p = PrimitiveExtractor::new(t, dt, true, 0, *max_primitives);
                if !p.is_valid()
                    || p.size() == 0
                    || p.contains_unknown()
                    || !p.is_aligned()
                    || p.contains_holes()
                {
                    return false;
                }
                let base = p.get_type(0);
                if t.get(base).meta != *meta {
                    return false;
                }
                (1..p.size()).all(|i| p.get_type(i) == base)
            }
        }
    }
}

/// `QualifierFilter` and its kinds.
#[derive(Clone, Debug)]
pub enum Qualifier {
    And(Vec<Qualifier>),
    Varargs {
        first: i32,
        last: i32,
    },
    Position(i32),
    DatatypeAt {
        position: i32,
        filter: DatatypeFilter,
    },
}

impl Qualifier {
    /// As `QualifierFilter::decodeFilter`: `None` when the element is not
    /// a qualifier.
    fn decode(el: &Element) -> Result<Option<Qualifier>, String> {
        Ok(Some(match el.name.as_str() {
            "varargs" => {
                let mut first = i32::MIN;
                let mut last = i32::MAX;
                for (k, v) in &el.attrs {
                    match k.as_str() {
                        "first" => first = read_signed(v).unwrap_or(0) as i32,
                        "last" => last = read_signed(v).unwrap_or(0) as i32,
                        _ => {}
                    }
                }
                Qualifier::Varargs { first, last }
            }
            "position" => {
                Qualifier::Position(read_signed(el.attr("index").unwrap_or("")).unwrap_or(0) as i32)
            }
            "datatype_at" => {
                let position = read_signed(el.attr("index").unwrap_or("")).unwrap_or(0) as i32;
                let sub = el
                    .elements()
                    .next()
                    .ok_or("<datatype_at> without a <datatype>")?;
                Qualifier::DatatypeAt {
                    position,
                    filter: DatatypeFilter::decode(sub)?,
                }
            }
            _ => return Ok(None),
        }))
    }

    fn filter(&self, t: &TypeFactory, proto: &ProtoPieces, pos: i32) -> bool {
        match self {
            Qualifier::And(list) => list.iter().all(|q| q.filter(t, proto, pos)),
            Qualifier::Varargs { first, last } => {
                if proto.first_var_arg_slot < 0 {
                    return false;
                }
                let p = pos - proto.first_var_arg_slot;
                p >= *first && p <= *last
            }
            Qualifier::Position(p) => pos == *p,
            Qualifier::DatatypeAt { position, filter } => {
                let dt = if *position < 0 {
                    match proto.outtype {
                        Some(d) => d,
                        None => return false,
                    }
                } else {
                    match proto.intypes.get(*position as usize) {
                        Some(&d) => d,
                        None => return false,
                    }
                };
                filter.filter(t, dt)
            }
        }
    }
}

/// The kinds of `AssignAction`. Entries are indices into the owning
/// list's entries.
#[derive(Clone, Debug)]
pub enum Assign {
    GotoStack {
        stack: usize,
    },
    ConvertToPointer {
        space: Option<SpaceId>,
    },
    MultiSlot {
        resource_type: TypeClass,
        big_endian: bool,
        consume_from_stack: bool,
        consume_most_sig: bool,
        enforce_alignment: bool,
        justify_right: bool,
        tiles: Vec<usize>,
        stack: Option<usize>,
    },
    MultiMember {
        resource_type: TypeClass,
        consume_from_stack: bool,
        consume_most_sig: bool,
    },
    MultiSlotDual {
        base_type: TypeClass,
        alt_type: TypeClass,
        big_endian: bool,
        consume_from_stack: bool,
        consume_most_sig: bool,
        justify_right: bool,
        fill_alternate: bool,
        tile_size: i32,
        base_tiles: Vec<usize>,
        alt_tiles: Vec<usize>,
        stack: Option<usize>,
    },
    ConsumeAs {
        resource_type: TypeClass,
    },
    HiddenReturn {
        code: u32,
    },
    ConsumeExtra {
        resource_type: TypeClass,
        match_size: bool,
        tiles: Vec<usize>,
    },
    ExtraStack {
        after_bytes: i32,
        after_storage: TypeClass,
        stack: usize,
    },
    ConsumeRemaining {
        resource_type: TypeClass,
        tiles: Vec<usize>,
    },
}

/// One `AssignAction`.
#[derive(Clone, Debug)]
pub struct AssignAction {
    pub kind: Assign,
    /// `fillinOutputActive`.
    pub fillin_output_active: bool,
}

fn need_stack(res: &ParamList, arch: &Architecture, what: &str) -> Result<usize, String> {
    res.get_stack_entry(arch)
        .ok_or_else(|| format!("Cannot find matching <pentry> for action: {what}"))
}

fn tiles_of(res: &ParamList, ty: TypeClass, what: &str) -> Result<Vec<usize>, String> {
    let t = res.extract_tiles(ty);
    if t.is_empty() {
        return Err(format!(
            "Could not find matching resources for action: {what}"
        ));
    }
    Ok(t)
}

/// As `AssignAction::justifyPieces`.
fn justify_pieces(
    pieces: &mut [VarnodeData],
    offset: i32,
    big_endian: bool,
    consume_most_sig: bool,
    justify_right: bool,
) {
    if pieces.is_empty() {
        return;
    }
    let add_offset = big_endian ^ consume_most_sig ^ justify_right;
    let pos = if justify_right { 0 } else { pieces.len() - 1 };
    let v = &mut pieces[pos];
    if add_offset {
        v.offset = v.offset.wrapping_add(offset as i64 as u64);
    }
    v.size = (v.size as i32 - offset) as u32;
}

fn piece_at(addr: &Address, size: i32) -> VarnodeData {
    VarnodeData {
        space: addr.space,
        offset: addr.offset,
        size: size as u32,
    }
}

impl AssignAction {
    fn new(kind: Assign, active: bool) -> AssignAction {
        AssignAction {
            kind,
            fillin_output_active: active,
        }
    }

    /// As `AssignAction::decodeAction`.
    fn decode_action(
        el: &Element,
        res: &ParamList,
        arch: &Architecture,
    ) -> Result<AssignAction, String> {
        let big_endian = res.is_big_endian(arch);
        Ok(match el.name.as_str() {
            "goto_stack" => AssignAction::new(
                Assign::GotoStack {
                    stack: need_stack(res, arch, "goto_stack")?,
                },
                true,
            ),
            "join" => {
                let mut justify_right = big_endian;
                let mut consume_most_sig = big_endian;
                let mut resource_type = TypeClass::General;
                let mut enforce_alignment = false;
                // MultiSlotAssign(res): output lists do not spill.
                let mut consume_from_stack = !res.is_output;
                for (k, v) in &el.attrs {
                    match k.as_str() {
                        "reversejustify" => {
                            if read_bool(v) {
                                justify_right = !justify_right;
                            }
                        }
                        "reversesignif" => {
                            if read_bool(v) {
                                consume_most_sig = !consume_most_sig;
                            }
                        }
                        "storage" => resource_type = string2typeclass(v),
                        "align" => enforce_alignment = read_bool(v),
                        "stackspill" => consume_from_stack = read_bool(v),
                        _ => {}
                    }
                }
                let tiles = tiles_of(res, resource_type, "join")?;
                let stack = res.get_stack_entry(arch);
                if consume_from_stack && stack.is_none() {
                    return Err("Cannot find matching <pentry> for action: join".into());
                }
                AssignAction::new(
                    Assign::MultiSlot {
                        resource_type,
                        big_endian,
                        consume_from_stack,
                        consume_most_sig,
                        enforce_alignment,
                        justify_right,
                        tiles,
                        stack,
                    },
                    true,
                )
            }
            "consume" => AssignAction::new(
                Assign::ConsumeAs {
                    resource_type: string2typeclass(el.attr("storage").unwrap_or("")),
                },
                true,
            ),
            "convert_to_ptr" => AssignAction::new(
                Assign::ConvertToPointer {
                    space: res.spacebase,
                },
                false,
            ),
            "hidden_return" => {
                let mut code = resp::HIDDENRET_SPECIALREG;
                for (k, v) in &el.attrs {
                    match k.as_str() {
                        "voidlock" => code = resp::HIDDENRET_SPECIALREG_VOID,
                        "strategy" => {
                            code = match v.as_str() {
                                "normalparam" => resp::HIDDENRET_PTRPARAM,
                                "special" => resp::HIDDENRET_SPECIALREG,
                                _ => return Err(format!("Bad <hidden_return> strategy: {v}")),
                            }
                        }
                        _ => break,
                    }
                }
                AssignAction::new(Assign::HiddenReturn { code }, false)
            }
            "join_per_primitive" => {
                let mut resource_type = TypeClass::General;
                if let Some(v) = el.attr("storage") {
                    resource_type = string2typeclass(v);
                }
                AssignAction::new(
                    Assign::MultiMember {
                        resource_type,
                        consume_from_stack: false,
                        consume_most_sig: big_endian,
                    },
                    true,
                )
            }
            "join_dual_class" => {
                let mut justify_right = big_endian;
                let mut consume_most_sig = big_endian;
                let mut base_type = TypeClass::General;
                let mut alt_type = TypeClass::Float;
                let mut consume_from_stack = false;
                let mut fill_alternate = false;
                for (k, v) in &el.attrs {
                    match k.as_str() {
                        "reversejustify" => {
                            if read_bool(v) {
                                justify_right = !justify_right;
                            }
                        }
                        "reversesignif" => {
                            if read_bool(v) {
                                consume_most_sig = !consume_most_sig;
                            }
                        }
                        "storage" | "a" => base_type = string2typeclass(v),
                        "b" => alt_type = string2typeclass(v),
                        "stackspill" => consume_from_stack = read_bool(v),
                        "fillalternate" => fill_alternate = read_bool(v),
                        _ => {}
                    }
                }
                let base_tiles = res.extract_tiles(base_type);
                let alt_tiles = res.extract_tiles(alt_type);
                let stack = res.get_stack_entry(arch);
                if base_tiles.is_empty() || alt_tiles.is_empty() {
                    return Err(
                        "Could not find matching resources for action: join_dual_class".into(),
                    );
                }
                let tile_size = res.entries[base_tiles[0]].size;
                if tile_size != res.entries[alt_tiles[0]].size {
                    return Err(
                        "Storage class register sizes do not match for action: join_dual_class"
                            .into(),
                    );
                }
                if consume_from_stack && stack.is_none() {
                    return Err(
                        "Cannot find matching stack resource for action: join_dual_class".into(),
                    );
                }
                AssignAction::new(
                    Assign::MultiSlotDual {
                        base_type,
                        alt_type,
                        big_endian,
                        consume_from_stack,
                        consume_most_sig,
                        justify_right,
                        fill_alternate,
                        tile_size,
                        base_tiles,
                        alt_tiles,
                        stack,
                    },
                    true,
                )
            }
            _ => return Err("Expecting model rule action".into()),
        })
    }

    fn decode_consume_extra(el: &Element, res: &ParamList) -> Result<AssignAction, String> {
        let mut resource_type = TypeClass::General;
        let mut match_size = true;
        for (k, v) in &el.attrs {
            match k.as_str() {
                "storage" => resource_type = string2typeclass(v),
                "matchsize" => match_size = read_bool(v),
                _ => {}
            }
        }
        Ok(AssignAction::new(
            Assign::ConsumeExtra {
                resource_type,
                match_size,
                tiles: tiles_of(res, resource_type, "consume_extra")?,
            },
            false,
        ))
    }

    /// As `AssignAction::decodeSideeffect`.
    fn decode_sideeffect(
        el: &Element,
        res: &ParamList,
        arch: &Architecture,
    ) -> Result<AssignAction, String> {
        match el.name.as_str() {
            "consume_extra" => Self::decode_consume_extra(el, res),
            "extra_stack" => {
                let mut after_bytes = -1;
                let mut after_storage = TypeClass::General;
                for (k, v) in &el.attrs {
                    match k.as_str() {
                        "afterbytes" => after_bytes = read_int(v).unwrap_or(0) as i32,
                        "afterstorage" => after_storage = string2typeclass(v),
                        _ => {}
                    }
                }
                Ok(AssignAction::new(
                    Assign::ExtraStack {
                        after_bytes,
                        after_storage,
                        stack: need_stack(res, arch, "extra_stack")?,
                    },
                    false,
                ))
            }
            "consume_remaining" => {
                let resource_type = string2typeclass(el.attr("storage").unwrap_or(""));
                Ok(AssignAction::new(
                    Assign::ConsumeRemaining {
                        resource_type,
                        tiles: tiles_of(res, resource_type, "consume_remaining")?,
                    },
                    false,
                ))
            }
            _ => Err("Expecting model rule sideeffect".into()),
        }
    }

    /// `AssignAction::assignAddress` for each kind.
    #[allow(clippy::too_many_arguments)]
    pub fn assign_address(
        &self,
        res: &ParamList,
        arch: &Architecture,
        dt: TypeId,
        proto: &ProtoPieces,
        pos: i32,
        status: &mut Vec<i32>,
        out: &mut ParameterPieces,
    ) -> u32 {
        let (dsize, dalign) = {
            let t = arch.types.borrow();
            let d = t.get(dt);
            (d.size, d.alignment)
        };
        match &self.kind {
            Assign::GotoStack { stack } => {
                let e = &res.entries[*stack];
                let grp = e.groups[0] as usize;
                out.ty = dt;
                out.addr = e.get_addr_by_slot(arch, &mut status[grp], dsize, dalign);
                out.flags = 0;
                resp::SUCCESS
            }
            Assign::ConvertToPointer { space } => {
                let spc = space.unwrap_or(arch.spaces.default_data);
                let sp = arch.spaces.get(spc);
                let (ps, ws) = (sp.addr_size as i32, sp.word_size);
                let ptr = arch.types.borrow_mut().get_type_pointer(ps, dt, ws);
                let code = res.assign_address(arch, ptr, proto, pos, status, out);
                out.flags = crate::fspec::pp::INDIRECTSTORAGE;
                code
            }
            Assign::MultiSlot {
                resource_type,
                big_endian,
                consume_from_stack,
                consume_most_sig,
                enforce_alignment,
                justify_right,
                tiles,
                stack,
            } => {
                let mut tmp = status.clone();
                let mut pieces = Vec::new();
                let mut size_left = dsize;
                let mut align = dalign;
                let mut iter = 0;
                if *enforce_alignment {
                    let mut consumed = 0;
                    while iter < tiles.len() {
                        let e = &res.entries[tiles[iter]];
                        let g = e.groups[0] as usize;
                        if tmp[g] == 0 {
                            let reg = e.size;
                            if align <= reg || consumed % align.max(1) == 0 {
                                break;
                            }
                            tmp[g] = -1;
                        }
                        consumed += e.size;
                        iter += 1;
                    }
                }
                while size_left > 0 && iter < tiles.len() {
                    let e = &res.entries[tiles[iter]];
                    iter += 1;
                    let g = e.groups[0] as usize;
                    if tmp[g] != 0 {
                        continue;
                    }
                    let trial = e.size;
                    let addr = e.get_addr_by_slot(arch, &mut tmp[g], trial, align);
                    tmp[g] = -1;
                    pieces.push(piece_at(&addr, trial));
                    size_left -= trial;
                    align = 1;
                }
                if size_left > 0 {
                    if !*consume_from_stack {
                        return resp::FAIL;
                    }
                    let Some(st) = stack else { return resp::FAIL };
                    let e = &res.entries[*st];
                    let g = e.groups[0] as usize;
                    let addr = e.get_addr_by_slot_just(
                        arch,
                        &mut tmp[g],
                        size_left,
                        align,
                        *justify_right,
                    );
                    if addr.is_invalid() {
                        return resp::FAIL;
                    }
                    pieces.push(piece_at(&addr, size_left));
                } else if size_left < 0 {
                    if *resource_type == TypeClass::Float && pieces.len() == 1 {
                        let p = pieces[0];
                        let addr =
                            arch.construct_float_extension_address(&p.addr(), p.size as i32, dsize);
                        pieces[0] = piece_at(&addr, dsize);
                    } else {
                        justify_pieces(
                            &mut pieces,
                            -size_left,
                            *big_endian,
                            *consume_most_sig,
                            *justify_right,
                        );
                    }
                }
                *status = tmp;
                out.flags = 0;
                out.ty = dt;
                out.assign_address_from_pieces(pieces, *consume_most_sig, arch);
                resp::SUCCESS
            }
            Assign::MultiMember {
                resource_type,
                consume_from_stack,
                consume_most_sig,
            } => {
                let mut tmp = status.clone();
                let mut pieces = Vec::new();
                let prims = {
                    let t = arch.types.borrow();
                    let p = PrimitiveExtractor::new(&t, dt, false, 0, 16);
                    if !p.is_valid()
                        || p.size() == 0
                        || p.contains_unknown()
                        || !p.is_aligned()
                        || p.contains_holes()
                    {
                        return resp::FAIL;
                    }
                    (0..p.size())
                        .map(|i| (p.get_type(i), t.get(p.get_type(i)).size))
                        .collect::<Vec<_>>()
                };
                let mut param = ParameterPieces::new(dt);
                for (cur, csize) in prims {
                    if res.assign_address_fallback(
                        arch,
                        *resource_type,
                        cur,
                        !*consume_from_stack,
                        &mut tmp,
                        &mut param,
                    ) == resp::FAIL
                    {
                        return resp::FAIL;
                    }
                    pieces.push(piece_at(&param.addr, csize));
                }
                *status = tmp;
                out.flags = 0;
                out.ty = dt;
                out.assign_address_from_pieces(pieces, *consume_most_sig, arch);
                resp::SUCCESS
            }
            Assign::MultiSlotDual {
                base_type: _,
                alt_type,
                big_endian,
                consume_from_stack,
                consume_most_sig,
                justify_right,
                fill_alternate,
                tile_size,
                base_tiles,
                alt_tiles,
                stack,
            } => {
                let prims: Vec<(i32, i32, TypeClass)> = {
                    let t = arch.types.borrow();
                    let p = PrimitiveExtractor::new(&t, dt, false, 0, 1024);
                    if !p.is_valid() || p.size() == 0 || p.contains_holes() {
                        return resp::FAIL;
                    }
                    (0..p.size())
                        .map(|i| {
                            let d = t.get(p.get_type(i));
                            (p.get_offset(i), d.size, metatype2typeclass(d.meta))
                        })
                        .collect()
                };
                let mut index = 0usize;
                let mut tmp = status.clone();
                let mut pieces = Vec::new();
                let type_size = dsize;
                let mut size_left = type_size;
                let (mut iter_base, mut iter_alt) = (0usize, 0usize);
                while size_left > 0 {
                    let it = get_tile_class(
                        &prims,
                        type_size - size_left,
                        &mut index,
                        *tile_size,
                        *alt_type,
                        *fill_alternate,
                    );
                    if it < 0 {
                        return resp::FAIL;
                    }
                    let entry = if it == 0 {
                        iter_base = first_unused(res, iter_base, base_tiles, &tmp);
                        if iter_base == base_tiles.len() {
                            if !*consume_from_stack {
                                return resp::FAIL;
                            }
                            break;
                        }
                        base_tiles[iter_base]
                    } else {
                        iter_alt = first_unused(res, iter_alt, alt_tiles, &tmp);
                        if iter_alt == alt_tiles.len() {
                            if !*consume_from_stack {
                                return resp::FAIL;
                            }
                            break;
                        }
                        alt_tiles[iter_alt]
                    };
                    let e = &res.entries[entry];
                    let g = e.groups[0] as usize;
                    let trial = e.size;
                    let addr = e.get_addr_by_slot(arch, &mut tmp[g], trial, 1);
                    tmp[g] = -1;
                    pieces.push(piece_at(&addr, trial));
                    size_left -= trial;
                }
                if size_left > 0 {
                    if !*consume_from_stack {
                        return resp::FAIL;
                    }
                    let Some(st) = stack else { return resp::FAIL };
                    let e = &res.entries[*st];
                    let g = e.groups[0] as usize;
                    let addr = e.get_addr_by_slot_just(
                        arch,
                        &mut tmp[g],
                        size_left,
                        dalign,
                        *justify_right,
                    );
                    if addr.is_invalid() {
                        return resp::FAIL;
                    }
                    pieces.push(piece_at(&addr, size_left));
                }
                if size_left < 0 {
                    justify_pieces(
                        &mut pieces,
                        -size_left,
                        *big_endian,
                        *consume_most_sig,
                        *justify_right,
                    );
                }
                *status = tmp;
                out.flags = 0;
                out.ty = dt;
                out.assign_address_from_pieces(pieces, *consume_most_sig, arch);
                resp::SUCCESS
            }
            Assign::ConsumeAs { resource_type } => {
                res.assign_address_fallback(arch, *resource_type, dt, true, status, out)
            }
            Assign::HiddenReturn { code } => *code,
            Assign::ConsumeExtra {
                match_size, tiles, ..
            } => {
                let mut iter = 0;
                let mut size_left = dsize;
                while size_left > 0 && iter < tiles.len() {
                    let e = &res.entries[tiles[iter]];
                    iter += 1;
                    let g = e.groups[0] as usize;
                    if status[g] != 0 {
                        continue;
                    }
                    status[g] = -1;
                    size_left -= e.size;
                    if !*match_size {
                        break;
                    }
                }
                resp::SUCCESS
            }
            Assign::ExtraStack {
                after_bytes,
                after_storage,
                stack,
            } => {
                let se = &res.entries[*stack];
                if out.addr.space == se.space && !out.addr.is_invalid() {
                    return resp::SUCCESS;
                }
                let grp = se.groups[0];
                if *after_bytes > 0 {
                    let mut consumed = 0;
                    for e in &res.entries {
                        if e.groups[0] == grp || e.kind != *after_storage {
                            continue;
                        }
                        if status[e.groups[0] as usize] != 0 {
                            consumed += e.size;
                        }
                    }
                    if consumed < *after_bytes {
                        return resp::SUCCESS;
                    }
                }
                se.get_addr_by_slot(arch, &mut status[grp as usize], dsize, dalign);
                resp::SUCCESS
            }
            Assign::ConsumeRemaining { tiles, .. } => {
                for &k in tiles {
                    let g = res.entries[k].groups[0] as usize;
                    if status[g] != 0 {
                        continue;
                    }
                    status[g] = -1;
                }
                resp::SUCCESS
            }
        }
    }

    /// `AssignAction::fillinOutputMap` for each kind.
    pub fn fillin_output_map(&self, res: &ParamList, active: &mut ParamActive) -> bool {
        match &self.kind {
            Assign::GotoStack { stack } => {
                let mut count = 0;
                for i in 0..active.trial.len() {
                    let Some(e) = active.trial[i].entry else {
                        break;
                    };
                    if e != *stack {
                        return false;
                    }
                    count += 1;
                    if count > 1 {
                        return false;
                    }
                }
                count == 1
            }
            Assign::MultiSlot {
                resource_type,
                consume_most_sig,
                justify_right,
                ..
            } => slot_fillin(
                res,
                active,
                Some(*resource_type),
                None,
                *consume_most_sig,
                *justify_right,
            ),
            Assign::MultiSlotDual {
                base_type,
                alt_type,
                consume_most_sig,
                justify_right,
                ..
            } => slot_fillin(
                res,
                active,
                None,
                Some((*base_type, *alt_type)),
                *consume_most_sig,
                *justify_right,
            ),
            Assign::MultiMember {
                resource_type,
                consume_most_sig,
                ..
            } => {
                let mut count = 0;
                let mut cur_group = -1;
                for i in 0..active.trial.len() {
                    let Some(k) = active.trial[i].entry else {
                        break;
                    };
                    let e = &res.entries[k];
                    if e.kind != *resource_type {
                        return false;
                    }
                    if count == 0 {
                        if !e.is_first_in_class() {
                            return false;
                        }
                    } else if e.groups[0] != cur_group + 1 {
                        return false;
                    }
                    cur_group = e.groups[0];
                    if active.trial[i].offset != 0 {
                        return false;
                    }
                    count += 1;
                }
                if count == 0 {
                    return false;
                }
                if *consume_most_sig {
                    active.join_reverse = true;
                }
                true
            }
            Assign::ConsumeAs { resource_type } => {
                let mut count = 0;
                for i in 0..active.trial.len() {
                    let Some(k) = active.trial[i].entry else {
                        break;
                    };
                    let e = &res.entries[k];
                    if e.kind != *resource_type || !e.is_first_in_class() {
                        return false;
                    }
                    count += 1;
                    if count > 1 {
                        return false;
                    }
                    if active.trial[i].offset != 0 {
                        return false;
                    }
                }
                count > 0
            }
            _ => false,
        }
    }
}

/// `MultiSlotAssign::fillinOutputMap` (a single `resource`) and
/// `MultiSlotDualAssign::fillinOutputMap` (`dual`: either class).
fn slot_fillin(
    res: &ParamList,
    active: &mut ParamActive,
    resource: Option<TypeClass>,
    dual: Option<(TypeClass, TypeClass)>,
    consume_most_sig: bool,
    justify_right: bool,
) -> bool {
    let mut count = 0;
    let mut cur_group = -1;
    let mut partial: i64 = -1;
    let mut resource_type = resource.unwrap_or(TypeClass::General);
    for i in 0..active.trial.len() {
        let Some(k) = active.trial[i].entry else {
            break;
        };
        let e = &res.entries[k];
        match dual {
            Some((a, b)) => {
                if count == 0 {
                    resource_type = e.kind;
                    if resource_type != a && resource_type != b {
                        return false;
                    }
                } else if e.kind != resource_type {
                    return false;
                }
            }
            None => {
                if e.kind != resource_type {
                    return false;
                }
            }
        }
        if count == 0 {
            if !e.is_first_in_class() {
                return false;
            }
        } else if e.groups[0] != cur_group + 1 {
            return false;
        }
        cur_group = e.groups[0];
        if active.trial[i].size != e.size {
            if partial != -1 {
                return false;
            }
            partial = i as i64;
        }
        count += 1;
    }
    if partial != -1 {
        if justify_right {
            if partial != 0 {
                return false;
            }
        } else if partial != count - 1 {
            return false;
        }
        let t = &active.trial[partial as usize];
        let esize = t.entry.map(|k| res.entries[k].size).unwrap_or(0);
        if justify_right == consume_most_sig {
            if t.offset != 0 {
                return false;
            }
        } else if t.offset + t.size != esize {
            return false;
        }
    }
    if count == 0 {
        return false;
    }
    if consume_most_sig {
        active.join_reverse = true;
    }
    true
}

/// `MultiSlotDualAssign::getFirstUnused`.
fn first_unused(res: &ParamList, mut iter: usize, tiles: &[usize], status: &[i32]) -> usize {
    while iter < tiles.len() {
        let g = res.entries[tiles[iter]].groups[0] as usize;
        if status[g] == 0 {
            return iter;
        }
        iter += 1;
    }
    tiles.len()
}

/// `MultiSlotDualAssign::getTileClass`: 1 for the alternate class, 0 for
/// the base class, -1 when the tile cannot be classed. `prims` holds each
/// primitive's offset, size and storage class.
fn get_tile_class(
    prims: &[(i32, i32, TypeClass)],
    off: i32,
    index: &mut usize,
    tile_size: i32,
    alt_type: TypeClass,
    fill_alternate: bool,
) -> i32 {
    let mut res = 1;
    let mut count = 0;
    let end = off + tile_size;
    if *index >= prims.len() {
        return -1;
    }
    let first_size = prims[*index].1;
    while *index < prims.len() {
        let (eoff, esize, storage) = prims[*index];
        if eoff < off {
            return -1;
        }
        if eoff >= end {
            break;
        }
        if eoff + esize > end {
            return -1;
        }
        count += 1;
        *index += 1;
        if storage != alt_type {
            res = 0;
        }
    }
    if count == 0 {
        return -1;
    }
    if fill_alternate {
        if count > 1 {
            res = 0;
        }
        if first_size != tile_size {
            res = 0;
        }
    }
    res
}

/// As `metatype2typeclass`.
pub fn metatype2typeclass(m: Meta) -> TypeClass {
    match m {
        Meta::Float => TypeClass::Float,
        Meta::Ptr => TypeClass::Ptr,
        _ => TypeClass::General,
    }
}

/// One `<rule>` (`ModelRule`).
#[derive(Clone, Debug)]
pub struct ModelRule {
    pub filter: DatatypeFilter,
    pub qualifier: Option<Qualifier>,
    pub assign: AssignAction,
    pub preconditions: Vec<AssignAction>,
    pub sideeffects: Vec<AssignAction>,
}

impl ModelRule {
    /// A rule built from parts (`ModelRule(typeFilter, action, res)`).
    pub fn from_parts(filter: DatatypeFilter, assign: AssignAction) -> ModelRule {
        ModelRule {
            filter,
            qualifier: None,
            assign,
            preconditions: Vec::new(),
            sideeffects: Vec::new(),
        }
    }

    /// The pointermax rule `ParamListStandard::decode` adds.
    pub fn pointer_max(res: &ParamList, pointermax: i32) -> ModelRule {
        ModelRule::from_parts(
            DatatypeFilter::Size(SizeFilter::new(pointermax + 1, 0)),
            AssignAction::new(
                Assign::ConvertToPointer {
                    space: res.spacebase,
                },
                false,
            ),
        )
    }

    /// As `ModelRule::decode`.
    pub fn decode(el: &Element, res: &ParamList, arch: &Architecture) -> Result<ModelRule, String> {
        let subs: Vec<&Element> = el.elements().collect();
        let mut k = 0;
        let first = subs.first().ok_or("<rule> without a <datatype>")?;
        let filter = DatatypeFilter::decode(first)?;
        k += 1;
        let mut quals = Vec::new();
        while k < subs.len() {
            match Qualifier::decode(subs[k])? {
                Some(q) => quals.push(q),
                None => break,
            }
            k += 1;
        }
        let qualifier = match quals.len() {
            0 => None,
            1 => quals.pop(),
            _ => Some(Qualifier::And(quals)),
        };
        let mut preconditions = Vec::new();
        while k < subs.len() && subs[k].name == "consume_extra" {
            preconditions.push(AssignAction::decode_consume_extra(subs[k], res)?);
            k += 1;
        }
        let action_el = subs.get(k).ok_or("Expecting model rule action")?;
        let assign = AssignAction::decode_action(action_el, res, arch)?;
        k += 1;
        let mut sideeffects = Vec::new();
        while k < subs.len() {
            sideeffects.push(AssignAction::decode_sideeffect(subs[k], res, arch)?);
            k += 1;
        }
        Ok(ModelRule {
            filter,
            qualifier,
            assign,
            preconditions,
            sideeffects,
        })
    }

    /// As `ModelRule::assignAddress`.
    #[allow(clippy::too_many_arguments)]
    pub fn assign_address(
        &self,
        res: &ParamList,
        arch: &Architecture,
        dt: TypeId,
        proto: &ProtoPieces,
        pos: i32,
        status: &mut Vec<i32>,
        out: &mut ParameterPieces,
    ) -> u32 {
        {
            let t = arch.types.borrow();
            if !self.filter.filter(&t, dt) {
                return resp::FAIL;
            }
            if let Some(q) = &self.qualifier {
                if !q.filter(&t, proto, pos) {
                    return resp::FAIL;
                }
            }
        }
        let mut tmp = status.clone();
        for p in &self.preconditions {
            p.assign_address(res, arch, dt, proto, pos, &mut tmp, out);
        }
        let response = self
            .assign
            .assign_address(res, arch, dt, proto, pos, &mut tmp, out);
        if response != resp::FAIL {
            *status = tmp;
            for s in &self.sideeffects {
                s.assign_address(res, arch, dt, proto, pos, status, out);
            }
        }
        response
    }

    pub fn fillin_output_map(&self, res: &ParamList, active: &mut ParamActive) -> bool {
        self.assign.fillin_output_map(res, active)
    }

    pub fn can_affect_fillin_output(&self) -> bool {
        self.assign.fillin_output_active
    }
}
