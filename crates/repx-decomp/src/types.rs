// Ported from Ghidra 12.0.3's type.hh and type.cc (Apache-2.0); see
// third_party/ghidra/NOTICE.
//! Data types and the factory that owns them (`TypeFactory`): Ghidra's
//! core types, pointers, arrays, structures, unions, enums, typedefs and
//! function types, laid out by the compiler spec's data organization.
//!
//! So far this is the part C declarations need (`parse line`, `map
//! address`). Type propagation (typeop.cc's `propagateType`, the
//! `ActionInferTypes` pass) and partial types come later.

use crate::arch::read_int;
use repx_core::xml::Element;
use std::collections::BTreeMap;

pub type TypeId = u32;

/// Ghidra's `type_metatype`, with its numbers.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug, Hash)]
pub enum Meta {
    PartialUnion = 0,
    PartialStruct = 1,
    PartialEnum = 2,
    Union = 3,
    Struct = 4,
    EnumInt = 5,
    EnumUint = 6,
    Array = 7,
    PtrRel = 8,
    Ptr = 9,
    Float = 10,
    Code = 11,
    Bool = 12,
    Uint = 13,
    Int = 14,
    Unknown = 15,
    Spacebase = 16,
    Void = 17,
}

// Datatype flags (`Datatype::coretype` …).
pub const CORETYPE: u32 = 1;
pub const CHARTYPE: u32 = 2;
pub const ENUMTYPE: u32 = 4;
pub const POWEROFTWO: u32 = 8;
pub const UTF16: u32 = 16;
pub const UTF32: u32 = 32;
pub const OPAQUE_STRING: u32 = 64;
pub const VARIABLE_LENGTH: u32 = 128;
pub const HAS_STRIPPED: u32 = 0x100;
pub const IS_PTRREL: u32 = 0x200;
pub const TYPE_INCOMPLETE: u32 = 0x400;
pub const NEEDS_RESOLUTION: u32 = 0x800;
pub const FORCE_FORMAT: u32 = 0x7000;
pub const TRUNCATE_BIGENDIAN: u32 = 0x8000;
pub const POINTER_TO_ARRAY: u32 = 0x10000;
pub const WARNING_ISSUED: u32 = 0x20000;

/// A field of a structure or union (`TypeField`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Field {
    pub ident: i32,
    pub offset: i32,
    pub name: String,
    pub ty: TypeId,
}

/// A function's types (`PrototypePieces`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProtoPieces {
    /// Index of the calling convention in the architecture.
    pub model: Option<usize>,
    pub name: String,
    pub outtype: Option<TypeId>,
    pub intypes: Vec<TypeId>,
    pub innames: Vec<String>,
    pub first_var_arg_slot: i32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Kind {
    Base,
    Void,
    Code(Option<Box<ProtoPieces>>),
    Pointer {
        to: TypeId,
        wordsize: u32,
    },
    PointerRel {
        to: TypeId,
        wordsize: u32,
        parent: TypeId,
        offset: i32,
    },
    Array {
        element: TypeId,
        count: i32,
    },
    Struct(Vec<Field>),
    Union(Vec<Field>),
    Enum(BTreeMap<u64, String>),
    Spacebase,
}

/// One data type (`Datatype` and its subclasses).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Datatype {
    pub name: String,
    pub display_name: String,
    pub size: i32,
    pub meta: Meta,
    pub flags: u32,
    pub alignment: i32,
    pub align_size: i32,
    /// The type this is a typedef of.
    pub typedef_of: Option<TypeId>,
    pub kind: Kind,
}

impl Datatype {
    pub fn is_char_print(&self) -> bool {
        self.flags & (CHARTYPE | UTF16 | UTF32 | OPAQUE_STRING) != 0
    }
    pub fn is_enum_type(&self) -> bool {
        self.flags & ENUMTYPE != 0
    }
}

/// Every data type of a program (`TypeFactory`).
#[derive(Clone, Debug)]
pub struct TypeFactory {
    pub types: Vec<Datatype>,
    by_name: BTreeMap<String, TypeId>,
    pub align_map: Vec<i32>,
    pub size_of_int: i32,
    pub size_of_long: i32,
    pub size_of_pointer: i32,
    pub size_of_char: i32,
    pub size_of_wchar: i32,
    pub enumsize: i32,
    pub enum_signed: bool,
    pub pointer_size: i32,
    pub pointer_wordsize: u32,
}

impl TypeFactory {
    /// The factory with Ghidra's default core types
    /// (`SleighArchitecture::buildCoreTypes`).
    pub fn new(pointer_size: i32, pointer_wordsize: u32) -> TypeFactory {
        let mut f = TypeFactory {
            types: Vec::new(),
            by_name: BTreeMap::new(),
            align_map: Vec::new(),
            size_of_int: 4,
            size_of_long: 4,
            size_of_pointer: pointer_size,
            size_of_char: 1,
            size_of_wchar: 2,
            // TypeFactory::setupSizes: the default size of the language.
            enumsize: pointer_size,
            enum_signed: false,
            pointer_size,
            pointer_wordsize,
        };
        f.set_default_alignment_map();
        f.add_core("void", 1, Meta::Void, false);
        f.add_core("bool", 1, Meta::Bool, false);
        for (n, s) in [("uint1", 1), ("uint2", 2), ("uint4", 4), ("uint8", 8)] {
            f.add_core(n, s, Meta::Uint, false);
        }
        for (n, s) in [("int1", 1), ("int2", 2), ("int4", 4), ("int8", 8)] {
            f.add_core(n, s, Meta::Int, false);
        }
        for (n, s) in [
            ("float4", 4),
            ("float8", 8),
            ("float10", 10),
            ("float16", 16),
        ] {
            f.add_core(n, s, Meta::Float, false);
        }
        for (n, s) in [
            ("xunknown1", 1),
            ("xunknown2", 2),
            ("xunknown4", 4),
            ("xunknown8", 8),
        ] {
            f.add_core(n, s, Meta::Unknown, false);
        }
        f.add_core("code", 1, Meta::Code, false);
        f.add_core("char", 1, Meta::Int, true);
        f.add_core("wchar2", 2, Meta::Int, true);
        f.add_core("wchar4", 4, Meta::Int, true);
        f
    }

    fn set_default_alignment_map(&mut self) {
        self.align_map = vec![0, 1, 2, 2, 4, 4, 4, 4, 8];
    }

    /// As `TypeFactory::decodeDataOrganization`.
    pub fn decode_data_organization(&mut self, el: &Element) {
        for sub in el.elements() {
            let v = || sub.attr("value").and_then(read_int).map(|x| x as i32);
            match sub.name.as_str() {
                "integer_size" => self.size_of_int = v().unwrap_or(self.size_of_int),
                "long_size" => self.size_of_long = v().unwrap_or(self.size_of_long),
                "pointer_size" => self.size_of_pointer = v().unwrap_or(self.size_of_pointer),
                "char_size" => self.size_of_char = v().unwrap_or(self.size_of_char),
                "wchar_size" => self.size_of_wchar = v().unwrap_or(self.size_of_wchar),
                "size_alignment_map" => {
                    let mut map: Vec<i32> = Vec::new();
                    for e in sub.all("entry") {
                        let sz = e.attr("size").and_then(read_int).unwrap_or(0) as usize;
                        let al = e.attr("alignment").and_then(read_int).unwrap_or(1) as i32;
                        if sz > 1 << 16 {
                            continue;
                        }
                        while map.len() <= sz {
                            map.push(-1);
                        }
                        map[sz] = al;
                    }
                    let mut cur = 1;
                    for a in map.iter_mut().skip(1) {
                        if *a == -1 {
                            *a = cur;
                        } else {
                            cur = *a;
                        }
                    }
                    if !map.is_empty() {
                        self.align_map = map;
                    }
                }
                _ => {}
            }
        }
        // Core types take their alignment from the map.
        for k in 0..self.types.len() {
            if matches!(
                self.types[k].kind,
                Kind::Base | Kind::Code(None) | Kind::Void
            ) {
                let s = self.types[k].size.max(1) as u32;
                let a = self.get_alignment(s);
                self.types[k].alignment = a;
                self.types[k].align_size = calc_align_size(self.types[k].size, a);
            }
        }
    }

    /// As `TypeFactory::getAlignment`.
    pub fn get_alignment(&self, size: u32) -> i32 {
        let m = &self.align_map;
        if size as usize >= m.len() {
            return *m.last().unwrap_or(&1);
        }
        m[size as usize].max(1)
    }

    pub fn get(&self, id: TypeId) -> &Datatype {
        &self.types[id as usize]
    }

    fn insert(&mut self, mut t: Datatype) -> TypeId {
        if t.display_name.is_empty() {
            t.display_name = t.name.clone();
        }
        let id = self.types.len() as TypeId;
        if !t.name.is_empty() {
            self.by_name.entry(t.name.clone()).or_insert(id);
        }
        self.types.push(t);
        id
    }

    fn find_same(&self, t: &Datatype) -> Option<TypeId> {
        self.types
            .iter()
            .position(|x| {
                x.name == t.name
                    && x.size == t.size
                    && x.meta == t.meta
                    && x.kind == t.kind
                    && x.typedef_of == t.typedef_of
            })
            .map(|k| k as TypeId)
    }

    fn primitive(&self, name: &str, size: i32, meta: Meta, flags: u32, kind: Kind) -> Datatype {
        let a = self.get_alignment(size.max(1) as u32);
        Datatype {
            name: name.to_string(),
            display_name: name.to_string(),
            size,
            meta,
            flags,
            alignment: a,
            align_size: calc_align_size(size, a),
            typedef_of: None,
            kind,
        }
    }

    fn add_core(&mut self, name: &str, size: i32, meta: Meta, chartp: bool) {
        let mut flags = CORETYPE;
        let kind = match meta {
            Meta::Void => Kind::Void,
            Meta::Code => Kind::Code(None),
            _ => Kind::Base,
        };
        if chartp {
            flags |= if size == 1 {
                CHARTYPE
            } else if size == 2 {
                UTF16
            } else {
                UTF32
            };
        }
        let t = self.primitive(name, size, meta, flags, kind);
        self.insert(t);
    }

    /// The type called `name` (`findByName`).
    pub fn find_by_name(&self, name: &str) -> Option<TypeId> {
        if let Some(&k) = self.by_name.get(name) {
            return Some(k);
        }
        // undefinedN is the unknown type of N bytes.
        if let Some(n) = name.strip_prefix("undefined") {
            if let Ok(sz) = n.parse::<i32>() {
                if (1..=8).contains(&sz) {
                    return self
                        .types
                        .iter()
                        .position(|t| t.meta == Meta::Unknown && t.size == sz && t.name == name)
                        .map(|k| k as TypeId);
                }
            }
        }
        None
    }

    /// As `TypeFactory::getBase(size, meta)`: the core type, or an
    /// `undefinedN` for unknown sizes.
    pub fn get_base(&mut self, size: i32, meta: Meta) -> TypeId {
        let name = match meta {
            Meta::Unknown => {
                if size == 1 {
                    "undefined1".to_string()
                } else {
                    format!("undefined{size}")
                }
            }
            _ => String::new(),
        };
        if meta != Meta::Unknown {
            if let Some(k) = self.types.iter().position(|t| {
                t.meta == meta
                    && t.size == size
                    && t.flags & CORETYPE != 0
                    && !t.is_char_print()
                    && t.typedef_of.is_none()
            }) {
                return k as TypeId;
            }
        }
        let t = self.primitive(&name, size, meta, 0, Kind::Base);
        if let Some(k) = self.find_same(&t) {
            return k;
        }
        self.insert(t)
    }

    pub fn void(&self) -> TypeId {
        self.find_by_name("void").unwrap_or(0)
    }

    /// As `TypeFactory::getTypePointer`.
    pub fn get_pointer(&mut self, size: i32, to: TypeId, wordsize: u32) -> TypeId {
        let mut t = self.primitive("", size, Meta::Ptr, 0, Kind::Pointer { to, wordsize });
        if matches!(self.get(to).kind, Kind::Array { .. }) {
            t.flags |= POINTER_TO_ARRAY;
        }
        if let Some(k) = self.find_same(&t) {
            return k;
        }
        self.insert(t)
    }

    /// As `TypeFactory::getTypePointerRel`.
    pub fn get_pointer_rel(
        &mut self,
        size: i32,
        parent: TypeId,
        to: TypeId,
        wordsize: u32,
        offset: i32,
        name: &str,
    ) -> TypeId {
        let mut t = self.primitive(
            name,
            size,
            Meta::PtrRel,
            IS_PTRREL,
            Kind::PointerRel {
                to,
                wordsize,
                parent,
                offset,
            },
        );
        t.display_name = name.to_string();
        if let Some(k) = self.find_same(&t) {
            return k;
        }
        self.insert(t)
    }

    /// As `TypeFactory::getTypeArray`.
    pub fn get_array(&mut self, count: i32, element: TypeId) -> TypeId {
        let e = self.get(element);
        let size = e.align_size.max(e.size) * count;
        let a = e.alignment;
        let mut t = self.primitive("", size, Meta::Array, 0, Kind::Array { element, count });
        t.alignment = a;
        t.align_size = calc_align_size(size, a.max(1));
        if let Some(k) = self.find_same(&t) {
            return k;
        }
        self.insert(t)
    }

    /// As `TypeFactory::getTypeStruct`: a named stub to fill in.
    pub fn get_struct(&mut self, name: &str) -> TypeId {
        if !name.is_empty() {
            if let Some(k) = self.find_by_name(name) {
                if self.get(k).meta == Meta::Struct {
                    return k;
                }
            }
        }
        let mut t = self.primitive(
            name,
            0,
            Meta::Struct,
            TYPE_INCOMPLETE,
            Kind::Struct(Vec::new()),
        );
        t.alignment = 1;
        self.insert(t)
    }

    pub fn get_union(&mut self, name: &str) -> TypeId {
        if !name.is_empty() {
            if let Some(k) = self.find_by_name(name) {
                if self.get(k).meta == Meta::Union {
                    return k;
                }
            }
        }
        let mut t = self.primitive(
            name,
            0,
            Meta::Union,
            TYPE_INCOMPLETE,
            Kind::Union(Vec::new()),
        );
        t.alignment = 1;
        self.insert(t)
    }

    /// As `TypeStruct::assignFieldOffsets` then `setFields`.
    pub fn set_struct_fields(&mut self, id: TypeId, mut fields: Vec<Field>) -> Result<(), String> {
        let mut offset = 0;
        let mut new_align = 1;
        for f in fields.iter_mut() {
            let ft = self.get(f.ty);
            if ft.meta == Meta::Void {
                return Err("Illegal field data-type: void".into());
            }
            if f.offset != -1 {
                continue;
            }
            let cursize = ft.align_size;
            let mut align = ft.alignment;
            if align > new_align {
                new_align = align;
            }
            align -= 1;
            if align > 0 && offset & align != 0 {
                offset = offset - (offset & align) + (align + 1);
            }
            f.offset = offset;
            f.ident = offset;
            offset += cursize;
        }
        let t = &mut self.types[id as usize];
        t.size = calc_align_size(offset, new_align);
        t.alignment = new_align;
        t.align_size = t.size;
        t.flags &= !TYPE_INCOMPLETE;
        t.kind = Kind::Struct(fields);
        Ok(())
    }

    /// As `TypeUnion::assignFieldOffsets` then `setFields`.
    pub fn set_union_fields(&mut self, id: TypeId, fields: Vec<Field>) -> Result<(), String> {
        let mut size = 0;
        let mut new_align = 1;
        for f in &fields {
            let ft = self.get(f.ty);
            if ft.meta == Meta::Void {
                return Err("Illegal field data-type: void".into());
            }
            size = size.max(ft.align_size);
            new_align = new_align.max(ft.alignment);
        }
        let t = &mut self.types[id as usize];
        t.size = calc_align_size(size, new_align);
        t.alignment = new_align;
        t.align_size = t.size;
        t.flags &= !TYPE_INCOMPLETE;
        t.kind = Kind::Union(fields);
        Ok(())
    }

    /// As `TypeFactory::getTypeEnum` with `TypeEnum::assignValues`:
    /// explicit values first, then each other name the next free value
    /// above the largest explicit one.
    pub fn new_enum(
        &mut self,
        name: &str,
        members: &[(String, Option<u64>)],
    ) -> Result<TypeId, String> {
        let mut map = BTreeMap::new();
        let mask = if self.enumsize >= 8 {
            u64::MAX
        } else {
            (1u64 << (8 * self.enumsize)) - 1
        };
        let mut maxval: u64 = 0;
        for (n, v) in members {
            if let Some(v) = v {
                if *v > maxval {
                    maxval = *v;
                }
                let val = v & mask;
                if map.contains_key(&val) {
                    return Err(format!("Enum \"{name}\": \"{n}\" is a duplicate value"));
                }
                map.insert(val, n.clone());
            }
        }
        for (n, v) in members {
            if v.is_none() {
                let mut val;
                let mut guard = 0u32;
                loop {
                    maxval = maxval.wrapping_add(1);
                    val = maxval & mask;
                    guard += 1;
                    if !map.contains_key(&val) || guard > 1 << 20 {
                        break;
                    }
                }
                map.insert(val, n.clone());
            }
        }
        let meta = if self.enum_signed {
            Meta::EnumInt
        } else {
            Meta::EnumUint
        };
        let t = self.primitive(name, self.enumsize, meta, ENUMTYPE, Kind::Enum(map));
        Ok(self.insert(t))
    }

    /// As `TypeFactory::getTypedef`.
    pub fn get_typedef(&mut self, of: TypeId, name: &str) -> TypeId {
        if let Some(k) = self.find_by_name(name) {
            return k;
        }
        let mut t = self.get(of).clone();
        t.name = name.to_string();
        t.display_name = name.to_string();
        t.flags &= !CORETYPE;
        t.typedef_of = Some(of);
        self.insert(t)
    }

    /// Name a structure (`TypeFactory::setName`).
    pub fn set_name(&mut self, id: TypeId, name: &str) {
        self.by_name.remove(&self.types[id as usize].name);
        self.types[id as usize].name = name.to_string();
        self.types[id as usize].display_name = name.to_string();
        self.by_name.insert(name.to_string(), id);
    }

    /// As `TypeFactory::getTypeCode(PrototypePieces)`: a function type.
    pub fn get_code(&mut self, proto: ProtoPieces) -> TypeId {
        let t = self.primitive("", 1, Meta::Code, 0, Kind::Code(Some(Box::new(proto))));
        if let Some(k) = self.find_same(&t) {
            return k;
        }
        self.insert(t)
    }
}

impl TypeFactory {
    /// As `Datatype::getSubType`: the component at `off`, and the offset
    /// left within it.
    pub fn get_sub_type(&self, id: TypeId, off: i64) -> Option<(TypeId, i64)> {
        match &self.get(id).kind {
            Kind::Struct(fields) => {
                let f = fields.iter().rev().find(|f| {
                    f.offset as i64 <= off && off < f.offset as i64 + self.get(f.ty).size as i64
                })?;
                Some((f.ty, off - f.offset as i64))
            }
            Kind::Array { element, .. } => {
                let es = self.get(*element).align_size.max(1) as i64;
                Some((*element, off % es))
            }
            _ => None,
        }
    }

    /// As `TypePointerRel::getPtrToFromParent`.
    pub fn ptr_to_from_parent(&mut self, base: TypeId, off: i32) -> TypeId {
        if off > 0 {
            let mut cur = off as i64;
            let mut b = Some(base);
            loop {
                match b.and_then(|t| self.get_sub_type(t, cur)) {
                    Some((t, rest)) => {
                        b = Some(t);
                        cur = rest;
                        if cur == 0 {
                            break;
                        }
                    }
                    None => {
                        b = None;
                        break;
                    }
                }
            }
            match b {
                Some(t) => t,
                None => self.get_base(1, Meta::Unknown),
            }
        } else {
            self.get_base(1, Meta::Unknown)
        }
    }
}

/// As `Datatype::calcAlignSize`.
pub fn calc_align_size(sz: i32, align: i32) -> i32 {
    if align <= 0 {
        return sz;
    }
    let m = sz % align;
    if m != 0 {
        sz + (align - m)
    } else {
        sz
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn structures_lay_out_as_ghidras() {
        let mut f = TypeFactory::new(8, 1);
        let i8_ = f.find_by_name("int8").unwrap();
        let f8 = f.find_by_name("float8").unwrap();
        let c = f.find_by_name("char").unwrap();
        let s = f.get_struct("InnerStruct");
        let fl = |n: &str, ty| Field {
            ident: 0,
            offset: -1,
            name: n.into(),
            ty,
        };
        f.set_struct_fields(s, vec![fl("a", i8_), fl("b", f8), fl("c", c)])
            .unwrap();
        let t = f.get(s);
        assert_eq!(t.size, 24);
        let Kind::Struct(fs) = &t.kind else { panic!() };
        assert_eq!(
            fs.iter().map(|x| x.offset).collect::<Vec<_>>(),
            vec![0, 8, 16]
        );
        let a = f.get_array(3, c);
        assert_eq!(f.get(a).size, 3);
    }
}
