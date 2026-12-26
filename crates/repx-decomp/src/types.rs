// Ported from Ghidra 12.0.3's type.hh and type.cc (Apache-2.0); see
// third_party/ghidra/NOTICE.
//! Data types and the factory that owns them (`TypeFactory`): Ghidra's
//! core types, pointers (plain, relative and with an address space),
//! arrays, structures, unions, enums, the partial types that stand for a
//! piece of a structured one, typedefs, function types and the spacebase
//! types of address spaces. Types are ordered as Ghidra orders them
//! (`Datatype::compare`, `compareDependency`): the order decides which of
//! two types wins when the decompiler propagates them.
//!
//! The lookups that need a scope (a spacebase type's components) live with
//! the symbol database; union resolution lives with unionresolve.

use crate::address::{calc_mask, coveringmask, Address, SpaceId};
use crate::arch::read_int;
use repx_core::xml::Element;
use std::cmp::Ordering;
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

/// Ghidra's `sub_metatype`, with its numbers: the finer order of types.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug, Hash)]
pub enum SubMeta {
    PartialUnion = 0,
    Union = 1,
    Struct = 2,
    Array = 3,
    PtrStruct = 4,
    PtrRel = 5,
    Ptr = 6,
    PtrRelUnk = 7,
    Float = 8,
    Code = 9,
    Bool = 10,
    UintUnicode = 11,
    IntUnicode = 12,
    UintEnum = 13,
    UintPartialEnum = 14,
    IntEnum = 15,
    UintPlain = 16,
    IntPlain = 17,
    UintChar = 18,
    IntChar = 19,
    PartialStruct = 20,
    Unknown = 21,
    Spacebase = 22,
    Void = 23,
}

/// `Datatype::base2sub`.
pub fn base2sub(m: Meta) -> SubMeta {
    use SubMeta as S;
    match m {
        Meta::PartialUnion => S::PartialUnion,
        Meta::PartialStruct => S::PartialStruct,
        Meta::PartialEnum => S::UintPartialEnum,
        Meta::Union => S::Union,
        Meta::Struct => S::Struct,
        Meta::EnumInt => S::IntEnum,
        Meta::EnumUint => S::UintEnum,
        Meta::Array => S::Array,
        Meta::PtrRel => S::PtrRel,
        Meta::Ptr => S::Ptr,
        Meta::Float => S::Float,
        Meta::Code => S::Code,
        Meta::Bool => S::Bool,
        Meta::Uint => S::UintPlain,
        Meta::Int => S::IntPlain,
        Meta::Unknown => S::Unknown,
        Meta::Spacebase => S::Spacebase,
        Meta::Void => S::Void,
    }
}

/// As `metatype2string`.
pub fn metatype2string(m: Meta) -> &'static str {
    match m {
        Meta::Void => "void",
        Meta::Ptr => "ptr",
        Meta::PtrRel => "ptrrel",
        Meta::Array => "array",
        Meta::PartialEnum => "partenum",
        Meta::PartialStruct => "partstruct",
        Meta::PartialUnion => "partunion",
        Meta::EnumInt => "enum_int",
        Meta::EnumUint => "enum_uint",
        Meta::Struct => "struct",
        Meta::Union => "union",
        Meta::Spacebase => "spacebase",
        Meta::Unknown => "unknown",
        Meta::Uint => "uint",
        Meta::Int => "int",
        Meta::Bool => "bool",
        Meta::Code => "code",
        Meta::Float => "float",
    }
}

/// As `string2metatype`.
pub fn string2metatype(s: &str) -> Option<Meta> {
    Some(match s {
        "void" => Meta::Void,
        "ptr" => Meta::Ptr,
        "ptrrel" => Meta::PtrRel,
        "array" => Meta::Array,
        "partenum" => Meta::PartialEnum,
        "partstruct" => Meta::PartialStruct,
        "partunion" => Meta::PartialUnion,
        "enum_int" => Meta::EnumInt,
        "enum_uint" => Meta::EnumUint,
        "struct" => Meta::Struct,
        "union" => Meta::Union,
        "spacebase" => Meta::Spacebase,
        "unknown" => Meta::Unknown,
        "uint" => Meta::Uint,
        "int" => Meta::Int,
        "bool" => Meta::Bool,
        "code" => Meta::Code,
        "float" => Meta::Float,
        _ => return None,
    })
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

/// What a function data-type knows of its prototype (TypeCode's
/// `FuncProto`, built from `PrototypePieces` with every parameter locked).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CodeProto {
    pub pieces: ProtoPieces,
    /// The model's name ("" without one).
    pub model_name: String,
    /// `FuncProto::getComparableFlags`.
    pub comparable_flags: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Kind {
    Base,
    Char,
    Unicode,
    Void,
    Code(Option<Box<CodeProto>>),
    Pointer {
        ptrto: TypeId,
        space: Option<SpaceId>,
        truncate: Option<TypeId>,
        wordsize: u32,
    },
    PointerRel {
        ptrto: TypeId,
        space: Option<SpaceId>,
        truncate: Option<TypeId>,
        wordsize: u32,
        stripped: Option<TypeId>,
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
    PartialEnum {
        stripped: TypeId,
        parent: TypeId,
        offset: i32,
    },
    PartialStruct {
        stripped: TypeId,
        container: TypeId,
        offset: i32,
    },
    PartialUnion {
        stripped: TypeId,
        container: TypeId,
        offset: i32,
    },
    Spacebase {
        space: SpaceId,
        localframe: Address,
    },
}

/// One data type (`Datatype` and its subclasses).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Datatype {
    pub id: u64,
    pub size: i32,
    pub flags: u32,
    pub name: String,
    pub display_name: String,
    pub meta: Meta,
    pub submeta: SubMeta,
    /// The type this is a typedef of (`typedefImm`).
    pub typedef_of: Option<TypeId>,
    pub alignment: i32,
    pub align_size: i32,
    pub kind: Kind,
}

impl Datatype {
    fn new(size: i32, align: i32, meta: Meta, kind: Kind) -> Datatype {
        Datatype {
            id: 0,
            size,
            flags: 0,
            name: String::new(),
            display_name: String::new(),
            meta,
            submeta: base2sub(meta),
            typedef_of: None,
            alignment: align,
            align_size: size,
            kind,
        }
    }
    pub fn is_core_type(&self) -> bool {
        self.flags & CORETYPE != 0
    }
    pub fn is_char_print(&self) -> bool {
        self.flags & (CHARTYPE | UTF16 | UTF32 | OPAQUE_STRING) != 0
    }
    pub fn is_enum_type(&self) -> bool {
        self.flags & ENUMTYPE != 0
    }
    pub fn is_ascii(&self) -> bool {
        self.flags & CHARTYPE != 0
    }
    pub fn is_utf16(&self) -> bool {
        self.flags & UTF16 != 0
    }
    pub fn is_utf32(&self) -> bool {
        self.flags & UTF32 != 0
    }
    pub fn is_variable_length(&self) -> bool {
        self.flags & VARIABLE_LENGTH != 0
    }
    pub fn is_opaque_string(&self) -> bool {
        self.flags & OPAQUE_STRING != 0
    }
    pub fn is_pointer_to_array(&self) -> bool {
        self.flags & POINTER_TO_ARRAY != 0
    }
    pub fn is_pointer_rel(&self) -> bool {
        self.flags & IS_PTRREL != 0
    }
    pub fn is_formal_pointer_rel(&self) -> bool {
        self.flags & (IS_PTRREL | HAS_STRIPPED) == IS_PTRREL
    }
    pub fn has_stripped(&self) -> bool {
        self.flags & HAS_STRIPPED != 0
    }
    pub fn is_incomplete(&self) -> bool {
        self.flags & TYPE_INCOMPLETE != 0
    }
    pub fn needs_resolution(&self) -> bool {
        self.flags & NEEDS_RESOLUTION != 0
    }
    pub fn has_warning(&self) -> bool {
        self.flags & WARNING_ISSUED != 0
    }
    pub fn inheritable(&self) -> u32 {
        self.flags & CORETYPE
    }
    pub fn display_format(&self) -> u32 {
        (self.flags & FORCE_FORMAT) >> 12
    }
    pub fn set_display_format(&mut self, format: u32) {
        self.flags &= !FORCE_FORMAT;
        self.flags |= format << 12;
    }
    /// `isPieceStructured`.
    pub fn is_piece_structured(&self) -> bool {
        self.meta <= Meta::Array
    }
    /// `getUnsizedId`.
    pub fn unsized_id(&self) -> u64 {
        if self.is_variable_length() {
            hash_size(self.id, self.size)
        } else {
            self.id
        }
    }
    /// The pointed-to type of a pointer.
    pub fn ptr_to(&self) -> Option<TypeId> {
        match &self.kind {
            Kind::Pointer { ptrto, .. } | Kind::PointerRel { ptrto, .. } => Some(*ptrto),
            _ => None,
        }
    }
    pub fn ptr_wordsize(&self) -> u32 {
        match &self.kind {
            Kind::Pointer { wordsize, .. } | Kind::PointerRel { wordsize, .. } => *wordsize,
            _ => 1,
        }
    }
    pub fn ptr_space(&self) -> Option<SpaceId> {
        match &self.kind {
            Kind::Pointer { space, .. } | Kind::PointerRel { space, .. } => *space,
            _ => None,
        }
    }
    /// The element type of an array.
    pub fn array_base(&self) -> Option<TypeId> {
        match &self.kind {
            Kind::Array { element, .. } => Some(*element),
            _ => None,
        }
    }
    pub fn fields(&self) -> &[Field] {
        match &self.kind {
            Kind::Struct(f) | Kind::Union(f) => f,
            _ => &[],
        }
    }
    /// `getStripped`.
    pub fn stripped(&self) -> Option<TypeId> {
        match &self.kind {
            Kind::PartialEnum { stripped, .. }
            | Kind::PartialStruct { stripped, .. }
            | Kind::PartialUnion { stripped, .. } => Some(*stripped),
            Kind::PointerRel { stripped, .. } => *stripped,
            _ => None,
        }
    }
    /// `getTypedef`.
    pub fn typedef(&self) -> Option<TypeId> {
        self.typedef_of
    }
}

/// As `Datatype::hashName`.
pub fn hash_name(nm: &str) -> u64 {
    let mut res: u64 = 123;
    for b in nm.bytes() {
        res = res.rotate_left(8);
        res = res.wrapping_add(b as i8 as i64 as u64);
        if res & 1 == 0 {
            res ^= 0xfeabfeab;
        }
    }
    res | 0xC000000000000000
}

/// As `Datatype::hashSize`.
pub fn hash_size(id: u64, size: i32) -> u64 {
    let size_hash = (size as i64 as u64).wrapping_mul(0x98251033aecbabaf);
    id ^ size_hash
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

/// As `Datatype::encodeIntegerFormat`.
pub fn encode_integer_format(val: &str) -> Option<u32> {
    Some(match val {
        "hex" => 1,
        "dec" => 2,
        "oct" => 3,
        "bin" => 4,
        "char" => 5,
        _ => return None,
    })
}

fn ord(o: Ordering) -> i32 {
    match o {
        Ordering::Less => -1,
        Ordering::Equal => 0,
        Ordering::Greater => 1,
    }
}

/// The values a spacebase type and pointer truncation need from the
/// architecture.
#[derive(Clone, Debug, Default)]
pub struct TypeConfig {
    /// The stack pointer's size, if there is a stack.
    pub stack_pointer_size: Option<i32>,
    /// The default data space's address size and endianness.
    pub data_addr_size: i32,
    pub data_wordsize: u32,
    pub data_big_endian: bool,
    /// The default prototype model (`defaultfp`): index and name.
    pub default_model: Option<(usize, String)>,
    /// `Architecture::getDefaultSize`.
    pub default_size: i32,
    /// `Architecture::max_basetype_size`.
    pub max_basetype_size: i32,
}

/// Every data type of a program (`TypeFactory`).
#[derive(Clone, Debug)]
pub struct TypeFactory {
    pub types: Vec<Datatype>,
    /// Named types by (name, id) (`nametree`).
    nametree: BTreeMap<(String, u64), TypeId>,
    /// Types removed from the trees (`destroyType`).
    dead: Vec<bool>,
    pub align_map: Vec<i32>,
    pub size_of_int: i32,
    pub size_of_long: i32,
    pub size_of_pointer: i32,
    pub size_of_alt_pointer: i32,
    pub size_of_char: i32,
    pub size_of_wchar: i32,
    pub enumsize: i32,
    pub enumtype: Meta,
    typecache: [[Option<TypeId>; 8]; 9],
    typecache10: Option<TypeId>,
    typecache16: Option<TypeId>,
    type_nochar: Option<TypeId>,
    charcache: [Option<TypeId>; 5],
    pub config: TypeConfig,
    /// Typedefs of types not yet complete (`incompleteTypedef`).
    incomplete_typedef: Vec<TypeId>,
    pub warnings: Vec<(TypeId, String)>,
}

impl TypeFactory {
    /// An empty factory (`TypeFactory::TypeFactory`).
    pub fn empty(config: TypeConfig) -> TypeFactory {
        TypeFactory {
            types: Vec::new(),
            nametree: BTreeMap::new(),
            dead: Vec::new(),
            align_map: Vec::new(),
            size_of_int: 0,
            size_of_long: 0,
            size_of_pointer: 0,
            size_of_alt_pointer: 0,
            size_of_char: 0,
            size_of_wchar: 0,
            enumsize: 0,
            enumtype: Meta::EnumUint,
            typecache: [[None; 8]; 9],
            typecache10: None,
            typecache16: None,
            type_nochar: None,
            charcache: [None; 5],
            config,
            incomplete_typedef: Vec::new(),
            warnings: Vec::new(),
        }
    }

    /// A factory with Ghidra's default core types, for a program whose
    /// pointers are `pointer_size` bytes (tests and tools).
    pub fn new(pointer_size: i32, _pointer_wordsize: u32) -> TypeFactory {
        let mut f = TypeFactory::empty(TypeConfig {
            stack_pointer_size: Some(pointer_size),
            data_addr_size: pointer_size,
            data_wordsize: 1,
            data_big_endian: false,
            default_model: None,
            default_size: pointer_size,
            max_basetype_size: 10,
        });
        f.setup_sizes();
        f.build_core_types();
        f
    }

    /// As `TypeFactory::setupSizes`.
    pub fn setup_sizes(&mut self) {
        if self.size_of_int == 0 {
            self.size_of_int = 1;
            if let Some(sz) = self.config.stack_pointer_size {
                self.size_of_int = sz.min(4);
            }
        }
        if self.size_of_long == 0 {
            self.size_of_long = if self.size_of_int == 4 {
                8
            } else {
                self.size_of_int
            };
        }
        if self.size_of_char == 0 {
            self.size_of_char = 1;
        }
        if self.size_of_wchar == 0 {
            self.size_of_wchar = 2;
        }
        if self.size_of_pointer == 0 {
            self.size_of_pointer = self.config.data_addr_size;
        }
        if self.align_map.is_empty() {
            self.set_default_alignment_map();
        }
        if self.enumsize == 0 {
            self.enumsize = self.config.default_size;
            self.enumtype = Meta::EnumUint;
        }
    }

    /// `SleighArchitecture::buildCoreTypes` without a `<coretypes>` tag.
    pub fn build_core_types(&mut self) {
        self.set_core_type("void", 1, Meta::Void, false);
        self.set_core_type("bool", 1, Meta::Bool, false);
        self.set_core_type("uint1", 1, Meta::Uint, false);
        self.set_core_type("uint2", 2, Meta::Uint, false);
        self.set_core_type("uint4", 4, Meta::Uint, false);
        self.set_core_type("uint8", 8, Meta::Uint, false);
        self.set_core_type("int1", 1, Meta::Int, false);
        self.set_core_type("int2", 2, Meta::Int, false);
        self.set_core_type("int4", 4, Meta::Int, false);
        self.set_core_type("int8", 8, Meta::Int, false);
        self.set_core_type("float4", 4, Meta::Float, false);
        self.set_core_type("float8", 8, Meta::Float, false);
        self.set_core_type("float10", 10, Meta::Float, false);
        self.set_core_type("float16", 16, Meta::Float, false);
        self.set_core_type("xunknown1", 1, Meta::Unknown, false);
        self.set_core_type("xunknown2", 2, Meta::Unknown, false);
        self.set_core_type("xunknown4", 4, Meta::Unknown, false);
        self.set_core_type("xunknown8", 8, Meta::Unknown, false);
        self.set_core_type("code", 1, Meta::Code, false);
        self.set_core_type("char", 1, Meta::Int, true);
        self.set_core_type("wchar2", 2, Meta::Int, true);
        self.set_core_type("wchar4", 4, Meta::Int, true);
        self.cache_core_types();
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
                    self.align_map = map;
                }
                _ => {}
            }
        }
    }

    /// As `TypeFactory::getAlignment`.
    pub fn get_alignment(&self, size: u32) -> i32 {
        let m = &self.align_map;
        if m.is_empty() {
            return 1;
        }
        if size as usize >= m.len() {
            return m[m.len() - 1];
        }
        m[size as usize]
    }

    /// As `TypeFactory::getPrimitiveAlignSize`.
    pub fn get_primitive_align_size(&self, size: u32) -> i32 {
        let align = self.get_alignment(size).max(1);
        let m = size % align as u32;
        if m != 0 {
            (size + (align as u32 - m)) as i32
        } else {
            size as i32
        }
    }

    pub fn get(&self, id: TypeId) -> &Datatype {
        &self.types[id as usize]
    }
    pub fn size(&self, id: TypeId) -> i32 {
        self.get(id).size
    }
    pub fn meta(&self, id: TypeId) -> Meta {
        self.get(id).meta
    }

    // --- Ordering ---

    /// As `Datatype::compare` (and each subclass's).
    pub fn compare(&self, a: TypeId, b: TypeId, level: i32) -> i32 {
        let (ta, tb) = (self.get(a), self.get(b));
        let base = || -> i32 {
            if ta.submeta != tb.submeta {
                return if ta.submeta < tb.submeta { -1 } else { 1 };
            }
            if ta.size != tb.size {
                return tb.size - ta.size;
            }
            0
        };
        let by_id = || -> i32 {
            if ta.id == tb.id {
                0
            } else if ta.id < tb.id {
                -1
            } else {
                1
            }
        };
        match &ta.kind {
            Kind::Enum(_) | Kind::Spacebase { .. } => self.compare_dependency(a, b),
            Kind::Pointer { .. } | Kind::PointerRel { .. } => {
                let res = base();
                if res != 0 {
                    return res;
                }
                let (wa, wb) = (ta.ptr_wordsize(), tb.ptr_wordsize());
                if wa != wb {
                    return if wa < wb { -1 } else { 1 };
                }
                let (sa, sb) = (ta.ptr_space(), tb.ptr_space());
                if sa != sb {
                    match (sa, sb) {
                        (None, _) => return 1,
                        (_, None) => return -1,
                        (Some(x), Some(y)) => return if x < y { -1 } else { 1 },
                    }
                }
                let res = if level - 1 < 0 {
                    by_id()
                } else {
                    self.compare(ta.ptr_to().unwrap(), tb.ptr_to().unwrap_or(0), level - 1)
                };
                if res != 0 {
                    return res;
                }
                if let Kind::PointerRel { stripped, .. } = &ta.kind {
                    let ostripped = match &tb.kind {
                        Kind::PointerRel { stripped, .. } => *stripped,
                        _ => None,
                    };
                    match (stripped, ostripped) {
                        (None, Some(_)) => return -1,
                        (Some(_), None) => return 1,
                        _ => {}
                    }
                }
                0
            }
            Kind::Array { element, .. } => {
                let res = base();
                if res != 0 {
                    return res;
                }
                if level - 1 < 0 {
                    return by_id();
                }
                let oe = tb.array_base().unwrap_or(*element);
                self.compare(*element, oe, level - 1)
            }
            Kind::Struct(f1) | Kind::Union(f1) => {
                let res = base();
                if res != 0 {
                    return res;
                }
                let is_struct = matches!(ta.kind, Kind::Struct(_));
                let f2 = tb.fields();
                if f1.len() != f2.len() {
                    return f2.len() as i32 - f1.len() as i32;
                }
                for (x, y) in f1.iter().zip(f2.iter()) {
                    if is_struct && x.offset != y.offset {
                        return if x.offset < y.offset { -1 } else { 1 };
                    }
                    if x.name != y.name {
                        return if x.name < y.name { -1 } else { 1 };
                    }
                    let (mx, my) = (self.meta(x.ty), self.meta(y.ty));
                    if mx != my {
                        return if mx < my { -1 } else { 1 };
                    }
                }
                if level - 1 < 0 {
                    return by_id();
                }
                for (x, y) in f1.iter().zip(f2.iter()) {
                    if x.ty != y.ty {
                        let c = self.compare(x.ty, y.ty, level - 1);
                        if c != 0 {
                            return c;
                        }
                    }
                }
                0
            }
            Kind::PartialEnum { parent, offset, .. }
            | Kind::PartialStruct {
                container: parent,
                offset,
                ..
            }
            | Kind::PartialUnion {
                container: parent,
                offset,
                ..
            } => {
                let res = base();
                if res != 0 {
                    return res;
                }
                let (op, ooff) = match &tb.kind {
                    Kind::PartialEnum { parent, offset, .. }
                    | Kind::PartialStruct {
                        container: parent,
                        offset,
                        ..
                    }
                    | Kind::PartialUnion {
                        container: parent,
                        offset,
                        ..
                    } => (*parent, *offset),
                    _ => (*parent, *offset),
                };
                if *offset != ooff {
                    return if *offset < ooff { -1 } else { 1 };
                }
                if level - 1 < 0 {
                    return by_id();
                }
                self.compare(*parent, op, level - 1)
            }
            Kind::Code(p1) => {
                let res = base();
                if res != 0 {
                    return res;
                }
                let p2 = match &tb.kind {
                    Kind::Code(p) => p,
                    _ => return 0,
                };
                let res = code_compare_basic(p1, p2);
                if res != 2 {
                    return res;
                }
                if level - 1 < 0 {
                    return by_id();
                }
                let (p1, p2) = (p1.as_ref().unwrap(), p2.as_ref().unwrap());
                for (x, y) in p1.pieces.intypes.iter().zip(p2.pieces.intypes.iter()) {
                    let c = self.compare(*x, *y, level - 1);
                    if c != 0 {
                        return c;
                    }
                }
                match (p1.pieces.outtype, p2.pieces.outtype) {
                    (None, None) => 0,
                    (None, Some(_)) => 1,
                    (Some(_), None) => -1,
                    (Some(x), Some(y)) => self.compare(x, y, level - 1),
                }
            }
            _ => base(),
        }
    }

    /// As `Datatype::compareDependency` (and each subclass's): the order
    /// of the factory's tree. Where Ghidra compares pointers to the
    /// component types, the port compares their ids.
    pub fn compare_dependency(&self, a: TypeId, b: TypeId) -> i32 {
        cmp_dep(self.get(a), self.get(b))
    }

    /// As `Datatype::typeOrder`.
    pub fn type_order(&self, a: TypeId, b: TypeId) -> i32 {
        if a == b {
            return 0;
        }
        self.compare(a, b, 10)
    }

    /// As `Datatype::typeOrderBool`.
    pub fn type_order_bool(&self, a: TypeId, b: TypeId) -> i32 {
        if a == b {
            return 0;
        }
        if self.meta(a) == Meta::Bool {
            return 1;
        }
        if self.meta(b) == Meta::Bool {
            return -1;
        }
        self.compare(a, b, 10)
    }

    /// The tree order (`DatatypeCompare`): dependency order, then id.
    fn tree_cmp(&self, a: TypeId, b: TypeId) -> Ordering {
        let r = self.compare_dependency(a, b);
        if r != 0 {
            return r.cmp(&0);
        }
        self.get(a).id.cmp(&self.get(b).id)
    }

    // --- The trees ---

    /// As `findByIdLocal`.
    fn find_by_id_local(&self, n: &str, id: u64) -> Option<TypeId> {
        if id != 0 {
            return self.nametree.get(&(n.to_string(), id)).copied();
        }
        let (k, v) = self.nametree.range((n.to_string(), 0)..).next()?;
        if k.0 != n {
            return None;
        }
        Some(*v)
    }

    /// As `TypeFactory::findById`.
    pub fn find_by_id(&self, n: &str, id: u64, sz: i32) -> Option<TypeId> {
        let id = if sz > 0 { hash_size(id, sz) } else { id };
        self.find_by_id_local(n, id)
    }

    /// The type called `name` (`findByName`).
    pub fn find_by_name(&self, name: &str) -> Option<TypeId> {
        self.find_by_id(name, 0, 0)
    }

    /// As `findNoName`: an existing type the tree considers equal.
    fn find_no_name(&self, ct: &Datatype) -> Option<TypeId> {
        // Insert temporarily to compare with the tree's order.
        for (k, t) in self.types.iter().enumerate() {
            if self.dead[k] || t.id != ct.id {
                continue;
            }
            if self.compare_dependency_with(t, ct) == 0 {
                return Some(k as TypeId);
            }
        }
        None
    }

    /// `compareDependency` between a stored type and a candidate.
    fn compare_dependency_with(&self, t: &Datatype, ct: &Datatype) -> i32 {
        cmp_dep(t, ct)
    }

    fn insert(&mut self, t: Datatype) -> TypeId {
        let id = self.types.len() as TypeId;
        if t.id != 0 {
            self.nametree.insert((t.name.clone(), t.id), id);
        }
        self.types.push(t);
        self.dead.push(false);
        id
    }

    /// As `TypeFactory::findAdd`.
    fn find_add(&mut self, ct: Datatype) -> TypeId {
        if !ct.name.is_empty() {
            if let Some(res) = self.find_by_id_local(&ct.name, ct.id) {
                return res;
            }
        } else if let Some(res) = self.find_no_name(&ct) {
            return res;
        }
        let mut t = ct;
        if t.alignment < 0 {
            t.align_size = self.get_primitive_align_size(t.size.max(0) as u32);
            t.alignment = self.get_alignment(t.align_size.max(0) as u32);
        }
        self.insert(t)
    }

    /// As `TypeFactory::setName`.
    pub fn set_name(&mut self, id: TypeId, n: &str) -> TypeId {
        let old = (self.get(id).name.clone(), self.get(id).id);
        if old.1 != 0 {
            self.nametree.remove(&old);
        }
        let t = &mut self.types[id as usize];
        t.name = n.to_string();
        t.display_name = n.to_string();
        if t.id == 0 {
            t.id = hash_name(n);
        }
        let key = (t.name.clone(), t.id);
        self.nametree.insert(key, id);
        id
    }

    /// As `TypeFactory::setDisplayFormat`.
    pub fn set_display_format(&mut self, id: TypeId, format: u32) {
        self.types[id as usize].set_display_format(format);
    }

    // --- Core types ---

    /// As `TypeFactory::setCoreType`.
    pub fn set_core_type(&mut self, name: &str, size: i32, meta: Meta, chartp: bool) {
        let ct = if chartp {
            if size == 1 {
                self.get_type_char_named(name)
            } else {
                self.get_type_unicode(name, size, meta)
            }
        } else if meta == Meta::Code {
            self.get_type_code_named(name)
        } else if meta == Meta::Void {
            self.get_type_void()
        } else {
            self.get_base_named(size, meta, name)
        };
        self.types[ct as usize].flags |= CORETYPE;
    }

    /// As `TypeFactory::cacheCoreTypes`, visiting types in tree order.
    pub fn cache_core_types(&mut self) {
        let mut order: Vec<TypeId> = (0..self.types.len() as TypeId)
            .filter(|&k| !self.dead[k as usize])
            .collect();
        order.sort_by(|a, b| self.tree_cmp(*a, *b));
        for ct in order {
            let t = self.get(ct).clone();
            if !t.is_core_type() {
                continue;
            }
            if t.size > 8 {
                if t.meta == Meta::Float {
                    if t.size == 10 {
                        self.typecache10 = Some(ct);
                    } else if t.size == 16 {
                        self.typecache16 = Some(ct);
                    }
                }
                continue;
            }
            let s = t.size as usize;
            let slot = |m: Meta| (m as usize) - (Meta::Float as usize);
            let mut generic = false;
            match t.meta {
                Meta::Int | Meta::Uint => {
                    if t.meta == Meta::Int && t.size == 1 && !t.is_ascii() {
                        self.type_nochar = Some(ct);
                    }
                    if t.is_enum_type() {
                        continue;
                    }
                    if t.is_char_print() {
                        if t.size < 5 {
                            self.charcache[s] = Some(ct);
                        }
                        if t.is_ascii() {
                            self.typecache[s][slot(t.meta)] = Some(ct);
                        }
                        continue;
                    }
                    generic = true;
                }
                Meta::Void | Meta::Unknown | Meta::Bool | Meta::Code | Meta::Float => {
                    generic = true
                }
                _ => {}
            }
            if generic && self.typecache[s][slot(t.meta)].is_none() {
                self.typecache[s][slot(t.meta)] = Some(ct);
            }
        }
    }

    // --- Getting types ---

    /// As `TypeFactory::getTypeVoid`.
    pub fn get_type_void(&mut self) -> TypeId {
        if let Some(ct) = self.typecache[0][Meta::Void as usize - Meta::Float as usize] {
            return ct;
        }
        let mut tv = Datatype::new(0, 1, Meta::Void, Kind::Void);
        tv.name = "void".into();
        tv.display_name = "void".into();
        tv.flags |= CORETYPE;
        tv.id = hash_name("void");
        let ct = self.insert(tv);
        self.typecache[0][Meta::Void as usize - Meta::Float as usize] = Some(ct);
        ct
    }

    /// The void type, which every factory has.
    pub fn void(&mut self) -> TypeId {
        self.get_type_void()
    }

    fn get_type_char_named(&mut self, n: &str) -> TypeId {
        let mut tc = Datatype::new(1, -1, Meta::Int, Kind::Char);
        tc.name = n.into();
        tc.display_name = n.into();
        tc.flags |= CHARTYPE;
        tc.submeta = SubMeta::IntChar;
        tc.id = hash_name(n);
        self.find_add(tc)
    }

    fn get_type_unicode(&mut self, nm: &str, sz: i32, m: Meta) -> TypeId {
        let mut tu = Datatype::new(sz, -1, m, Kind::Unicode);
        tu.name = nm.into();
        tu.display_name = nm.into();
        if sz == 2 {
            tu.flags |= UTF16;
        } else if sz == 4 {
            tu.flags |= UTF32;
        } else if sz == 1 {
            tu.flags |= CHARTYPE;
        }
        tu.submeta = if m == Meta::Int {
            SubMeta::IntUnicode
        } else {
            SubMeta::UintUnicode
        };
        tu.id = hash_name(nm);
        self.find_add(tu)
    }

    /// As `TypeFactory::getBaseNoChar`.
    pub fn get_base_no_char(&mut self, s: i32, m: Meta) -> TypeId {
        if s == 1 && m == Meta::Int {
            if let Some(t) = self.type_nochar {
                return t;
            }
        }
        self.get_base(s, m)
    }

    /// As `TypeFactory::getBase(size, meta)`.
    pub fn get_base(&mut self, s: i32, m: Meta) -> TypeId {
        if (0..9).contains(&s) {
            if m >= Meta::Float {
                if let Some(ct) = self.typecache[s as usize][m as usize - Meta::Float as usize] {
                    return ct;
                }
            }
        } else if m == Meta::Float {
            let ct = match s {
                10 => self.typecache10,
                16 => self.typecache16,
                _ => None,
            };
            if let Some(ct) = ct {
                return ct;
            }
        }
        if s > self.config.max_basetype_size {
            let ct = self.typecache[1][Meta::Unknown as usize - Meta::Float as usize];
            let unk = match ct {
                Some(c) => c,
                None => {
                    let t = Datatype::new(1, -1, Meta::Unknown, Kind::Base);
                    self.find_add(t)
                }
            };
            return self.get_type_array(s, unk);
        }
        let t = Datatype::new(s, -1, m, Kind::Base);
        self.find_add(t)
    }

    /// As `TypeFactory::getBase(size, meta, name)`.
    pub fn get_base_named(&mut self, s: i32, m: Meta, n: &str) -> TypeId {
        let mut t = Datatype::new(s, -1, m, Kind::Base);
        t.name = n.into();
        t.display_name = n.into();
        t.id = hash_name(n);
        self.find_add(t)
    }

    /// As `TypeFactory::getTypeChar(size)`.
    pub fn get_type_char(&self, s: i32) -> Option<TypeId> {
        if (0..5).contains(&s) {
            return self.charcache[s as usize];
        }
        None
    }

    /// As `TypeFactory::getTypeCode()`.
    pub fn get_type_code(&mut self) -> TypeId {
        if let Some(ct) = self.typecache[1][Meta::Code as usize - Meta::Float as usize] {
            return ct;
        }
        let t = Datatype::new(1, 1, Meta::Code, Kind::Code(None));
        self.find_add(t)
    }

    fn get_type_code_named(&mut self, nm: &str) -> TypeId {
        if nm.is_empty() {
            return self.get_type_code();
        }
        let mut t = Datatype::new(1, 1, Meta::Code, Kind::Code(None));
        t.name = nm.into();
        t.display_name = nm.into();
        t.id = hash_name(nm);
        self.find_add(t)
    }

    /// As `TypeFactory::getTypeCode(PrototypePieces)`: a function type,
    /// its prototype locked (`TypeCode::setPrototype`).
    pub fn get_code(&mut self, pieces: ProtoPieces, model_name: &str) -> TypeId {
        let mut flags = 0;
        if pieces.first_var_arg_slot >= 0 {
            flags |= crate::fspec::fp::DOTDOTDOT;
        }
        let mut t = Datatype::new(
            1,
            1,
            Meta::Code,
            Kind::Code(Some(Box::new(CodeProto {
                pieces,
                model_name: model_name.to_string(),
                comparable_flags: flags,
            }))),
        );
        t.flags |= VARIABLE_LENGTH;
        self.find_add(t)
    }

    fn pointer(&self, s: i32, pt: TypeId, ws: u32) -> Datatype {
        let p = self.get(pt);
        let mut t = Datatype::new(
            s,
            -1,
            Meta::Ptr,
            Kind::Pointer {
                ptrto: pt,
                space: None,
                truncate: None,
                wordsize: ws,
            },
        );
        t.flags = p.inheritable();
        self.calc_submeta(&mut t);
        t
    }

    /// As `TypePointer::calcSubmeta`.
    fn calc_submeta(&self, t: &mut Datatype) {
        let Some(pt) = t.ptr_to() else { return };
        let p = self.get(pt);
        match p.meta {
            Meta::Struct => {
                t.submeta = if p.fields().len() > 1 || p.is_incomplete() {
                    SubMeta::PtrStruct
                } else {
                    SubMeta::Ptr
                };
            }
            Meta::Union => t.submeta = SubMeta::PtrStruct,
            Meta::Array => t.flags |= POINTER_TO_ARRAY,
            _ => {}
        }
        if p.needs_resolution() && p.meta != Meta::Ptr {
            t.flags |= NEEDS_RESOLUTION;
        }
    }

    fn strip(&self, pt: TypeId) -> TypeId {
        let p = self.get(pt);
        if p.has_stripped() {
            if let Some(s) = p.stripped() {
                return s;
            }
        }
        pt
    }

    /// As `TypeFactory::getTypePointer`.
    pub fn get_type_pointer(&mut self, s: i32, pt: TypeId, ws: u32) -> TypeId {
        let pt = self.strip(pt);
        let t = self.pointer(s, pt, ws);
        let res = self.find_add(t);
        self.calc_truncate(res);
        res
    }

    /// The old name, kept for the C parser.
    pub fn get_pointer(&mut self, s: i32, pt: TypeId, ws: u32) -> TypeId {
        self.get_type_pointer(s, pt, ws)
    }

    /// As `TypeFactory::getTypePointerStripArray`.
    pub fn get_type_pointer_strip_array(&mut self, s: i32, pt: TypeId, ws: u32) -> TypeId {
        let mut pt = self.strip(pt);
        if let Some(e) = self.get(pt).array_base() {
            pt = e;
        }
        let t = self.pointer(s, pt, ws);
        let res = self.find_add(t);
        self.calc_truncate(res);
        res
    }

    /// As `TypeFactory::getTypePointer(size, ptrto, wordsize, name)`.
    pub fn get_type_pointer_named(&mut self, s: i32, pt: TypeId, ws: u32, n: &str) -> TypeId {
        let pt = self.strip(pt);
        let mut t = self.pointer(s, pt, ws);
        t.name = n.into();
        t.display_name = n.into();
        t.id = hash_name(n);
        let res = self.find_add(t);
        self.calc_truncate(res);
        res
    }

    /// As `TypeFactory::getTypePointerWithSpace`.
    pub fn get_type_pointer_with_space(
        &mut self,
        pt: TypeId,
        spc: SpaceId,
        addr_size: i32,
        wordsize: u32,
        n: &str,
    ) -> TypeId {
        let p = self.get(pt);
        let mut t = Datatype::new(
            addr_size,
            -1,
            Meta::Ptr,
            Kind::Pointer {
                ptrto: pt,
                space: Some(spc),
                truncate: None,
                wordsize,
            },
        );
        t.flags = p.inheritable();
        self.calc_submeta(&mut t);
        t.name = n.into();
        t.display_name = n.into();
        t.id = hash_name(n);
        let res = self.find_add(t);
        self.calc_truncate(res);
        res
    }

    /// As `TypePointer::calcTruncate`.
    fn calc_truncate(&mut self, id: TypeId) {
        let t = self.get(id);
        let has_trunc = matches!(
            t.kind,
            Kind::Pointer {
                truncate: Some(_),
                ..
            } | Kind::PointerRel {
                truncate: Some(_),
                ..
            }
        );
        if has_trunc || t.size != self.size_of_alt_pointer {
            return;
        }
        let ps = self.size_of_pointer;
        let tr = self.resize_pointer(id, ps);
        let be = self.config.data_big_endian;
        let t = &mut self.types[id as usize];
        if let Kind::Pointer { truncate, .. } | Kind::PointerRel { truncate, .. } = &mut t.kind {
            *truncate = Some(tr);
        }
        if be {
            t.flags |= TRUNCATE_BIGENDIAN;
        }
    }

    /// As `TypeFactory::resizePointer`.
    pub fn resize_pointer(&mut self, ptr: TypeId, new_size: i32) -> TypeId {
        let pt = self.get(ptr).ptr_to().unwrap_or(0);
        let ws = self.get(ptr).ptr_wordsize();
        let pt = self.strip(pt);
        let t = self.pointer(new_size, pt, ws);
        self.find_add(t)
    }

    /// As `TypeFactory::getTypeArray`.
    pub fn get_type_array(&mut self, count: i32, element: TypeId) -> TypeId {
        let element = self.strip(element);
        let e = self.get(element);
        let mut t = Datatype::new(
            count.wrapping_mul(e.align_size),
            e.alignment,
            Meta::Array,
            Kind::Array { element, count },
        );
        if count == 1 {
            t.flags |= NEEDS_RESOLUTION;
        }
        self.find_add(t)
    }

    /// The old name, kept for the C parser.
    pub fn get_array(&mut self, count: i32, element: TypeId) -> TypeId {
        self.get_type_array(count, element)
    }

    /// As `TypeFactory::getTypeStruct`: a named structure, incomplete
    /// until its fields are set.
    pub fn get_type_struct(&mut self, n: &str) -> TypeId {
        let mut t = Datatype::new(0, -1, Meta::Struct, Kind::Struct(Vec::new()));
        t.flags |= TYPE_INCOMPLETE;
        t.name = n.into();
        t.display_name = n.into();
        t.id = hash_name(n);
        self.find_add(t)
    }

    pub fn get_struct(&mut self, n: &str) -> TypeId {
        self.get_type_struct(n)
    }

    /// As `TypeFactory::getTypeUnion`.
    pub fn get_type_union(&mut self, n: &str) -> TypeId {
        let mut t = Datatype::new(0, -1, Meta::Union, Kind::Union(Vec::new()));
        t.flags |= TYPE_INCOMPLETE | NEEDS_RESOLUTION;
        t.name = n.into();
        t.display_name = n.into();
        t.id = hash_name(n);
        self.find_add(t)
    }

    pub fn get_union(&mut self, n: &str) -> TypeId {
        self.get_type_union(n)
    }

    /// As `TypeFactory::getTypeEnum`.
    pub fn get_type_enum(&mut self, n: &str) -> TypeId {
        let meta = if self.enumtype == Meta::EnumInt {
            Meta::Int
        } else {
            Meta::Uint
        };
        let mut t = Datatype::new(
            self.enumsize,
            -1,
            self.enumtype,
            Kind::Enum(BTreeMap::new()),
        );
        t.meta = meta;
        t.flags |= ENUMTYPE;
        t.name = n.into();
        t.display_name = n.into();
        t.id = hash_name(n);
        self.find_add(t)
    }

    /// As `TypeFactory::getTypePartialStruct`.
    pub fn get_type_partial_struct(&mut self, contain: TypeId, off: i32, sz: i32) -> TypeId {
        let strip = self.get_base(sz, Meta::Unknown);
        let mut t = Datatype::new(
            sz,
            1,
            Meta::PartialStruct,
            Kind::PartialStruct {
                stripped: strip,
                container: contain,
                offset: off,
            },
        );
        t.flags |= HAS_STRIPPED;
        self.find_add(t)
    }

    /// As `TypeFactory::getTypePartialUnion`.
    pub fn get_type_partial_union(&mut self, contain: TypeId, off: i32, sz: i32) -> TypeId {
        let strip = self.get_base(sz, Meta::Unknown);
        let mut t = Datatype::new(
            sz,
            1,
            Meta::PartialUnion,
            Kind::PartialUnion {
                stripped: strip,
                container: contain,
                offset: off,
            },
        );
        t.flags |= NEEDS_RESOLUTION | HAS_STRIPPED;
        self.find_add(t)
    }

    /// As `TypeFactory::getTypePartialEnum`.
    pub fn get_type_partial_enum(&mut self, contain: TypeId, off: i32, sz: i32) -> TypeId {
        let strip = self.get_base(sz, Meta::Unknown);
        let mut t = Datatype::new(
            sz,
            -1,
            Meta::PartialEnum,
            Kind::PartialEnum {
                stripped: strip,
                parent: contain,
                offset: off,
            },
        );
        t.meta = Meta::Uint;
        t.flags |= ENUMTYPE | HAS_STRIPPED;
        self.find_add(t)
    }

    /// As `TypeFactory::getTypeSpacebase`.
    pub fn get_type_spacebase(&mut self, spc: SpaceId, addr: Address) -> TypeId {
        let t = Datatype::new(
            0,
            1,
            Meta::Spacebase,
            Kind::Spacebase {
                space: spc,
                localframe: addr,
            },
        );
        self.find_add(t)
    }

    /// As `TypeFactory::getTypePointerRel(TypePointer*, ptrTo, off)`: an
    /// ephemeral relative pointer.
    pub fn get_type_pointer_rel_ephemeral(
        &mut self,
        parent_ptr: TypeId,
        ptr_to: TypeId,
        off: i32,
    ) -> TypeId {
        let pp = self.get(parent_ptr).clone();
        let parent = pp.ptr_to().unwrap_or(0);
        let ws = pp.ptr_wordsize();
        let mut t = self.ptr_rel(pp.size, ptr_to, ws, parent, off);
        // markEphemeral
        let stripped = self.get_type_pointer(pp.size, ptr_to, ws);
        if let Kind::PointerRel { stripped: s, .. } = &mut t.kind {
            *s = Some(stripped);
        }
        t.flags |= HAS_STRIPPED;
        if self.meta(ptr_to) == Meta::Unknown {
            t.submeta = SubMeta::PtrRelUnk;
        }
        self.find_add(t)
    }

    fn ptr_rel(&self, sz: i32, ptr_to: TypeId, ws: u32, parent: TypeId, off: i32) -> Datatype {
        let p = self.get(ptr_to);
        let mut t = Datatype::new(
            sz,
            -1,
            Meta::Ptr,
            Kind::PointerRel {
                ptrto: ptr_to,
                space: None,
                truncate: None,
                wordsize: ws,
                stripped: None,
                parent,
                offset: off,
            },
        );
        t.flags = p.inheritable();
        self.calc_submeta(&mut t);
        t.flags |= IS_PTRREL;
        t.submeta = SubMeta::PtrRel;
        t
    }

    /// As `TypeFactory::getTypePointerRel(size, parent, ptrTo, ws, off, name)`.
    pub fn get_pointer_rel(
        &mut self,
        size: i32,
        parent: TypeId,
        to: TypeId,
        wordsize: u32,
        offset: i32,
        name: &str,
    ) -> TypeId {
        let mut t = self.ptr_rel(size, to, wordsize, parent, offset);
        t.name = name.into();
        t.display_name = name.into();
        t.id = hash_name(name);
        self.find_add(t)
    }

    /// As `TypeFactory::getTypedef`.
    pub fn get_typedef(&mut self, ct: TypeId, name: &str) -> TypeId {
        self.get_typedef_id(ct, name, 0, 0)
    }

    pub fn get_typedef_id(&mut self, ct: TypeId, name: &str, id: u64, format: u32) -> TypeId {
        let id = if id == 0 { hash_name(name) } else { id };
        if let Some(res) = self.find_by_id_local(name, id) {
            return res;
        }
        let mut t = self.get(ct).clone();
        t.name = name.into();
        t.display_name = name.into();
        t.id = id;
        t.flags &= !CORETYPE;
        t.typedef_of = Some(ct);
        t.set_display_format(format);
        let incomplete = t.is_incomplete();
        let res = self.insert(t);
        if incomplete {
            self.incomplete_typedef.push(res);
        }
        res
    }

    /// As `TypeFactory::setFields` for a structure, then
    /// `recalcPointerSubmeta`.
    pub fn set_fields_struct(
        &mut self,
        id: TypeId,
        fields: Vec<Field>,
        new_size: i32,
        new_align: i32,
        flags: u32,
    ) -> Result<(), String> {
        if !self.get(id).is_incomplete() {
            return Err("Can only set fields on an incomplete structure".into());
        }
        let single = fields.len() == 1 && self.size(fields[0].ty) == new_size;
        let t = &mut self.types[id as usize];
        t.kind = Kind::Struct(fields);
        t.size = new_size;
        t.alignment = new_align;
        if single {
            t.flags |= NEEDS_RESOLUTION;
        }
        t.align_size = calc_align_size(new_size, new_align);
        t.flags &= !TYPE_INCOMPLETE;
        t.flags |= flags & (OPAQUE_STRING | VARIABLE_LENGTH | TYPE_INCOMPLETE);
        self.recalc_pointer_submeta(id, SubMeta::Ptr);
        self.recalc_pointer_submeta(id, SubMeta::PtrStruct);
        Ok(())
    }

    /// As `TypeFactory::setFields` for a union.
    pub fn set_fields_union(
        &mut self,
        id: TypeId,
        fields: Vec<Field>,
        new_size: i32,
        new_align: i32,
        flags: u32,
    ) -> Result<(), String> {
        if !self.get(id).is_incomplete() {
            return Err("Can only set fields on an incomplete union".into());
        }
        let t = &mut self.types[id as usize];
        t.kind = Kind::Union(fields);
        t.size = new_size;
        t.alignment = new_align;
        t.align_size = calc_align_size(new_size, new_align);
        t.flags &= !TYPE_INCOMPLETE;
        t.flags |= flags & (VARIABLE_LENGTH | TYPE_INCOMPLETE);
        Ok(())
    }

    /// As `TypeStruct::assignFieldOffsets` then `TypeFactory::setFields`.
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
        let size = calc_align_size(offset, new_align);
        self.set_fields_struct(id, fields, size, new_align, 0)
    }

    /// As `TypeUnion::assignFieldOffsets` then `TypeFactory::setFields`.
    pub fn set_union_fields(&mut self, id: TypeId, mut fields: Vec<Field>) -> Result<(), String> {
        let mut size = 0;
        let mut new_align = 1;
        for f in fields.iter_mut() {
            let ft = self.get(f.ty);
            if ft.meta == Meta::Void {
                return Err(format!(
                    "Bad field data-type for union: {}",
                    self.get(id).name
                ));
            }
            f.offset = 0;
            size = size.max(ft.size);
            new_align = new_align.max(ft.alignment);
        }
        self.set_fields_union(id, fields, size, new_align, 0)
    }

    /// As `TypeFactory::setEnumValues`.
    pub fn set_enum_values(&mut self, id: TypeId, nmap: BTreeMap<u64, String>) {
        self.types[id as usize].kind = Kind::Enum(nmap);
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
        let mask = calc_mask(self.enumsize);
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
        let id = self.get_type_enum(name);
        self.set_enum_values(id, map);
        Ok(id)
    }

    /// As `TypeFactory::recalcPointerSubmeta`.
    fn recalc_pointer_submeta(&mut self, base: TypeId, sub: SubMeta) {
        let mut probe = Datatype::new(
            1,
            -1,
            Meta::Ptr,
            Kind::Pointer {
                ptrto: base,
                space: None,
                truncate: None,
                wordsize: 0,
            },
        );
        self.calc_submeta(&mut probe);
        let cur = probe.submeta;
        if cur == sub {
            return;
        }
        for k in 0..self.types.len() {
            if self.dead[k] {
                continue;
            }
            let t = &self.types[k];
            if t.meta != Meta::Ptr {
                continue;
            }
            if let Kind::Pointer { ptrto, .. } = t.kind {
                if ptrto == base && t.submeta == sub {
                    self.types[k].submeta = cur;
                }
            }
        }
    }

    /// As `TypeFactory::concretize`.
    pub fn concretize(&mut self, ct: TypeId) -> TypeId {
        if self.meta(ct) == Meta::Code {
            return self.get_base(1, Meta::Unknown);
        }
        ct
    }

    /// As `TypeFactory::destroyType` (core types stay).
    pub fn destroy_type(&mut self, ct: TypeId) {
        let t = self.get(ct);
        if t.is_core_type() {
            return;
        }
        let key = (t.name.clone(), t.id);
        self.nametree.remove(&key);
        self.dead[ct as usize] = true;
    }

    /// As `TypeFactory::insertWarning`.
    pub fn insert_warning(&mut self, dt: TypeId, warn: String) {
        self.types[dt as usize].flags |= WARNING_ISSUED;
        self.warnings.push((dt, warn));
    }

    // --- Structure of a type ---

    /// As `Datatype::numDepend`.
    pub fn num_depend(&self, id: TypeId) -> usize {
        match &self.get(id).kind {
            Kind::Pointer { .. } | Kind::PointerRel { .. } | Kind::Array { .. } => 1,
            Kind::Struct(f) | Kind::Union(f) => f.len(),
            Kind::PartialUnion { container, .. } => self.num_depend(*container),
            _ => 0,
        }
    }

    /// As `Datatype::getDepend`.
    pub fn get_depend(&self, id: TypeId, index: usize) -> Option<TypeId> {
        let t = self.get(id);
        match &t.kind {
            Kind::Pointer { ptrto, .. } | Kind::PointerRel { ptrto, .. } => Some(*ptrto),
            Kind::Array { element, .. } => Some(*element),
            Kind::Struct(f) | Kind::Union(f) => f.get(index).map(|x| x.ty),
            Kind::PartialUnion {
                container,
                stripped,
                ..
            } => {
                let res = self.get_depend(*container, index)?;
                if self.size(res) != t.size {
                    Some(*stripped)
                } else {
                    Some(res)
                }
            }
            _ => None,
        }
    }

    /// As `Datatype::getSubType` (and each subclass's) for the types that
    /// need no scope: the component at byte offset `off`, and the offset
    /// left within it.
    pub fn get_sub_type(&self, id: TypeId, off: i64) -> Option<(TypeId, i64)> {
        let t = self.get(id);
        match &t.kind {
            Kind::Pointer { truncate, .. } | Kind::PointerRel { truncate, .. } => {
                let tr = (*truncate)?;
                let ts = self.size(tr) as i64;
                let min = if t.flags & TRUNCATE_BIGENDIAN != 0 {
                    t.size as i64 - ts
                } else {
                    0
                };
                if off >= min && off < min + ts {
                    return Some((tr, off - min));
                }
                None
            }
            Kind::Array { element, .. } => {
                if off >= t.size as i64 {
                    return None;
                }
                let es = self.get(*element).align_size as i64;
                if es == 0 {
                    return None;
                }
                Some((*element, off % es))
            }
            Kind::Struct(fields) => {
                let i = struct_field_iter(self, fields, off)?;
                let f = &fields[i];
                Some((f.ty, off - f.offset as i64))
            }
            Kind::PartialStruct {
                container, offset, ..
            } => {
                let size_left = t.size as i64 - off;
                let mut off = off + *offset as i64;
                let mut ct = *container;
                let mut guard = 0;
                loop {
                    let (n, noff) = self.get_sub_type(ct, off)?;
                    ct = n;
                    off = noff;
                    guard += 1;
                    if self.size(ct) as i64 - off <= size_left || guard > 1000 {
                        return Some((ct, off));
                    }
                }
            }
            Kind::Code(_) => None,
            _ => None,
        }
    }

    /// As `TypeCode::getSubType`: needs the factory, so it is separate.
    pub fn code_sub_type(&mut self, id: TypeId) -> Option<(TypeId, i64)> {
        match &self.get(id).kind {
            Kind::Code(Some(_)) => Some((self.get_base(1, Meta::Code), 0)),
            _ => None,
        }
    }

    /// As `Datatype::getHoleSize`.
    pub fn get_hole_size(&self, id: TypeId, off: i32) -> i32 {
        let t = self.get(id);
        match &t.kind {
            Kind::Array { element, .. } => {
                let es = self.get(*element).align_size.max(1);
                self.get_hole_size(*element, off % es)
            }
            Kind::Struct(fields) => {
                let mut i = struct_lower_bound_field(fields, off as i64);
                if i >= 0 {
                    let f = &fields[i as usize];
                    let new_off = off - f.offset;
                    if new_off < self.size(f.ty) {
                        return self.get_hole_size(f.ty, new_off);
                    }
                }
                i += 1;
                if (i as usize) < fields.len() {
                    return fields[i as usize].offset - off;
                }
                t.size - off
            }
            Kind::PartialStruct {
                container, offset, ..
            } => {
                let size_left = t.size - off;
                let res = self.get_hole_size(*container, off + *offset);
                res.min(size_left)
            }
            _ => 0,
        }
    }

    /// As `Datatype::nearestArrayedComponentBackward`.
    pub fn nearest_arrayed_component_backward(
        &self,
        id: TypeId,
        off: i64,
    ) -> Option<(TypeId, i64, i64)> {
        let t = self.get(id);
        let Kind::Struct(fields) = &t.kind else {
            return None;
        };
        let first = struct_lower_bound_field(fields, off);
        let mut i = first;
        while i >= 0 {
            let f = &fields[i as usize];
            let diff = off - f.offset as i64;
            if diff > 128 {
                break;
            }
            let st = self.get(f.ty);
            if st.meta == Meta::Array {
                let el = self.get(st.array_base().unwrap()).align_size as i64;
                return Some((f.ty, diff, el));
            }
            let remain = if i == first { diff } else { st.size as i64 - 1 };
            if let Some((_, _, el)) = self.nearest_arrayed_component_backward(f.ty, remain) {
                return Some((f.ty, diff, el));
            }
            i -= 1;
        }
        None
    }

    /// As `Datatype::nearestArrayedComponentForward`.
    pub fn nearest_arrayed_component_forward(
        &self,
        id: TypeId,
        off: i64,
    ) -> Option<(TypeId, i64, i64)> {
        let t = self.get(id);
        let Kind::Struct(fields) = &t.kind else {
            return None;
        };
        let mut i = struct_lower_bound_field(fields, off);
        let mut remain;
        if i < 0 {
            i += 1;
            remain = 0;
        } else {
            let f = &fields[i as usize];
            remain = off - f.offset as i64;
            if remain != 0 && (self.meta(f.ty) != Meta::Struct || remain >= self.size(f.ty) as i64)
            {
                i += 1;
                remain = 0;
            }
        }
        while (i as usize) < fields.len() {
            let f = &fields[i as usize];
            let diff = f.offset as i64 - off;
            if diff > 128 {
                break;
            }
            let st = self.get(f.ty);
            if st.meta == Meta::Array {
                let el = self.get(st.array_base().unwrap()).align_size as i64;
                return Some((f.ty, -diff, el));
            }
            if let Some((_, suboff, el)) = self.nearest_arrayed_component_forward(f.ty, remain) {
                let subdiff = diff + remain - suboff;
                if subdiff > 128 {
                    break;
                }
                return Some((f.ty, -diff, el));
            }
            i += 1;
            remain = 0;
        }
        None
    }

    /// As `TypePointer::testForArraySlack`.
    pub fn test_for_array_slack(&self, dt: TypeId, off: i64) -> bool {
        if self.meta(dt) == Meta::Array {
            return true;
        }
        if off < 0 {
            self.nearest_arrayed_component_forward(dt, off).is_some()
        } else {
            self.nearest_arrayed_component_backward(dt, off).is_some()
        }
    }

    /// As `Datatype::isPtrsubMatching` for the types that need no scope
    /// (a pointer to a spacebase is checked with the symbol database).
    pub fn is_ptrsub_matching(&self, id: TypeId, off: i64, extra: i64, multiplier: i64) -> bool {
        let t = self.get(id);
        match &t.kind {
            Kind::PointerRel {
                stripped,
                parent,
                offset,
                wordsize,
                ..
            } if stripped.is_none() => {
                let mut ioff = crate::address::address_to_byte_int(off, *wordsize) as i32;
                let extra = crate::address::address_to_byte_int(extra, *wordsize) as i32;
                ioff = ioff.wrapping_add(*offset).wrapping_add(extra);
                ioff >= 0 && ioff <= self.size(*parent)
            }
            Kind::Pointer {
                ptrto, wordsize, ..
            }
            | Kind::PointerRel {
                ptrto, wordsize, ..
            } => {
                let p = self.get(*ptrto);
                let ws = *wordsize;
                match p.meta {
                    Meta::Array => {
                        if off != 0 {
                            return false;
                        }
                        let m = crate::address::address_to_byte_int(multiplier, ws);
                        m < p.align_size as i64
                    }
                    Meta::Struct => {
                        let typesize = p.size as i64;
                        let m = crate::address::address_to_byte_int(multiplier, ws);
                        if m >= p.align_size as i64 {
                            return false;
                        }
                        let newoff = crate::address::address_to_byte_int(off, ws);
                        let mut extra = crate::address::address_to_byte_int(extra, ws);
                        match self.get_sub_type(*ptrto, newoff) {
                            Some((sub, noff)) => {
                                if noff != 0 {
                                    return false;
                                }
                                if (extra < 0 || extra >= self.size(sub) as i64)
                                    && !self.test_for_array_slack(sub, extra)
                                {
                                    return false;
                                }
                                true
                            }
                            None => {
                                extra += newoff;
                                !((extra < 0 || extra >= typesize) && typesize != 0)
                            }
                        }
                    }
                    _ => false,
                }
            }
            _ => false,
        }
    }

    /// As `TypePointerRel::evaluateThruParent`.
    pub fn evaluate_thru_parent(&self, id: TypeId, addr_off: u64) -> bool {
        let t = self.get(id);
        let Kind::PointerRel {
            ptrto,
            wordsize,
            parent,
            offset,
            ..
        } = &t.kind
        else {
            return false;
        };
        let mut byte_off = crate::address::address_to_byte(addr_off, *wordsize);
        if self.meta(*ptrto) == Meta::Struct && byte_off < self.size(*ptrto) as u64 {
            return false;
        }
        byte_off = byte_off.wrapping_add(*offset as i64 as u64) & calc_mask(t.size);
        byte_off < self.size(*parent) as u64
    }

    /// As `TypePointerRel::getAddressOffset`.
    pub fn ptrrel_address_offset(&self, id: TypeId) -> i32 {
        match &self.get(id).kind {
            Kind::PointerRel {
                offset, wordsize, ..
            } => crate::address::byte_to_address_int(*offset as i64, *wordsize) as i32,
            _ => 0,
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

    /// As `TypePointer::downChain` (and `TypePointerRel::downChain`):
    /// a pointer to the component at `off`, with the offset left; `par`
    /// and `par_off` record the last structured parent.
    pub fn down_chain(
        &mut self,
        ptr: TypeId,
        off: &mut i64,
        par: &mut Option<TypeId>,
        par_off: &mut i64,
        allow_array_wrap: bool,
    ) -> Option<TypeId> {
        let t = self.get(ptr).clone();
        if let Kind::PointerRel {
            ptrto,
            wordsize,
            parent,
            offset,
            ..
        } = &t.kind
        {
            let pm = self.meta(*ptrto);
            if !(*off >= 0
                && *off < self.size(*ptrto) as i64
                && (pm == Meta::Struct || pm == Meta::Array))
            {
                let rel_off = (off.wrapping_add(*offset as i64) as u64 & calc_mask(t.size)) as i64;
                if rel_off < 0 || rel_off >= self.size(*parent) as i64 {
                    return None;
                }
                let orig = self.get_type_pointer(t.size, *parent, *wordsize);
                *off = rel_off;
                if rel_off == 0 && *offset != 0 {
                    return Some(orig);
                }
                return self.down_chain(orig, off, par, par_off, allow_array_wrap);
            }
        }
        let ptrto = t.ptr_to()?;
        let ws = t.ptr_wordsize();
        let pt = self.get(ptrto).clone();
        let ptrto_size = pt.align_size;
        if (*off < 0 || *off >= ptrto_size as i64) && ptrto_size != 0 && !pt.is_variable_length() {
            if !allow_array_wrap {
                return None;
            }
            let mut sign_off = crate::address::sign_extend_bit(*off, t.size * 8 - 1);
            sign_off %= ptrto_size as i64;
            if sign_off < 0 {
                sign_off += ptrto_size as i64;
            }
            *off = sign_off;
            if *off == 0 {
                return Some(ptr);
            }
        }
        if pt.is_enum_type() {
            let tmp = self.get_base(1, Meta::Uint);
            *off = 0;
            return Some(self.get_type_pointer(t.size, tmp, ws));
        }
        let is_array = pt.meta == Meta::Array;
        if is_array || pt.meta == Meta::Struct {
            *par = Some(ptr);
            *par_off = *off;
        }
        let (sub, noff) = match self.get_sub_type(ptrto, *off) {
            Some(x) => x,
            None => self.code_sub_type(ptrto)?,
        };
        *off = noff;
        if !is_array {
            return Some(self.get_type_pointer_strip_array(t.size, sub, ws));
        }
        Some(self.get_type_pointer(t.size, sub, ws))
    }

    /// As `TypeFactory::getExactPiece`.
    pub fn get_exact_piece(&mut self, ct: TypeId, offset: i32, size: i32) -> Option<TypeId> {
        let mut last_type: Option<TypeId> = None;
        let mut last_off: i64 = 0;
        let mut cur_off = offset as i64;
        let mut ct = Some(ct);
        let mut guard = 0;
        while let Some(c) = ct {
            guard += 1;
            if guard > 1000 {
                break;
            }
            if (self.size(c) as i64) < size as i64 + cur_off {
                break;
            }
            if self.size(c) == size {
                return Some(c);
            }
            if self.meta(c) == Meta::Union {
                return Some(self.get_type_partial_union(c, cur_off as i32, size));
            }
            last_type = Some(c);
            last_off = cur_off;
            ct = match self.get_sub_type(c, cur_off) {
                Some((t, n)) => {
                    cur_off = n;
                    Some(t)
                }
                None => match self.code_sub_type(c) {
                    Some((t, n)) => {
                        cur_off = n;
                        Some(t)
                    }
                    None => None,
                },
            };
        }
        if let Some(lt) = last_type {
            let m = self.meta(lt);
            if m == Meta::Struct || m == Meta::Array {
                return Some(self.get_type_partial_struct(lt, last_off as i32, size));
            }
            let t = self.get(lt);
            if t.is_enum_type() && !t.has_stripped() {
                return Some(self.get_type_partial_enum(lt, last_off as i32, size));
            }
        }
        None
    }

    /// As `TypeStruct::findTruncation` (unions need the op, and come with
    /// union resolution).
    pub fn find_truncation_struct(&self, id: TypeId, off: i64, sz: i32) -> Option<(usize, i64)> {
        let Kind::Struct(fields) = &self.get(id).kind else {
            return None;
        };
        let i = struct_field_iter(self, fields, off)?;
        let f = &fields[i];
        let noff = off - f.offset as i64;
        if noff + sz as i64 > self.size(f.ty) as i64 {
            return None;
        }
        Some((i, noff))
    }

    /// As `Datatype::isPrimitiveWhole`.
    pub fn is_primitive_whole(&self, id: TypeId) -> bool {
        let t = self.get(id);
        if !t.is_piece_structured() {
            return true;
        }
        if t.meta == Meta::Array || t.meta == Meta::Struct {
            if let Some(c) = self.get_depend(id, 0) {
                if self.size(c) == t.size {
                    return self.is_primitive_whole(c);
                }
            }
        }
        false
    }

    /// As `TypePartialStruct::getComponentForPtr`.
    pub fn partial_component_for_ptr(&self, id: TypeId) -> Option<TypeId> {
        let Kind::PartialStruct {
            container,
            offset,
            stripped,
        } = &self.get(id).kind
        else {
            return None;
        };
        if let Some(el) = self.get(*container).array_base() {
            let e = self.get(el);
            if e.meta != Meta::Unknown && *offset % e.align_size.max(1) == 0 {
                return Some(el);
            }
        }
        Some(*stripped)
    }

    /// As `TypeArray::getSubEntry`.
    pub fn array_sub_entry(&self, id: TypeId, off: i32, sz: i32) -> Option<(TypeId, i32, i32)> {
        let el = self.get(id).array_base()?;
        let es = self.get(el).align_size.max(1);
        let noff = off % es;
        let nel = off / es;
        if noff + sz > es {
            return None;
        }
        Some((el, noff, nel))
    }

    /// As `TypeEnum::hasNamedValue` (and the partial enum's).
    pub fn has_named_value(&self, id: TypeId, val: u64) -> bool {
        match &self.get(id).kind {
            Kind::Enum(m) => m.contains_key(&val),
            Kind::PartialEnum { parent, offset, .. } => {
                self.has_named_value(*parent, val.wrapping_shl((8 * offset) as u32))
            }
            _ => false,
        }
    }

    /// As `TypeEnum::getMatches` (and the partial enum's): the names that
    /// together make `val`, whether the complement was matched, and the
    /// shift amount.
    pub fn get_matches(&self, id: TypeId, val: u64) -> (Vec<String>, bool, i32) {
        let t = self.get(id);
        match &t.kind {
            Kind::PartialEnum { parent, offset, .. } => {
                let (m, c, _) = self.get_matches(*parent, val.wrapping_shl((8 * offset) as u32));
                (m, c, offset * 8)
            }
            Kind::Enum(namemap) => {
                let mut val = val;
                for count in 0..2 {
                    let mut names = Vec::new();
                    let allmatch;
                    if val == 0 {
                        match namemap.get(&0) {
                            Some(n) => {
                                names.push(n.clone());
                                allmatch = true;
                            }
                            None => allmatch = false,
                        }
                    } else {
                        let mut bitsleft = val;
                        let mut target = val;
                        let mut guard = 0;
                        while target != 0 {
                            guard += 1;
                            if guard > 200 {
                                break;
                            }
                            let Some((&curval, n)) = namemap.range(..=target).next_back() else {
                                break;
                            };
                            let diff = coveringmask(bitsleft ^ curval);
                            if diff >= bitsleft {
                                break;
                            }
                            if curval & diff == 0 {
                                names.push(n.clone());
                                bitsleft ^= curval;
                                target = bitsleft;
                            } else {
                                target = curval & !diff;
                            }
                        }
                        allmatch = bitsleft == 0;
                    }
                    if allmatch {
                        return (names, count == 1, 0);
                    }
                    val ^= calc_mask(t.size);
                }
                (Vec::new(), false, 0)
            }
            _ => (Vec::new(), false, 0),
        }
    }

    /// As `Datatype::printNameBase`: the prefix of default variable names.
    pub fn print_name_base(&self, id: TypeId, s: &mut String) {
        let t = self.get(id);
        match &t.kind {
            Kind::Pointer { ptrto, .. } | Kind::PointerRel { ptrto, .. } => {
                s.push('p');
                self.print_name_base(*ptrto, s);
            }
            Kind::Array { element, .. } => {
                s.push('a');
                self.print_name_base(*element, s);
            }
            _ => {
                if let Some(c) = t.name.chars().next() {
                    s.push(c);
                }
            }
        }
    }

    /// As `Datatype::printRaw`.
    pub fn print_raw(&self, id: TypeId, s: &mut String) {
        let t = self.get(id);
        match &t.kind {
            Kind::Pointer { ptrto, space, .. } => {
                self.print_raw(*ptrto, s);
                s.push_str(" *");
                if let Some(sp) = space {
                    s.push_str(&format!("({sp})"));
                }
            }
            Kind::PointerRel {
                ptrto,
                offset,
                parent,
                ..
            } => {
                self.print_raw(*ptrto, s);
                s.push_str(&format!(" *+{offset}["));
                self.print_raw(*parent, s);
                s.push(']');
            }
            Kind::Array { element, count } => {
                self.print_raw(*element, s);
                s.push_str(&format!(" [{count}]"));
            }
            Kind::PartialEnum { parent, offset, .. }
            | Kind::PartialStruct {
                container: parent,
                offset,
                ..
            }
            | Kind::PartialUnion {
                container: parent,
                offset,
                ..
            } => {
                self.print_raw(*parent, s);
                s.push_str(&format!("[off={offset},sz={}]", t.size));
            }
            Kind::Code(_) => {
                if t.name.is_empty() {
                    s.push_str("funcptr");
                } else {
                    s.push_str(&t.name);
                }
                s.push_str("()");
            }
            _ => {
                if !t.name.is_empty() {
                    s.push_str(&t.name);
                } else {
                    s.push_str(&format!("unkbyte{}", t.size));
                }
            }
        }
    }

    /// The live types, in the factory's tree order (`tree`).
    pub fn tree_order(&self) -> Vec<TypeId> {
        let mut order: Vec<TypeId> = (0..self.types.len() as TypeId)
            .filter(|&k| !self.dead[k as usize])
            .collect();
        order.sort_by(|a, b| self.tree_cmp(*a, *b));
        order
    }

    /// As `TypeFactory::dependentOrder`.
    pub fn dependent_order(&self) -> Vec<TypeId> {
        let mut out = Vec::new();
        let mut mark = vec![false; self.types.len()];
        for t in self.tree_order() {
            self.order_recurse(&mut out, &mut mark, t, 0);
        }
        out
    }

    fn order_recurse(&self, out: &mut Vec<TypeId>, mark: &mut Vec<bool>, ct: TypeId, depth: u32) {
        if mark[ct as usize] || depth > 1000 {
            return;
        }
        mark[ct as usize] = true;
        if let Some(td) = self.get(ct).typedef_of {
            self.order_recurse(out, mark, td, depth + 1);
        }
        for i in 0..self.num_depend(ct) {
            if let Some(d) = self.get_depend(ct, i) {
                self.order_recurse(out, mark, d, depth + 1);
            }
        }
        out.push(ct);
    }
}

/// `TypeCode::compareBasic`: 2 means compare the parameters next.
fn code_compare_basic(a: &Option<Box<CodeProto>>, b: &Option<Box<CodeProto>>) -> i32 {
    let (a, b) = match (a, b) {
        (None, None) => return 0,
        (None, Some(_)) => return 1,
        (Some(_), None) => return -1,
        (Some(a), Some(b)) => (a, b),
    };
    let (ha, hb) = (a.pieces.model.is_some(), b.pieces.model.is_some());
    if !ha {
        if hb {
            return 1;
        }
    } else {
        if !hb {
            return -1;
        }
        if a.model_name != b.model_name {
            return if a.model_name < b.model_name { -1 } else { 1 };
        }
    }
    let (na, nb) = (a.pieces.intypes.len(), b.pieces.intypes.len());
    if na != nb {
        return if nb < na { -1 } else { 1 };
    }
    if a.comparable_flags != b.comparable_flags {
        return if a.comparable_flags < b.comparable_flags {
            -1
        } else {
            1
        };
    }
    2
}

/// `TypeStruct::getFieldIter`.
fn struct_field_iter(tf: &TypeFactory, fields: &[Field], off: i64) -> Option<usize> {
    let (mut min, mut max) = (0i64, fields.len() as i64 - 1);
    while min <= max {
        let mid = (min + max) / 2;
        let f = &fields[mid as usize];
        if f.offset as i64 > off {
            max = mid - 1;
        } else {
            if f.offset as i64 + tf.size(f.ty) as i64 > off {
                return Some(mid as usize);
            }
            min = mid + 1;
        }
    }
    None
}

/// `TypeStruct::getLowerBoundField`.
fn struct_lower_bound_field(fields: &[Field], off: i64) -> i32 {
    if fields.is_empty() {
        return -1;
    }
    let (mut min, mut max) = (0i64, fields.len() as i64 - 1);
    while min < max {
        let mid = (min + max + 1) / 2;
        if fields[mid as usize].offset as i64 > off {
            max = mid - 1;
        } else {
            min = mid;
        }
    }
    if min == max && fields[min as usize].offset as i64 <= off {
        return min as i32;
    }
    -1
}

/// `Datatype::compareDependency` and its overrides, on two types (one
/// possibly not stored yet): component types are compared by id.
fn cmp_dep(a: &Datatype, b: &Datatype) -> i32 {
    {
        if a.submeta != b.submeta {
            return if a.submeta < b.submeta { -1 } else { 1 };
        }
        let cmp_id = |x: TypeId, y: TypeId| -> i32 {
            match x.cmp(&y) {
                Ordering::Less => -1,
                Ordering::Equal => 0,
                Ordering::Greater => 1,
            }
        };
        match (&a.kind, &b.kind) {
            (
                Kind::Pointer {
                    ptrto: p1,
                    wordsize: w1,
                    space: s1,
                    ..
                },
                Kind::Pointer {
                    ptrto: p2,
                    wordsize: w2,
                    space: s2,
                    ..
                },
            ) => {
                let c = cmp_id(*p1, *p2);
                if c != 0 {
                    return c;
                }
                if w1 != w2 {
                    return if w1 < w2 { -1 } else { 1 };
                }
                if s1 != s2 {
                    return match (s1, s2) {
                        (None, _) => 1,
                        (_, None) => -1,
                        (Some(x), Some(y)) => {
                            if x < y {
                                -1
                            } else {
                                1
                            }
                        }
                    };
                }
                b.size - a.size
            }
            (
                Kind::PointerRel {
                    ptrto: p1,
                    offset: o1,
                    parent: pa1,
                    wordsize: w1,
                    ..
                },
                Kind::PointerRel {
                    ptrto: p2,
                    offset: o2,
                    parent: pa2,
                    wordsize: w2,
                    ..
                },
            ) => {
                let c = cmp_id(*p1, *p2);
                if c != 0 {
                    return c;
                }
                if o1 != o2 {
                    return if o1 < o2 { -1 } else { 1 };
                }
                let c = cmp_id(*pa1, *pa2);
                if c != 0 {
                    return c;
                }
                if w1 != w2 {
                    return if w1 < w2 { -1 } else { 1 };
                }
                b.size - a.size
            }
            (Kind::Array { element: e1, .. }, Kind::Array { element: e2, .. }) => {
                let c = cmp_id(*e1, *e2);
                if c != 0 {
                    return c;
                }
                b.size - a.size
            }
            (Kind::Enum(m1), Kind::Enum(m2)) => {
                if a.size != b.size {
                    return b.size - a.size;
                }
                if m1.len() != m2.len() {
                    return if m1.len() < m2.len() { -1 } else { 1 };
                }
                for ((k1, v1), (k2, v2)) in m1.iter().zip(m2.iter()) {
                    if k1 != k2 {
                        return if k1 < k2 { -1 } else { 1 };
                    }
                    if v1 != v2 {
                        return if v1 < v2 { -1 } else { 1 };
                    }
                }
                0
            }
            (Kind::Struct(f1), Kind::Struct(f2)) | (Kind::Union(f1), Kind::Union(f2)) => {
                if a.size != b.size {
                    return b.size - a.size;
                }
                let is_struct = matches!(a.kind, Kind::Struct(_));
                if f1.len() != f2.len() {
                    return f2.len() as i32 - f1.len() as i32;
                }
                for (x, y) in f1.iter().zip(f2.iter()) {
                    if is_struct && x.offset != y.offset {
                        return if x.offset < y.offset { -1 } else { 1 };
                    }
                    if x.name != y.name {
                        return if x.name < y.name { -1 } else { 1 };
                    }
                    let c = cmp_id(x.ty, y.ty);
                    if c != 0 {
                        return c;
                    }
                }
                0
            }
            (
                Kind::PartialEnum {
                    parent: p1,
                    offset: o1,
                    ..
                },
                Kind::PartialEnum {
                    parent: p2,
                    offset: o2,
                    ..
                },
            )
            | (
                Kind::PartialStruct {
                    container: p1,
                    offset: o1,
                    ..
                },
                Kind::PartialStruct {
                    container: p2,
                    offset: o2,
                    ..
                },
            )
            | (
                Kind::PartialUnion {
                    container: p1,
                    offset: o1,
                    ..
                },
                Kind::PartialUnion {
                    container: p2,
                    offset: o2,
                    ..
                },
            ) => {
                let c = cmp_id(*p1, *p2);
                if c != 0 {
                    return c;
                }
                if o1 != o2 {
                    return if o1 < o2 { -1 } else { 1 };
                }
                b.size - a.size
            }
            (Kind::Code(p1), Kind::Code(p2)) => {
                if a.size != b.size {
                    return b.size - a.size;
                }
                let res = code_compare_basic(p1, p2);
                if res != 2 {
                    return res;
                }
                let (p1, p2) = (p1.as_ref().unwrap(), p2.as_ref().unwrap());
                for (x, y) in p1.pieces.intypes.iter().zip(p2.pieces.intypes.iter()) {
                    let c = cmp_id(*x, *y);
                    if c != 0 {
                        return c;
                    }
                }
                match (p1.pieces.outtype, p2.pieces.outtype) {
                    (None, None) => 0,
                    (None, Some(_)) => 1,
                    (Some(_), None) => -1,
                    (Some(x), Some(y)) => cmp_id(x, y),
                }
            }
            (
                Kind::Spacebase {
                    space: s1,
                    localframe: l1,
                },
                Kind::Spacebase {
                    space: s2,
                    localframe: l2,
                },
            ) => {
                if a.size != b.size {
                    return b.size - a.size;
                }
                if s1 != s2 {
                    return if s1 < s2 { -1 } else { 1 };
                }
                if l1.is_invalid() {
                    return 0;
                }
                ord(l1.cmp(l2))
            }
            (Kind::Base, Kind::Base)
            | (Kind::Char, Kind::Char)
            | (Kind::Unicode, Kind::Unicode)
            | (Kind::Void, Kind::Void) => b.size - a.size,
            _ => {
                // Different kinds with the same submeta: the tree only
                // keeps them apart by size and id.
                if a.size != b.size {
                    return b.size - a.size;
                }
                if std::mem::discriminant(&a.kind) != std::mem::discriminant(&b.kind) {
                    return 1;
                }
                0
            }
        }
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

    #[test]
    fn core_types_cache_as_ghidra_does() {
        let mut f = TypeFactory::new(8, 1);
        // char is preferred for 1-byte signed integers, int1 when asked
        // for a non-character type.
        let b1 = f.get_base(1, Meta::Int);
        assert_eq!(f.get(b1).name, "char");
        let nc = f.get_base_no_char(1, Meta::Int);
        assert_eq!(f.get(nc).name, "int1");
        let u = f.get_base(4, Meta::Unknown);
        assert_eq!(f.get(u).name, "xunknown4");
        // An unnamed base of an odd size is made once.
        let u3 = f.get_base(3, Meta::Unknown);
        assert_eq!(f.get_base(3, Meta::Unknown), u3);
        assert_eq!(f.get(u3).name, "");
        // Type order: int before uint before unknown at one size.
        let i4 = f.get_base(4, Meta::Int);
        let u4 = f.get_base(4, Meta::Uint);
        assert!(f.type_order(u4, i4) < 0);
        assert!(f.type_order(i4, u) < 0);
        let p = f.get_type_pointer(8, i4, 1);
        let mut nm = String::new();
        f.print_name_base(p, &mut nm);
        assert_eq!(nm, "pi");
    }
}
