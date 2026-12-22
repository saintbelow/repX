//! C types: structures, unions, enums, typedefs and function signatures, laid
//! out the way each target's compiler lays them out.
//!
//! A [`Types`] library is built from C declarations ([`Types::declare`]), so a
//! header can be imported as written, and it prints back as C
//! ([`Types::to_c`]), which is how a project keeps it. Layout follows the
//! System V rules or Microsoft's, chosen by the [`Target`];
//! `tools/types_check.py` compares every offset and size with clang's.
//!
//! The preprocessor is partial: object-like `#define`s, `#if`, `#ifdef` and
//! `#pragma pack` work, `#include` is not followed and function-like macros
//! are not expanded. For a system header, import the output of `cc -E`.

pub mod library;
mod parse;

use crate::arch::Arch;
use crate::format::Format;
use std::collections::{BTreeMap, BTreeSet};

/// Sizes and layout rules of one compiler target.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Target {
    pub name: &'static str,
    pub ptr: u8,
    pub long: u8,
    pub wchar: u8,
    /// Alignment of `long long` and `double` inside a structure.
    pub align8: u8,
    /// Size and alignment of `long double`.
    pub long_double: (u8, u8),
    pub char_signed: bool,
    /// Microsoft's rules for bit-fields and enums.
    pub msvc: bool,
    /// A zero-width bit-field raises the structure's alignment, as in the
    /// Arm procedure call standard outside Apple's platforms.
    pub zero_width_aligns: bool,
}

#[allow(clippy::too_many_arguments)]
const fn target(
    name: &'static str,
    ptr: u8,
    long: u8,
    wchar: u8,
    align8: u8,
    long_double: (u8, u8),
    char_signed: bool,
    msvc: bool,
) -> Target {
    Target {
        name,
        ptr,
        long,
        wchar,
        align8,
        long_double,
        char_signed,
        msvc,
        zero_width_aligns: false,
    }
}

/// Every target repX can lay types out for.
pub const TARGETS: [Target; 9] = [
    target("x86_64-linux", 8, 8, 4, 8, (16, 16), true, false),
    target("x86_64-macos", 8, 8, 4, 8, (16, 16), true, false),
    target("x86_64-windows", 8, 4, 2, 8, (8, 8), true, true),
    Target {
        zero_width_aligns: true,
        ..target("aarch64-linux", 8, 8, 4, 8, (16, 16), false, false)
    },
    target("aarch64-macos", 8, 8, 4, 8, (8, 8), true, false),
    target("aarch64-windows", 8, 4, 2, 8, (8, 8), true, true),
    target("i386-linux", 4, 4, 4, 4, (12, 4), true, false),
    target("i386-macos", 4, 4, 4, 4, (16, 16), true, false),
    target("i386-windows", 4, 4, 2, 8, (8, 8), true, true),
];

impl Target {
    pub fn named(name: &str) -> Option<Target> {
        TARGETS.iter().find(|t| t.name == name).copied()
    }

    /// The target a program was built for.
    pub fn of(arch: Arch, format: Format) -> Target {
        let os = match format {
            Format::Pe | Format::Coff => "windows",
            Format::MachO | Format::MachOFat => "macos",
            _ => "linux",
        };
        let cpu = match arch {
            Arch::X86 => "i386",
            Arch::AArch64 => "aarch64",
            _ => "x86_64",
        };
        Self::named(&format!("{cpu}-{os}")).unwrap_or(TARGETS[0])
    }
}

/// A type C spells with keywords.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Prim {
    Void,
    Bool,
    Char,
    SChar,
    UChar,
    Short,
    UShort,
    Int,
    UInt,
    Long,
    ULong,
    LongLong,
    ULongLong,
    Int128,
    UInt128,
    Float,
    Double,
    LongDouble,
}

impl Prim {
    pub fn spelling(self) -> &'static str {
        match self {
            Prim::Void => "void",
            Prim::Bool => "_Bool",
            Prim::Char => "char",
            Prim::SChar => "signed char",
            Prim::UChar => "unsigned char",
            Prim::Short => "short",
            Prim::UShort => "unsigned short",
            Prim::Int => "int",
            Prim::UInt => "unsigned int",
            Prim::Long => "long",
            Prim::ULong => "unsigned long",
            Prim::LongLong => "long long",
            Prim::ULongLong => "unsigned long long",
            Prim::Int128 => "__int128",
            Prim::UInt128 => "unsigned __int128",
            Prim::Float => "float",
            Prim::Double => "double",
            Prim::LongDouble => "long double",
        }
    }

    /// Size and alignment as a member of a structure.
    fn size_align(self, t: &Target) -> (u64, u64) {
        let a8 = t.align8 as u64;
        match self {
            Prim::Void => (0, 1),
            Prim::Bool | Prim::Char | Prim::SChar | Prim::UChar => (1, 1),
            Prim::Short | Prim::UShort => (2, 2),
            Prim::Int | Prim::UInt | Prim::Float => (4, 4),
            Prim::Long | Prim::ULong => (t.long as u64, t.long as u64),
            Prim::LongLong | Prim::ULongLong | Prim::Double => (8, a8),
            Prim::Int128 | Prim::UInt128 => (16, 16),
            Prim::LongDouble => (t.long_double.0 as u64, t.long_double.1 as u64),
        }
    }

    pub fn signed(self, t: &Target) -> bool {
        match self {
            Prim::Char => t.char_signed,
            Prim::SChar
            | Prim::Short
            | Prim::Int
            | Prim::Long
            | Prim::LongLong
            | Prim::Int128
            | Prim::Float
            | Prim::Double
            | Prim::LongDouble => true,
            _ => false,
        }
    }

    pub fn is_float(self) -> bool {
        matches!(self, Prim::Float | Prim::Double | Prim::LongDouble)
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum Type {
    Prim(Prim),
    Ptr(Box<Type>),
    /// `None` is `[]`: a flexible array member, or an array of unknown size.
    Array(Box<Type>, Option<u64>),
    /// A structure or union, by index into [`Types::records`].
    Record(usize),
    /// By index into [`Types::enums`].
    Enum(usize),
    Typedef(String),
    Func(Box<Proto>),
}

impl Type {
    pub fn ptr(t: Type) -> Type {
        Type::Ptr(Box::new(t))
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Proto {
    pub ret: Type,
    pub params: Vec<Param>,
    pub variadic: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Param {
    pub name: Option<String>,
    pub ty: Type,
}

#[derive(Clone, Debug, PartialEq, Default)]
pub struct Record {
    pub name: Option<String>,
    pub union: bool,
    pub fields: Vec<Field>,
    pub complete: bool,
    /// `__attribute__((packed))`.
    pub packed: bool,
    /// `#pragma pack` in effect where it was defined; 0 for none.
    pub pack: u32,
    /// `__attribute__((aligned(n)))`; 0 for none.
    pub aligned: u32,
    /// The typedef that names it, when it has no tag of its own.
    pub alias: Option<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Field {
    /// `None` for an anonymous structure or union member, or an unnamed
    /// bit-field.
    pub name: Option<String>,
    pub ty: Type,
    pub bits: Option<u32>,
    pub aligned: u32,
    pub packed: bool,
}

#[derive(Clone, Debug, PartialEq, Default)]
pub struct EnumDef {
    pub name: Option<String>,
    pub values: Vec<(String, i64)>,
    pub packed: bool,
    /// A bit-field enum, as IDA calls it: its members are bits or masks,
    /// and a value is shown as the members that make it up, `READ | WRITE`.
    /// Declared with clang's `__attribute__((flag_enum))`.
    pub flags: bool,
    /// C23's `enum e : type`.
    pub base: Option<Prim>,
    pub alias: Option<String>,
}

/// Where each field of a structure is, for one target.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Layout {
    pub size: u64,
    pub align: u64,
    /// Parallel to [`Record::fields`].
    pub fields: Vec<Placed>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Placed {
    /// From the start of the structure, in bits.
    pub bit: u64,
    /// Width of a bit-field.
    pub bits: Option<u32>,
    /// Bytes the member occupies; for a bit-field, its declared type's.
    pub size: u64,
}

impl Placed {
    pub fn offset(&self) -> u64 {
        self.bit / 8
    }
}

/// Something wrong in a declaration, which was skipped.
#[derive(Clone, Debug, PartialEq)]
pub struct Problem {
    pub line: u32,
    pub text: String,
}

/// What a declaration was, in the order it came.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Decl {
    Record(usize),
    Enum(usize),
    Typedef(String),
    Function(String),
    Variable(String),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Tag {
    Record(usize),
    Enum(usize),
}

/// One step into an object: `.name` or `[n]`.
#[derive(Clone, Debug, PartialEq)]
pub enum Step {
    Field(String),
    Index(u64),
}

/// A member found at an offset.
#[derive(Clone, Debug, PartialEq)]
pub struct Member {
    pub path: Vec<Step>,
    pub ty: Type,
    /// From the start of the outer object.
    pub offset: u64,
    pub size: u64,
}

/// What an import changed.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Declared {
    pub added: Vec<String>,
    pub problems: Vec<Problem>,
    /// `#include` lines that were not followed.
    pub includes: usize,
}

/// A library of C types for one target.
#[derive(Clone, Debug)]
pub struct Types {
    pub target: Target,
    pub records: Vec<Record>,
    pub enums: Vec<EnumDef>,
    typedefs: BTreeMap<String, Type>,
    functions: BTreeMap<String, Proto>,
    variables: BTreeMap<String, Type>,
    /// Enumerators.
    constants: BTreeMap<String, i64>,
    tags: BTreeMap<String, Tag>,
    order: Vec<Decl>,
    layouts: Vec<Layout>,
    builtins: BTreeMap<&'static str, Type>,
}

impl Default for Types {
    fn default() -> Self {
        Types::new(TARGETS[0])
    }
}

impl PartialEq for Types {
    fn eq(&self, o: &Types) -> bool {
        self.target == o.target && self.to_c() == o.to_c()
    }
}

/// Nesting deeper than this is refused rather than followed.
const MAX_DEPTH: u32 = 64;

/// An integer as C writes it: small ones in decimal.
fn number(v: u64, size: usize, signed: bool) -> String {
    let shift = 64 - (size.clamp(1, 8) as u32 * 8);
    if signed {
        let s = ((v << shift) as i64) >> shift;
        if s.unsigned_abs() < 0x10000 {
            return s.to_string();
        }
        return if s < 0 {
            format!("-{:#x}", s.unsigned_abs())
        } else {
            format!("{s:#x}")
        };
    }
    if v < 0x10000 {
        v.to_string()
    } else {
        format!("{v:#x}")
    }
}

fn round_up(v: u64, a: u64) -> u64 {
    if a <= 1 {
        v
    } else {
        v.div_ceil(a).saturating_mul(a)
    }
}

impl Types {
    pub fn new(target: Target) -> Types {
        Types {
            target,
            records: Vec::new(),
            enums: Vec::new(),
            typedefs: BTreeMap::new(),
            functions: BTreeMap::new(),
            variables: BTreeMap::new(),
            constants: BTreeMap::new(),
            tags: BTreeMap::new(),
            order: Vec::new(),
            layouts: Vec::new(),
            builtins: builtins(&target),
        }
    }

    /// The same declarations laid out for another target.
    pub fn retarget(&self, target: Target) -> Types {
        let mut t = self.clone();
        t.target = target;
        t.builtins = builtins(&target);
        t.relayout();
        t
    }

    /// Add C declarations: structures, unions, enums, typedefs, function
    /// prototypes and `extern` variables. A name declared again replaces the
    /// old declaration. Declarations that can't be read are skipped and
    /// reported.
    pub fn declare(&mut self, c: &str) -> Declared {
        let before: BTreeSet<String> = self.names().into_iter().map(|(_, n)| n).collect();
        let (problems, includes) = parse::declare(self, c);
        self.relayout();
        let added = self
            .names()
            .into_iter()
            .map(|(_, n)| n)
            .filter(|n| !before.contains(n))
            .collect();
        Declared {
            added,
            problems,
            includes,
        }
    }

    /// A type written as C, such as `struct conn *` or `char [16]`.
    pub fn parse_type(&self, text: &str) -> Result<Type, String> {
        parse::type_name(self, text)
    }

    /// A declaration such as `struct conn *c` or `int f(int n)`: its name and
    /// type.
    pub fn parse_decl(&self, text: &str) -> Result<(String, Type), String> {
        parse::declaration(self, text)
    }

    pub fn typedef(&self, name: &str) -> Option<&Type> {
        self.typedefs.get(name).or_else(|| self.builtins.get(name))
    }

    pub fn is_typedef(&self, name: &str) -> bool {
        self.typedef(name).is_some()
    }

    pub fn function(&self, name: &str) -> Option<&Proto> {
        self.functions.get(name)
    }

    pub fn variable(&self, name: &str) -> Option<&Type> {
        self.variables.get(name)
    }

    pub fn constant(&self, name: &str) -> Option<i64> {
        self.constants.get(name).copied()
    }

    /// A structure, union or enum by tag.
    pub fn tag(&self, name: &str) -> Option<Type> {
        Some(match self.tags.get(name)? {
            Tag::Record(i) => Type::Record(*i),
            Tag::Enum(i) => Type::Enum(*i),
        })
    }

    pub fn layout(&self, record: usize) -> Option<&Layout> {
        self.layouts.get(record)
    }

    /// Everything declared, as `(kind, name)`, in declaration order.
    pub fn names(&self) -> Vec<(&'static str, String)> {
        self.order
            .iter()
            .filter_map(|d| match d {
                Decl::Record(i) => {
                    let r = &self.records[*i];
                    let kind = if r.union { "union" } else { "struct" };
                    r.name.clone().map(|n| (kind, n))
                }
                Decl::Enum(i) => self.enums[*i].name.clone().map(|n| ("enum", n)),
                Decl::Typedef(n) => Some(("typedef", n.clone())),
                Decl::Function(n) => Some(("function", n.clone())),
                Decl::Variable(n) => Some(("variable", n.clone())),
            })
            .collect()
    }

    pub fn is_empty(&self) -> bool {
        self.order.is_empty()
    }

    pub fn has_variables(&self) -> bool {
        !self.variables.is_empty()
    }

    /// Remove a declaration by name; `struct x` and `union x` name tags. A
    /// structure others use stays as an incomplete type.
    pub fn remove(&mut self, name: &str) -> bool {
        let name = name.trim();
        let tag = ["struct ", "union ", "enum "]
            .iter()
            .find_map(|p| name.strip_prefix(p))
            .map(str::trim);
        let found = if let Some(t) = tag {
            match self.tags.get(t).copied() {
                Some(Tag::Record(i)) => {
                    let r = &mut self.records[i];
                    (r.fields, r.complete) = (Vec::new(), false);
                    self.order.retain(|d| *d != Decl::Record(i));
                    true
                }
                Some(Tag::Enum(i)) => {
                    for (n, _) in std::mem::take(&mut self.enums[i].values) {
                        self.constants.remove(&n);
                    }
                    self.order.retain(|d| *d != Decl::Enum(i));
                    true
                }
                None => false,
            }
        } else if self.typedefs.remove(name).is_some() {
            for r in &mut self.records {
                if r.alias.as_deref() == Some(name) {
                    r.alias = None;
                }
            }
            for e in &mut self.enums {
                if e.alias.as_deref() == Some(name) {
                    e.alias = None;
                }
            }
            self.order.retain(|d| *d != Decl::Typedef(name.into()));
            true
        } else if self.functions.remove(name).is_some() {
            self.order.retain(|d| *d != Decl::Function(name.into()));
            true
        } else if self.variables.remove(name).is_some() {
            self.order.retain(|d| *d != Decl::Variable(name.into()));
            true
        } else {
            false
        };
        self.relayout();
        found
    }

    // ---- what parsing records ----

    fn note(&mut self, d: Decl) {
        if !self.order.contains(&d) {
            self.order.push(d);
        }
    }

    /// The record for a tag, created incomplete if it is new.
    fn record_tag(&mut self, name: &str, union: bool) -> Result<usize, String> {
        match self.tags.get(name) {
            Some(Tag::Record(i)) if self.records[*i].union == union => Ok(*i),
            Some(_) => Err(format!("{name} is already a different kind of tag")),
            None => {
                self.records.push(Record {
                    name: Some(name.into()),
                    union,
                    ..Record::default()
                });
                let i = self.records.len() - 1;
                self.tags.insert(name.into(), Tag::Record(i));
                Ok(i)
            }
        }
    }

    fn enum_tag(&mut self, name: &str) -> Result<usize, String> {
        match self.tags.get(name) {
            Some(Tag::Enum(i)) => Ok(*i),
            Some(_) => Err(format!("{name} is already a different kind of tag")),
            None => {
                self.enums.push(EnumDef {
                    name: Some(name.into()),
                    ..EnumDef::default()
                });
                let i = self.enums.len() - 1;
                self.tags.insert(name.into(), Tag::Enum(i));
                Ok(i)
            }
        }
    }

    fn define_typedef(&mut self, name: &str, ty: Type) {
        for r in &mut self.records {
            if r.alias.as_deref() == Some(name) {
                r.alias = None;
            }
        }
        for e in &mut self.enums {
            if e.alias.as_deref() == Some(name) {
                e.alias = None;
            }
        }
        match ty {
            Type::Record(i)
                if self.records[i].name.is_none() && self.records[i].alias.is_none() =>
            {
                self.records[i].alias = Some(name.into())
            }
            Type::Enum(i) if self.enums[i].name.is_none() && self.enums[i].alias.is_none() => {
                self.enums[i].alias = Some(name.into())
            }
            _ => {}
        }
        self.typedefs.insert(name.into(), ty);
        self.note(Decl::Typedef(name.into()));
    }

    fn define_function(&mut self, name: &str, p: Proto) {
        self.functions.insert(name.into(), p);
        self.note(Decl::Function(name.into()));
    }

    fn define_variable(&mut self, name: &str, t: Type) {
        self.variables.insert(name.into(), t);
        self.note(Decl::Variable(name.into()));
    }

    // ---- sizes and layout ----

    /// Follow typedefs to the type underneath.
    pub fn resolve<'t>(&'t self, mut ty: &'t Type) -> &'t Type {
        for _ in 0..MAX_DEPTH {
            match ty {
                Type::Typedef(n) => match self.typedef(n) {
                    Some(t) => ty = t,
                    None => return ty,
                },
                _ => return ty,
            }
        }
        ty
    }

    /// `None` for `void`, functions and incomplete types.
    pub fn size_of(&self, ty: &Type) -> Option<u64> {
        self.measure(ty, &mut Measuring::Cached).map(|m| m.0)
    }

    pub fn align_of(&self, ty: &Type) -> u64 {
        self.measure(ty, &mut Measuring::Cached).map_or(1, |m| m.1)
    }

    /// Size and member alignment.
    fn measure(&self, ty: &Type, how: &mut Measuring) -> Option<(u64, u64)> {
        let t = &self.target;
        match self.resolve(ty) {
            Type::Prim(Prim::Void) | Type::Func(_) | Type::Typedef(_) => None,
            Type::Prim(p) => Some(p.size_align(t)),
            Type::Ptr(_) => Some((t.ptr as u64, t.ptr as u64)),
            Type::Array(e, n) => {
                let (s, a) = self.measure(e, how)?;
                Some((s.checked_mul((*n)?)?, a))
            }
            Type::Enum(i) => {
                let s = self.enum_size(*i);
                Some((s, s.min(t.align8 as u64).max(1)))
            }
            Type::Record(i) => {
                let l = match how {
                    Measuring::Cached => self.layouts.get(*i).cloned()?,
                    Measuring::Fresh { visiting, memo } => {
                        if let Some(l) = memo.get(i) {
                            l.clone()?
                        } else {
                            if visiting.contains(i) || visiting.len() as u32 > MAX_DEPTH {
                                return None;
                            }
                            visiting.push(*i);
                            let l = self.compute(*i, how);
                            if let Measuring::Fresh { visiting, memo } = how {
                                visiting.pop();
                                memo.insert(*i, l.clone());
                            }
                            l?
                        }
                    }
                };
                self.records[*i].complete.then_some((l.size, l.align))
            }
        }
    }

    /// Size and alignment while declarations are still being read.
    fn measure_now(&self, ty: &Type) -> Option<(u64, u64)> {
        self.measure(ty, &mut Measuring::fresh())
    }

    fn enum_size(&self, i: usize) -> u64 {
        let e = &self.enums[i];
        if let Some(p) = e.base {
            return p.size_align(&self.target).0.max(1);
        }
        let (lo, hi) = e
            .values
            .iter()
            .fold((0i64, 0i64), |(l, h), (_, v)| (l.min(*v), h.max(*v)));
        if self.target.msvc {
            return 4;
        }
        if e.packed {
            let fits = |bytes: u32| {
                let bits = bytes * 8;
                if lo < 0 {
                    lo >= -(1i64 << (bits - 1)) && (bits == 64 || hi < 1i64 << (bits - 1))
                } else {
                    bits == 64 || (hi as u64) < 1u64 << bits
                }
            };
            return [1u32, 2, 4].into_iter().find(|&b| fits(b)).unwrap_or(8) as u64;
        }
        if lo >= i32::MIN as i64 && hi <= u32::MAX as i64 && (lo >= 0 || hi <= i32::MAX as i64) {
            4
        } else {
            8
        }
    }

    fn relayout(&mut self) {
        let mut how = Measuring::fresh();
        let layouts = (0..self.records.len())
            .map(|i| {
                if let Measuring::Fresh { visiting, memo } = &mut how {
                    if let Some(l) = memo.get(&i) {
                        return l.clone().unwrap_or_default();
                    }
                    visiting.clear();
                    visiting.push(i);
                }
                let l = self.compute(i, &mut how);
                if let Measuring::Fresh { memo, .. } = &mut how {
                    memo.insert(i, l.clone());
                }
                l.unwrap_or_default()
            })
            .collect();
        self.layouts = layouts;
    }

    /// Lay out a structure or union.
    fn compute(&self, i: usize, how: &mut Measuring) -> Option<Layout> {
        let r = &self.records[i];
        if !r.complete {
            return None;
        }
        let msvc = self.target.msvc;
        let mut fields = Vec::with_capacity(r.fields.len());
        let mut bit: u64 = 0; // next free bit
        let mut end: u64 = 0; // largest extent, in bits
        let mut align: u64 = 1;
        // Microsoft: the bit-field unit still open, as (start bit, bytes).
        let mut unit: Option<(u64, u64)> = None;
        for f in &r.fields {
            let (size, natural) = match (self.measure(&f.ty, how), &f.ty) {
                (Some(m), _) => m,
                // A flexible array member takes no room.
                (None, t) => match self.resolve(t) {
                    Type::Array(e, None) => (0, self.measure(e, how)?.1),
                    _ => return None,
                },
            };
            let mut a = if r.packed || f.packed { 1 } else { natural };
            if r.pack > 0 {
                a = a.min(r.pack as u64);
            }
            a = a.max(f.aligned as u64);
            if r.union {
                let width = match f.bits {
                    Some(w) => (w as u64).div_ceil(8),
                    None => size,
                };
                if f.bits != Some(0) && (f.name.is_some() || f.bits.is_none() || msvc) {
                    align = align.max(a);
                }
                let width = if msvc && f.bits.is_some() {
                    size
                } else {
                    width
                };
                fields.push(Placed {
                    bit: 0,
                    bits: f.bits,
                    size,
                });
                end = end.max(width * 8);
                continue;
            }
            match f.bits {
                Some(w) if msvc => {
                    let w = w as u64;
                    let fits = unit.filter(|&(s, b)| b == size && bit + w <= s + b * 8);
                    if w == 0 {
                        if let Some((s, b)) = unit.take() {
                            bit = s + b * 8;
                        }
                        fields.push(Placed {
                            bit,
                            bits: Some(0),
                            size,
                        });
                        continue;
                    }
                    if fits.is_none() {
                        if let Some((s, b)) = unit {
                            bit = s + b * 8;
                        }
                        bit = round_up(bit, a * 8);
                        unit = Some((bit, size));
                    }
                    align = align.max(a);
                    fields.push(Placed {
                        bit,
                        bits: Some(w as u32),
                        size,
                    });
                    bit += w;
                    if let Some((s, b)) = unit {
                        end = end.max(s + b * 8);
                    }
                }
                Some(w) => {
                    let w = w as u64;
                    let unit_bits = size * 8;
                    if w == 0 {
                        bit = round_up(bit, natural * 8);
                        if self.target.zero_width_aligns {
                            align = align.max(a);
                        }
                    } else if !(r.packed || f.packed) {
                        // It must fit in one unit of its type, starting at an
                        // aligned boundary.
                        let a_bits = a * 8;
                        let start = bit / a_bits * a_bits;
                        if bit + w > start + unit_bits {
                            bit = round_up(bit, a_bits);
                        }
                    }
                    if f.name.is_some() {
                        align = align.max(a);
                    }
                    fields.push(Placed {
                        bit,
                        bits: Some(w as u32),
                        size,
                    });
                    bit += w;
                    end = end.max(bit);
                }
                None => {
                    if let Some((s, b)) = unit.take() {
                        bit = bit.max(s + b * 8);
                    }
                    bit = round_up(bit, a * 8);
                    align = align.max(a);
                    fields.push(Placed {
                        bit,
                        bits: None,
                        size,
                    });
                    bit = bit.saturating_add(size.saturating_mul(8));
                    end = end.max(bit);
                }
            }
        }
        align = align.max(r.aligned as u64);
        Some(Layout {
            size: round_up(end.div_ceil(8), align),
            align,
            fields,
        })
    }

    /// Members containing `offset` in an object of type `ty`, outermost
    /// first. Where members overlap, as in a union, the one with a member of
    /// exactly `size` bytes at `offset` wins.
    pub fn members_at(&self, ty: &Type, offset: u64, size: u64) -> Vec<Member> {
        let mut out = Vec::new();
        self.walk(ty, offset, size, 0, &[], 0, &mut out);
        out
    }

    #[allow(clippy::too_many_arguments)]
    fn walk(
        &self,
        ty: &Type,
        off: u64,
        size: u64,
        base: u64,
        path: &[Step],
        depth: u32,
        out: &mut Vec<Member>,
    ) {
        if depth > MAX_DEPTH {
            return;
        }
        let target = base + off;
        let exact = |v: &[Member]| {
            v.last()
                .is_some_and(|m| m.offset == target && m.size == size)
        };
        match self.resolve(ty) {
            Type::Record(i) => {
                let (r, Some(l)) = (&self.records[*i], self.layouts.get(*i)) else {
                    return;
                };
                let mut best: Option<Vec<Member>> = None;
                for (f, p) in r.fields.iter().zip(&l.fields) {
                    if p.bits.is_some() || p.offset() > off {
                        continue;
                    }
                    let inside = match self.resolve(&f.ty) {
                        Type::Array(_, None) => true,
                        t => off < p.offset() + self.size_of(t).unwrap_or(0).max(1),
                    };
                    if !inside {
                        continue;
                    }
                    let at = p.offset();
                    let mut trial = Vec::new();
                    let mut here = path.to_vec();
                    if let Some(n) = &f.name {
                        here.push(Step::Field(n.clone()));
                        trial.push(Member {
                            path: here.clone(),
                            ty: f.ty.clone(),
                            offset: base + at,
                            size: self.size_of(&f.ty).unwrap_or(0),
                        });
                    }
                    self.walk(
                        &f.ty,
                        off - at,
                        size,
                        base + at,
                        &here,
                        depth + 1,
                        &mut trial,
                    );
                    if exact(&trial) {
                        best = Some(trial);
                        break;
                    }
                    if best.is_none() && !trial.is_empty() {
                        best = Some(trial);
                    }
                    if !r.union {
                        break;
                    }
                }
                out.extend(best.unwrap_or_default());
            }
            Type::Array(e, n) => {
                let Some(es) = self.size_of(e).filter(|&s| s > 0) else {
                    return;
                };
                let k = off / es;
                if n.is_some_and(|n| k >= n) {
                    return;
                }
                let mut here = path.to_vec();
                here.push(Step::Index(k));
                out.push(Member {
                    path: here.clone(),
                    ty: (**e).clone(),
                    offset: base + k * es,
                    size: es,
                });
                self.walk(e, off - k * es, size, base + k * es, &here, depth + 1, out);
            }
            _ => {}
        }
    }

    // ---- reading values ----

    pub fn is_pointer(&self, ty: &Type) -> bool {
        matches!(self.resolve(ty), Type::Ptr(_))
    }

    /// What a pointer points at.
    pub fn pointee(&self, ty: &Type) -> Option<Type> {
        match self.resolve(ty) {
            Type::Ptr(t) => Some((**t).clone()),
            _ => None,
        }
    }

    pub fn is_signed(&self, ty: &Type) -> bool {
        match self.resolve(ty) {
            Type::Prim(p) => p.signed(&self.target),
            Type::Enum(i) => self.enums[*i].values.iter().any(|v| v.1 < 0),
            _ => false,
        }
    }

    pub fn is_float(&self, ty: &Type) -> bool {
        matches!(self.resolve(ty), Type::Prim(p) if p.is_float())
    }

    /// The enumerator with this value, if `ty` is an enum.
    pub fn enumerator(&self, ty: &Type, v: i64) -> Option<&str> {
        match self.resolve(ty) {
            Type::Enum(i) => self.enums[*i]
                .values
                .iter()
                .find(|e| e.1 == v)
                .map(|e| e.0.as_str()),
            _ => None,
        }
    }

    /// A value of an enum as C writes it: its member, or for a bit-field
    /// enum the members whose bits make it up, `READ | WRITE`, with any
    /// bits no member names left as a number.
    pub fn enum_text(&self, ty: &Type, v: i64) -> Option<String> {
        if let Some(n) = self.enumerator(ty, v) {
            return Some(n.to_string());
        }
        let Type::Enum(i) = self.resolve(ty) else {
            return None;
        };
        self.flags_of(*i, v as u64)
    }

    /// A bit-field enum's members that make up `v`: masks with more bits
    /// first, each taken only where all its bits are set.
    pub fn flags_of(&self, i: usize, v: u64) -> Option<String> {
        let e = self.enums.get(i).filter(|e| e.flags)?;
        if v == 0 {
            return None;
        }
        let mut members: Vec<&(String, i64)> = e.values.iter().filter(|m| m.1 > 0).collect();
        members.sort_by_key(|m| (std::cmp::Reverse((m.1 as u64).count_ones()), m.1));
        let (mut left, mut parts) = (v, Vec::new());
        for (n, x) in members {
            let x = *x as u64;
            if x & left == x {
                parts.push(n.clone());
                left &= !x;
            }
        }
        if parts.is_empty() {
            return None;
        }
        if left != 0 {
            parts.push(format!("{left:#x}"));
        }
        Some(parts.join(" | "))
    }

    /// A value of type `ty` stored in little-endian `bytes`, as a C
    /// initializer: `{ .port = 8080, .name = "srv" }`.
    pub fn format_value(&self, ty: &Type, bytes: &[u8]) -> String {
        let mut budget = 0;
        self.value_at(ty, bytes, 0, &mut budget)
    }

    fn value_at(&self, ty: &Type, b: &[u8], depth: u32, budget: &mut usize) -> String {
        *budget += 1;
        if depth > 16 || *budget > 4000 {
            return "…".into();
        }
        let size = self.size_of(ty).unwrap_or(0) as usize;
        let raw = |n: usize| -> Option<u64> {
            let s = b.get(..n.min(8))?;
            Some(s.iter().rev().fold(0u64, |v, &x| v << 8 | x as u64))
        };
        match self.resolve(ty) {
            Type::Prim(Prim::Float) => {
                raw(4).map_or("?".into(), |v| format!("{:?}", f32::from_bits(v as u32)))
            }
            Type::Prim(Prim::Double) => {
                raw(8).map_or("?".into(), |v| format!("{:?}", f64::from_bits(v)))
            }
            Type::Prim(Prim::Bool) => match raw(1) {
                Some(0) => "false".into(),
                Some(1) => "true".into(),
                Some(v) => v.to_string(),
                None => "?".into(),
            },
            Type::Prim(p) if !p.is_float() && *p != Prim::Void && size <= 8 => {
                let Some(v) = raw(size) else {
                    return "?".into();
                };
                number(v, size, p.signed(&self.target))
            }
            Type::Ptr(_) => match raw(self.target.ptr as usize) {
                Some(0) => "NULL".into(),
                Some(v) => format!("{v:#x}"),
                None => "?".into(),
            },
            Type::Enum(i) => {
                let Some(v) = raw(size) else {
                    return "?".into();
                };
                let shift = 64 - (size.clamp(1, 8) as u32 * 8);
                let s = ((v << shift) as i64) >> shift;
                self.enums[*i]
                    .values
                    .iter()
                    .find(|e| e.1 == s)
                    .map(|e| e.0.clone())
                    .or_else(|| self.flags_of(*i, v))
                    .unwrap_or_else(|| s.to_string())
            }
            Type::Array(e, n) => {
                let es = self.size_of(e).unwrap_or(0) as usize;
                let n = n.unwrap_or(0) as usize;
                let chars = matches!(
                    self.resolve(e),
                    Type::Prim(Prim::Char | Prim::SChar | Prim::UChar)
                );
                if chars {
                    let s = b.get(..n.min(b.len())).unwrap_or(&[]);
                    let text = s.split(|&c| c == 0).next().unwrap_or(&[]);
                    let rest = &s[text.len()..];
                    if text
                        .iter()
                        .all(|c| (0x20..0x7f).contains(c) || matches!(c, b'\n' | b'\t'))
                        && rest.iter().all(|&c| c == 0)
                    {
                        return format!("{:?}", String::from_utf8_lossy(text));
                    }
                }
                if es == 0 {
                    return "{}".into();
                }
                let shown = n.min(64);
                let mut items: Vec<String> = (0..shown)
                    .map(|k| self.value_at(e, b.get(k * es..).unwrap_or(&[]), depth + 1, budget))
                    .collect();
                if n > shown {
                    items.push(format!("… {} more", n - shown));
                }
                format!("{{ {} }}", items.join(", "))
            }
            Type::Record(i) => {
                let (r, Some(l)) = (&self.records[*i], self.layouts.get(*i)) else {
                    return "?".into();
                };
                let mut items = Vec::new();
                for (f, p) in r.fields.iter().zip(&l.fields) {
                    let at = p.offset() as usize;
                    let v = match p.bits {
                        Some(w) => {
                            let bytes = b.get(at..).unwrap_or(&[]);
                            let word = bytes
                                .iter()
                                .take(16)
                                .rev()
                                .fold(0u128, |v, &x| v << 8 | x as u128);
                            let shift = (p.bit % 8) as u32;
                            let mask = if w >= 64 {
                                u64::MAX as u128
                            } else {
                                (1u128 << w) - 1
                            };
                            let v = ((word >> shift) & mask) as u64;
                            let signed =
                                self.is_signed(&f.ty) && w > 0 && w < 64 && v >> (w - 1) & 1 == 1;
                            if signed {
                                (v as i64 - (1i64 << w)).to_string()
                            } else {
                                v.to_string()
                            }
                        }
                        None => self.value_at(&f.ty, b.get(at..).unwrap_or(&[]), depth + 1, budget),
                    };
                    match &f.name {
                        Some(n) => items.push(format!(".{n} = {v}")),
                        None if p.bits.is_none() => items.push(v),
                        None => {}
                    }
                    if r.union {
                        break;
                    }
                }
                format!("{{ {} }}", items.join(", "))
            }
            _ => "?".into(),
        }
    }

    // ---- writing C ----

    /// `ty` as a type name: `struct conn *`.
    pub fn name(&self, ty: &Type) -> String {
        self.declarator(ty, "")
    }

    /// `ty` declaring `name`: `int (*handler)(int)`.
    pub fn declarator(&self, ty: &Type, name: &str) -> String {
        self.render(ty, name.to_string(), None)
    }

    /// Inline definitions of anonymous types are written when `indent` is
    /// given; otherwise they are only named.
    fn render(&self, ty: &Type, inner: String, indent: Option<usize>) -> String {
        match ty {
            Type::Ptr(t) => {
                let inner = format!("*{inner}");
                match &**t {
                    Type::Array(..) | Type::Func(_) => self.render(t, format!("({inner})"), indent),
                    _ => self.render(t, inner, indent),
                }
            }
            Type::Array(t, n) => {
                let n = n.map_or_else(String::new, |n| n.to_string());
                self.render(t, format!("{inner}[{n}]"), indent)
            }
            Type::Func(p) => {
                let mut params: Vec<String> = p
                    .params
                    .iter()
                    .map(|a| self.render(&a.ty, a.name.clone().unwrap_or_default(), indent))
                    .collect();
                if p.variadic {
                    params.push("...".into());
                }
                if params.is_empty() {
                    params.push("void".into());
                }
                self.render(&p.ret, format!("{inner}({})", params.join(", ")), indent)
            }
            base => {
                let b = self.base(base, indent);
                if inner.is_empty() {
                    b
                } else {
                    format!("{b} {inner}")
                }
            }
        }
    }

    fn base(&self, ty: &Type, indent: Option<usize>) -> String {
        match ty {
            Type::Prim(p) => p.spelling().into(),
            Type::Typedef(n) => n.clone(),
            Type::Record(i) => {
                let r = &self.records[*i];
                let kind = if r.union { "union" } else { "struct" };
                match (&r.name, &r.alias, indent) {
                    (Some(n), ..) => format!("{kind} {n}"),
                    (None, Some(a), _) => a.clone(),
                    (None, None, Some(d)) => format!("{kind} {}", self.record_body(*i, d)),
                    (None, None, None) => format!("{kind} {{…}}"),
                }
            }
            Type::Enum(i) => {
                let e = &self.enums[*i];
                match (&e.name, &e.alias, indent) {
                    (Some(n), ..) => format!("enum {n}"),
                    (None, Some(a), _) => a.clone(),
                    (None, None, Some(d)) => format!("enum {}", self.enum_body(*i, d)),
                    (None, None, None) => "enum {…}".into(),
                }
            }
            t => self.name(t),
        }
    }

    fn record_body(&self, i: usize, d: usize) -> String {
        let r = &self.records[i];
        let pad = "    ".repeat(d + 1);
        let mut s = String::from("{\n");
        for f in &r.fields {
            let mut line = self.render(&f.ty, f.name.clone().unwrap_or_default(), Some(d + 1));
            if let Some(b) = f.bits {
                line.push_str(&format!(" : {b}"));
            }
            if f.packed {
                line.push_str(" __attribute__((packed))");
            }
            if f.aligned > 0 {
                line.push_str(&format!(" __attribute__((aligned({})))", f.aligned));
            }
            s.push_str(&format!("{pad}{};\n", line.trim_start()));
        }
        s.push_str(&"    ".repeat(d));
        s.push('}');
        if r.packed {
            s.push_str(" __attribute__((packed))");
        }
        if r.aligned > 0 {
            s.push_str(&format!(" __attribute__((aligned({})))", r.aligned));
        }
        s
    }

    fn enum_body(&self, i: usize, d: usize) -> String {
        let e = &self.enums[i];
        let pad = "    ".repeat(d + 1);
        let mut s = String::new();
        if let Some(b) = e.base {
            s.push_str(&format!(": {} ", b.spelling()));
        }
        s.push_str("{\n");
        let mut next = 0i64;
        for (n, v) in &e.values {
            if *v == next {
                s.push_str(&format!("{pad}{n},\n"));
            } else {
                s.push_str(&format!("{pad}{n} = {v},\n"));
            }
            next = v.wrapping_add(1);
        }
        s.push_str(&"    ".repeat(d));
        s.push('}');
        if e.packed {
            s.push_str(" __attribute__((packed))");
        }
        if e.flags {
            s.push_str(" __attribute__((flag_enum))");
        }
        s
    }

    /// Every declaration as C that [`declare`](Self::declare) reads back to
    /// the same library.
    pub fn to_c(&self) -> String {
        let mut out = String::new();
        for r in &self.records {
            if let Some(n) = &r.name {
                let kind = if r.union { "union" } else { "struct" };
                out.push_str(&format!("{kind} {n};\n"));
            }
        }
        let mut emitter = Emitter {
            t: self,
            done: BTreeSet::new(),
            active: BTreeSet::new(),
            out: String::new(),
        };
        for d in &self.order {
            emitter.emit(d);
        }
        if !out.is_empty() && !emitter.out.is_empty() {
            out.push('\n');
        }
        out + &emitter.out
    }

    /// One declaration as C, laid out with offsets and sizes like `pahole`.
    pub fn describe(&self, name: &str) -> Option<String> {
        let name = name.trim();
        let tag = ["struct ", "union ", "enum "]
            .iter()
            .find_map(|p| name.strip_prefix(p))
            .unwrap_or(name)
            .trim();
        let ty = self
            .tag(tag)
            .or_else(|| self.typedef(name).map(|_| Type::Typedef(name.into())));
        if let Some(ty) = ty {
            if let Type::Record(i) = self.resolve(&ty) {
                return Some(self.pahole(*i, &ty));
            }
            let size = self.size_of(&ty).map_or("?".into(), |s| s.to_string());
            return Some(match &ty {
                Type::Typedef(n) => format!(
                    "typedef {};   /* size {size} */\n",
                    self.render_definition(self.typedef(n)?, n)
                ),
                Type::Enum(i) => format!(
                    "{} {};   /* size {size} */\n",
                    self.name(&ty),
                    self.enum_body(*i, 0)
                ),
                t => format!("{}\n", self.name(t)),
            });
        }
        let p = self.function(name)?;
        Some(format!(
            "{};\n",
            self.declarator(&Type::Func(Box::new(p.clone())), name)
        ))
    }

    fn pahole(&self, i: usize, ty: &Type) -> String {
        let r = &self.records[i];
        let mut s = format!("{} {{\n", self.name(ty));
        let Some(l) = self.layouts.get(i).filter(|_| r.complete) else {
            return format!("{};   /* incomplete */\n", self.name(ty));
        };
        let mut at = 0u64;
        for (f, p) in r.fields.iter().zip(&l.fields) {
            if !r.union && p.bits.is_none() && p.offset() > at {
                s.push_str(&format!("    /* {} bytes of padding */\n", p.offset() - at));
            }
            let mut decl = self.render(&f.ty, f.name.clone().unwrap_or_default(), None);
            let place = match p.bits {
                Some(w) => {
                    decl.push_str(&format!(" : {w}"));
                    format!("{:#x}.{}", p.offset(), p.bit % 8)
                }
                None => format!("{:#x}", p.offset()),
            };
            s.push_str(&format!(
                "    {:<40} /* {place:>8} {:>5} */\n",
                format!("{decl};"),
                p.size
            ));
            let after = match p.bits {
                Some(w) => (p.bit + w as u64).div_ceil(8),
                None => p.offset() + p.size,
            };
            at = at.max(after);
        }
        if !r.union && l.size > at {
            s.push_str(&format!("    /* {} bytes of padding */\n", l.size - at));
        }
        s.push_str(&format!("}};   /* size {}, align {} */\n", l.size, l.align));
        s
    }
}

/// How [`Types::measure`] finds the layout of a structure.
enum Measuring {
    /// Use the layouts computed after the last import.
    Cached,
    /// Compute them now: the records being measured, to refuse cycles, and
    /// what is already known, so shared members are laid out once.
    Fresh {
        visiting: Vec<usize>,
        memo: std::collections::HashMap<usize, Option<Layout>>,
    },
}

impl Measuring {
    fn fresh() -> Measuring {
        Measuring::Fresh {
            visiting: Vec::new(),
            memo: Default::default(),
        }
    }
}

/// Writes declarations so that each comes after what it needs.
struct Emitter<'t> {
    t: &'t Types,
    done: BTreeSet<Decl>,
    active: BTreeSet<Decl>,
    out: String,
}

impl Emitter<'_> {
    fn emit(&mut self, d: &Decl) {
        if self.done.contains(d) || self.active.contains(d) {
            return;
        }
        self.active.insert(d.clone());
        let t = self.t;
        let mut needs = Vec::new();
        match d {
            Decl::Record(i) => {
                for f in &t.records[*i].fields {
                    t.needs(&f.ty, true, &mut needs);
                }
            }
            Decl::Typedef(n) => {
                if let Some(ty) = t.typedefs.get(n) {
                    let inline = match ty {
                        Type::Record(i) if t.records[*i].name.is_none() => Some(*i),
                        _ => None,
                    };
                    match inline {
                        Some(i) => t.records[i]
                            .fields
                            .iter()
                            .for_each(|f| t.needs(&f.ty, true, &mut needs)),
                        None => t.needs(ty, false, &mut needs),
                    }
                }
            }
            Decl::Function(n) => {
                if let Some(p) = t.functions.get(n) {
                    t.needs(&Type::Func(Box::new(p.clone())), false, &mut needs);
                }
            }
            Decl::Variable(n) => {
                if let Some(ty) = t.variables.get(n) {
                    t.needs(ty, false, &mut needs);
                }
            }
            Decl::Enum(_) => {}
        }
        for n in &needs {
            if n != d {
                self.emit(n);
            }
        }
        let text = match d {
            Decl::Record(i) => {
                let r = &t.records[*i];
                match &r.name {
                    Some(n) if r.complete => {
                        let kind = if r.union { "union" } else { "struct" };
                        let body = format!("{kind} {n} {};\n", t.record_body(*i, 0));
                        if r.pack > 0 {
                            format!("#pragma pack(push, {})\n{body}#pragma pack(pop)\n", r.pack)
                        } else {
                            body
                        }
                    }
                    _ => String::new(),
                }
            }
            Decl::Enum(i) => {
                let e = &t.enums[*i];
                match (&e.name, &e.alias) {
                    (Some(n), _) => format!("enum {n} {};\n", t.enum_body(*i, 0)),
                    (None, None) => format!("enum {};\n", t.enum_body(*i, 0)),
                    // Written with its typedef.
                    (None, Some(_)) => String::new(),
                }
            }
            Decl::Typedef(n) => match t.typedefs.get(n) {
                Some(ty) => {
                    let pack = match ty {
                        Type::Record(i) if t.records[*i].name.is_none() => t.records[*i].pack,
                        _ => 0,
                    };
                    let body = format!("typedef {};\n", t.render_definition(ty, n));
                    if pack > 0 {
                        format!("#pragma pack(push, {pack})\n{body}#pragma pack(pop)\n")
                    } else {
                        body
                    }
                }
                None => String::new(),
            },
            Decl::Function(n) => match t.functions.get(n) {
                Some(p) => format!("{};\n", t.declarator(&Type::Func(Box::new(p.clone())), n)),
                None => String::new(),
            },
            Decl::Variable(n) => match t.variables.get(n) {
                Some(ty) => format!("extern {};\n", t.declarator(ty, n)),
                None => String::new(),
            },
        };
        self.out.push_str(&text);
        self.active.remove(d);
        self.done.insert(d.clone());
    }
}

impl Types {
    /// A typedef's target, writing out an anonymous structure, union or enum
    /// it names.
    fn render_definition(&self, ty: &Type, name: &str) -> String {
        match ty {
            Type::Record(i)
                if self.records[*i].name.is_none()
                    && self.records[*i].alias.as_deref() == Some(name) =>
            {
                let kind = if self.records[*i].union {
                    "union"
                } else {
                    "struct"
                };
                format!("{kind} {} {name}", self.record_body(*i, 0))
            }
            Type::Enum(i)
                if self.enums[*i].name.is_none()
                    && self.enums[*i].alias.as_deref() == Some(name) =>
            {
                format!("enum {} {name}", self.enum_body(*i, 0))
            }
            _ => self.render(ty, name.into(), Some(0)),
        }
    }

    /// The declarations `ty` relies on: definitions when it is used by value,
    /// only names behind a pointer.
    fn needs(&self, ty: &Type, by_value: bool, out: &mut Vec<Decl>) {
        self.needs_at(ty, by_value, out, 0);
    }

    fn needs_at(&self, ty: &Type, by_value: bool, out: &mut Vec<Decl>, depth: u32) {
        if depth > MAX_DEPTH {
            return;
        }
        match ty {
            Type::Prim(_) => {}
            Type::Ptr(t) => self.needs_at(t, false, out, depth + 1),
            Type::Array(t, _) => self.needs_at(t, by_value, out, depth + 1),
            Type::Func(p) => {
                self.needs_at(&p.ret, false, out, depth + 1);
                for a in &p.params {
                    self.needs_at(&a.ty, false, out, depth + 1);
                }
            }
            Type::Typedef(n) => {
                if let Some(t) = self.typedefs.get(n) {
                    out.push(Decl::Typedef(n.clone()));
                    if by_value {
                        self.needs_at(t, true, out, depth + 1);
                    }
                }
            }
            Type::Record(i) => {
                let r = &self.records[*i];
                match (&r.name, &r.alias) {
                    (Some(_), _) => {
                        if by_value {
                            out.push(Decl::Record(*i));
                        }
                    }
                    (None, Some(a)) => out.push(Decl::Typedef(a.clone())),
                    (None, None) => {
                        for f in &r.fields {
                            self.needs_at(&f.ty, true, out, depth + 1);
                        }
                    }
                }
            }
            Type::Enum(i) => {
                let e = &self.enums[*i];
                match (&e.name, &e.alias) {
                    (Some(_), _) => out.push(Decl::Enum(*i)),
                    (None, Some(a)) => out.push(Decl::Typedef(a.clone())),
                    (None, None) => {}
                }
            }
        }
    }
}

/// Typedefs every C program can use without declaring them.
fn builtins(t: &Target) -> BTreeMap<&'static str, Type> {
    use Prim::*;
    let p = |p: Prim| Type::Prim(p);
    let (i64p, u64p) = if t.long == 8 {
        (Long, ULong)
    } else {
        (LongLong, ULongLong)
    };
    let (iptr, uptr) = if t.ptr == 8 {
        (i64p, u64p)
    } else {
        (Int, UInt)
    };
    let wchar = if t.wchar == 2 { UShort } else { Int };
    let void_ptr = Type::ptr(p(Void));
    let mut m: BTreeMap<&'static str, Type> = BTreeMap::new();
    for (n, v) in [
        ("int8_t", SChar),
        ("uint8_t", UChar),
        ("int16_t", Short),
        ("uint16_t", UShort),
        ("int32_t", Int),
        ("uint32_t", UInt),
        ("int64_t", i64p),
        ("uint64_t", u64p),
        ("intptr_t", iptr),
        ("uintptr_t", uptr),
        ("ssize_t", iptr),
        ("ptrdiff_t", iptr),
        ("size_t", uptr),
        ("pid_t", Int),
        ("uid_t", UInt),
        ("gid_t", UInt),
        ("socklen_t", UInt),
        ("wchar_t", wchar),
        ("char16_t", UShort),
        ("char32_t", UInt),
        ("bool", Bool),
        ("BYTE", UChar),
        ("CHAR", Char),
        ("UCHAR", UChar),
        ("BOOLEAN", UChar),
        ("WORD", UShort),
        ("SHORT", Short),
        ("USHORT", UShort),
        ("WCHAR", UShort),
        ("DWORD", UInt),
        ("BOOL", Int),
        ("INT", Int),
        ("UINT", UInt),
        ("LONG", Int),
        ("ULONG", UInt),
        ("NTSTATUS", Int),
        ("HRESULT", Int),
        ("LONGLONG", LongLong),
        ("ULONGLONG", ULongLong),
        ("QWORD", ULongLong),
        ("DWORD64", ULongLong),
        ("SIZE_T", uptr),
        ("ULONG_PTR", uptr),
        ("DWORD_PTR", uptr),
        ("UINT_PTR", uptr),
        ("LONG_PTR", iptr),
        ("INT_PTR", iptr),
        ("kern_return_t", Int),
        ("mach_port_t", UInt),
    ] {
        m.insert(n, p(v));
    }
    for n in [
        "HANDLE",
        "PVOID",
        "LPVOID",
        "LPCVOID",
        "HMODULE",
        "HINSTANCE",
        "HWND",
        "HKEY",
        "FARPROC",
    ] {
        m.insert(n, void_ptr.clone());
    }
    for n in ["LPSTR", "LPCSTR", "PSTR", "PCSTR"] {
        m.insert(n, Type::ptr(p(Char)));
    }
    for n in ["LPWSTR", "LPCWSTR", "PWSTR", "PCWSTR"] {
        m.insert(n, Type::ptr(p(UShort)));
    }
    m.insert("SOCKET", p(uptr));
    // System V's x86-64 and the Arm standard pass a structure of register
    // save state; the rest a pointer.
    let words = |n| Type::Array(Box::new(p(ULongLong)), Some(n));
    let va = match t.name {
        "x86_64-linux" | "x86_64-macos" => words(3),
        "aarch64-linux" => words(4),
        _ => Type::ptr(p(Char)),
    };
    m.insert("__builtin_va_list", va.clone());
    m.insert("va_list", va);
    m
}

/// Types as applied to one program: the library, and what its functions,
/// variables and globals are.
#[derive(Clone, Debug, Default)]
pub struct Typing {
    pub lib: Types,
    /// Signatures given to functions, by address. A function without one
    /// still gets a prototype of its name from the library.
    pub signatures: BTreeMap<u64, Proto>,
    /// A function's variables as the decompiler names them (`a1`, `v3`,
    /// `var_18`): the name and type given to each.
    pub locals: BTreeMap<u64, BTreeMap<String, Local>>,
    /// Globals by address. Without one, a symbol whose name the library
    /// declares as a variable gets that type.
    pub data: BTreeMap<u64, Type>,
    /// What the built-in type libraries declared in `lib`, so lists of the
    /// analyst's own types can leave it out.
    pub library: library::Applied,
    /// Function -> addresses of definitions the analyst split from the
    /// variable they would otherwise join.
    pub splits: BTreeMap<u64, std::collections::BTreeSet<u64>>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Local {
    pub name: Option<String>,
    pub ty: Option<Type>,
    /// Another variable this one is the same as, by its key.
    pub map: Option<String>,
}

impl Typing {
    pub fn new(target: Target) -> Typing {
        Typing {
            lib: Types::new(target),
            ..Typing::default()
        }
    }

    /// Nothing has been declared or applied.
    pub fn is_empty(&self) -> bool {
        self.lib.is_empty()
            && self.signatures.is_empty()
            && self.locals.is_empty()
            && self.data.is_empty()
    }
}

#[cfg(test)]
mod tests;
