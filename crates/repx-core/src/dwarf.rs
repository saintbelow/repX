//! DWARF debug information (versions 4 and 5), as a compiler's `-g` leaves
//! it: functions with their parameters and source lines, the types they use,
//! globals, inlined calls, and the line table. repX reads it into the
//! analysis, as IDA's DWARF plugin and Ghidra's DWARF analyzer do, so
//! pseudo-C gets parameter names and types and the listing its source lines.
//!
//! Read from linked ELF files (programs and libraries), whose debug sections
//! need no relocation. Everything is bounds-checked: damaged information is
//! left out, not trusted.

use crate::image::Image;
use std::collections::{BTreeMap, HashMap};

// ---- what is read ----

#[derive(Debug, Clone, Default)]
pub struct Debug {
    pub units: Vec<Unit>,
    pub functions: Vec<Func>,
    pub globals: Vec<Var>,
    /// Every type, by index; [`TypeRef`] points here.
    pub types: Vec<Ty>,
    /// The line table, sorted by address.
    pub lines: Vec<Line>,
    pub files: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub struct Unit {
    pub name: String,
    pub producer: String,
    pub language: u64,
    pub version: u16,
    pub low: u64,
    pub high: u64,
}

pub type TypeRef = Option<usize>;

#[derive(Debug, Clone)]
pub enum Ty {
    Base {
        name: String,
        size: u64,
    },
    Pointer(TypeRef),
    Reference(TypeRef),
    Const(TypeRef),
    Volatile(TypeRef),
    Restrict(TypeRef),
    Typedef {
        name: String,
        of: TypeRef,
    },
    Record {
        kind: &'static str,
        name: String,
        size: u64,
        members: Vec<Member>,
    },
    Enum {
        name: String,
        size: u64,
        values: Vec<(String, i64)>,
    },
    Array {
        of: TypeRef,
        dims: Vec<Option<u64>>,
    },
    Function {
        ret: TypeRef,
        params: Vec<TypeRef>,
        variadic: bool,
    },
    Unknown,
}

#[derive(Debug, Clone)]
pub struct Member {
    pub name: String,
    pub ty: TypeRef,
    pub offset: u64,
    /// Bits, for a bit-field.
    pub bits: Option<u64>,
}

#[derive(Debug, Clone, Default)]
pub struct Func {
    pub addr: u64,
    pub end: u64,
    pub name: String,
    /// The linker's name, for C++ and Rust: mangled.
    pub linkage: Option<String>,
    pub file: String,
    pub line: u64,
    pub ret: TypeRef,
    pub params: Vec<Var>,
    pub locals: Vec<Var>,
    pub variadic: bool,
    pub external: bool,
    /// Calls the compiler inlined here.
    pub inlined: Vec<Inlined>,
}

#[derive(Debug, Clone, Default)]
pub struct Var {
    pub name: String,
    pub ty: TypeRef,
    /// A global's address, from its location.
    pub addr: Option<u64>,
    pub file: String,
    pub line: u64,
}

#[derive(Debug, Clone, Default)]
pub struct Inlined {
    pub name: String,
    pub ranges: Vec<(u64, u64)>,
    pub file: String,
    pub line: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Line {
    pub addr: u64,
    pub file: u32,
    pub line: u32,
    pub column: u16,
    pub stmt: bool,
}

// ---- reading bytes ----

#[derive(Clone, Copy)]
struct R<'a> {
    d: &'a [u8],
    at: usize,
    big: bool,
}

impl<'a> R<'a> {
    fn new(d: &'a [u8], at: usize, big: bool) -> Self {
        R { d, at, big }
    }
    fn bytes(&mut self, n: usize) -> Option<&'a [u8]> {
        let s = self.d.get(self.at..self.at.checked_add(n)?)?;
        self.at += n;
        Some(s)
    }
    fn u8(&mut self) -> Option<u8> {
        Some(self.bytes(1)?[0])
    }
    fn uint(&mut self, n: usize) -> Option<u64> {
        let b = self.bytes(n)?;
        let mut v = 0u64;
        for k in 0..n {
            let byte = if self.big { b[k] } else { b[n - 1 - k] };
            v = v << 8 | byte as u64;
        }
        Some(v)
    }
    fn u16(&mut self) -> Option<u16> {
        self.uint(2).map(|v| v as u16)
    }
    fn u32(&mut self) -> Option<u32> {
        self.uint(4).map(|v| v as u32)
    }
    fn u64(&mut self) -> Option<u64> {
        self.uint(8)
    }
    fn uleb(&mut self) -> Option<u64> {
        let (mut v, mut shift) = (0u64, 0u32);
        loop {
            let b = self.u8()?;
            if shift < 64 {
                v |= ((b & 0x7f) as u64) << shift;
            }
            shift += 7;
            if b & 0x80 == 0 {
                return Some(v);
            }
            if shift > 70 {
                return None;
            }
        }
    }
    fn sleb(&mut self) -> Option<i64> {
        let (mut v, mut shift) = (0i64, 0u32);
        loop {
            let b = self.u8()?;
            if shift < 64 {
                v |= ((b & 0x7f) as i64) << shift;
            }
            shift += 7;
            if b & 0x80 == 0 {
                if shift < 64 && b & 0x40 != 0 {
                    v |= -1i64 << shift;
                }
                return Some(v);
            }
            if shift > 70 {
                return None;
            }
        }
    }
    fn cstr(&mut self) -> Option<String> {
        let rest = self.d.get(self.at..)?;
        let n = rest.iter().position(|&c| c == 0)?;
        self.at += n + 1;
        Some(String::from_utf8_lossy(&rest[..n]).into_owned())
    }
    /// A section offset: 4 bytes in 32-bit DWARF, 8 in 64-bit.
    fn off(&mut self, wide: bool) -> Option<u64> {
        if wide {
            self.u64()
        } else {
            self.u32().map(u64::from)
        }
    }
}

fn cstr_at(d: &[u8], at: u64) -> Option<String> {
    let mut r = R::new(d, usize::try_from(at).ok()?, false);
    r.cstr()
}

// ---- sections ----

struct Sections<'a> {
    info: &'a [u8],
    abbrev: &'a [u8],
    str_: &'a [u8],
    line_str: &'a [u8],
    str_offsets: &'a [u8],
    addr: &'a [u8],
    line: &'a [u8],
    rnglists: &'a [u8],
    ranges: &'a [u8],
    big: bool,
}

fn sections(im: &Image) -> Option<Sections<'_>> {
    let get = |n: &str| -> &[u8] {
        im.program
            .sections
            .iter()
            .find(|s| s.name == n)
            .and_then(|s| {
                let o = usize::try_from(s.offset).ok()?;
                im.data
                    .get(o..o.checked_add(usize::try_from(s.size).ok()?)?)
            })
            .unwrap_or(&[])
    };
    let info = get(".debug_info");
    if info.is_empty() {
        return None;
    }
    Some(Sections {
        info,
        abbrev: get(".debug_abbrev"),
        str_: get(".debug_str"),
        line_str: get(".debug_line_str"),
        str_offsets: get(".debug_str_offsets"),
        addr: get(".debug_addr"),
        line: get(".debug_line"),
        rnglists: get(".debug_rnglists"),
        ranges: get(".debug_ranges"),
        big: im.program.endianness == crate::arch::Endianness::Big,
    })
}

// ---- abbreviations and DIEs ----

#[derive(Clone)]
struct Abbrev {
    tag: u64,
    children: bool,
    attrs: Vec<(u64, u64, i64)>,
}

fn abbrevs(d: &[u8], at: u64) -> HashMap<u64, Abbrev> {
    let mut m = HashMap::new();
    let Ok(at) = usize::try_from(at) else {
        return m;
    };
    let mut r = R::new(d, at, false);
    while m.len() < 1 << 16 {
        let Some(code) = r.uleb() else { break };
        if code == 0 {
            break;
        }
        let (Some(tag), Some(ch)) = (r.uleb(), r.u8()) else {
            break;
        };
        let mut attrs = Vec::new();
        loop {
            let (Some(name), Some(form)) = (r.uleb(), r.uleb()) else {
                return m;
            };
            if name == 0 && form == 0 {
                break;
            }
            let implicit = if form == 0x21 {
                r.sleb().unwrap_or(0)
            } else {
                0
            };
            attrs.push((name, form, implicit));
            if attrs.len() > 512 {
                return m;
            }
        }
        m.insert(
            code,
            Abbrev {
                tag,
                children: ch != 0,
                attrs,
            },
        );
    }
    m
}

#[derive(Clone, Debug)]
enum Val {
    U(u64),
    I(i64),
    Str(String),
    StrX(u64),
    Addr(u64),
    AddrX(u64),
    /// A reference to another DIE, as an offset in .debug_info.
    Ref(u64),
    Block(Vec<u8>),
    Flag(bool),
    Sec(u64),
    RngX(u64),
    LocX,
}

#[derive(Clone, Debug)]
struct Die {
    off: u64,
    tag: u64,
    attrs: Vec<(u64, Val)>,
    parent: Option<usize>,
    children: Vec<usize>,
}

impl Die {
    fn get(&self, a: u64) -> Option<&Val> {
        self.attrs.iter().find(|x| x.0 == a).map(|x| &x.1)
    }
}

struct UnitCx {
    version: u16,
    addr_size: u8,
    wide: bool,
    start: u64,
    str_offsets_base: u64,
    addr_base: u64,
    rnglists_base: u64,
}

fn read_val(r: &mut R, form: u64, implicit: i64, u: &UnitCx, s: &Sections) -> Option<Val> {
    Some(match form {
        0x01 => Val::Addr(r.uint(u.addr_size as usize)?),
        0x0b => Val::U(r.u8()? as u64),
        0x05 => Val::U(r.u16()? as u64),
        0x06 => Val::U(r.u32()? as u64),
        0x07 => Val::U(r.u64()?),
        0x1e => {
            r.bytes(16)?;
            Val::U(0)
        }
        0x0d => Val::I(r.sleb()?),
        0x0f => Val::U(r.uleb()?),
        0x08 => Val::Str(r.cstr()?),
        0x0e => Val::Str(cstr_at(s.str_, r.off(u.wide)?)?),
        0x1f => Val::Str(cstr_at(s.line_str, r.off(u.wide)?)?),
        0x1a => Val::StrX(r.uleb()?),
        0x25 => Val::StrX(r.u8()? as u64),
        0x26 => Val::StrX(r.u16()? as u64),
        0x27 => Val::StrX(r.uint(3)?),
        0x28 => Val::StrX(r.u32()? as u64),
        0x1b => Val::AddrX(r.uleb()?),
        0x29 => Val::AddrX(r.u8()? as u64),
        0x2a => Val::AddrX(r.u16()? as u64),
        0x2b => Val::AddrX(r.uint(3)?),
        0x2c => Val::AddrX(r.u32()? as u64),
        0x11 => Val::Ref(u.start + r.u8()? as u64),
        0x12 => Val::Ref(u.start + r.u16()? as u64),
        0x13 => Val::Ref(u.start + r.u32()? as u64),
        0x14 => Val::Ref(u.start + r.u64()?),
        0x15 => Val::Ref(u.start + r.uleb()?),
        0x10 => Val::Ref(if u.version <= 2 {
            r.uint(u.addr_size as usize)?
        } else {
            r.off(u.wide)?
        }),
        0x20 => Val::U(r.u64()?),
        0x17 => Val::Sec(r.off(u.wide)?),
        0x18 => {
            let n = r.uleb()? as usize;
            Val::Block(r.bytes(n)?.to_vec())
        }
        0x0a => {
            let n = r.u8()? as usize;
            Val::Block(r.bytes(n)?.to_vec())
        }
        0x03 => {
            let n = r.u16()? as usize;
            Val::Block(r.bytes(n)?.to_vec())
        }
        0x04 => {
            let n = r.u32()? as usize;
            Val::Block(r.bytes(n)?.to_vec())
        }
        0x09 => {
            let n = r.uleb()? as usize;
            Val::Block(r.bytes(n)?.to_vec())
        }
        0x0c => Val::Flag(r.u8()? != 0),
        0x19 => Val::Flag(true),
        0x21 => Val::I(implicit),
        0x23 => Val::RngX(r.uleb()?),
        0x22 => {
            r.uleb()?;
            Val::LocX
        }
        _ => return None,
    })
}

// ---- the whole read ----

/// Read a file's DWARF, if it has any this reader can follow.
pub fn read(im: &Image) -> Option<Debug> {
    let s = sections(im)?;
    let mut out = Debug::default();
    let mut r = R::new(s.info, 0, s.big);
    let mut file_base = 0usize;
    for _ in 0..100_000 {
        if r.at >= s.info.len() {
            break;
        }
        let start = r.at as u64;
        let Some(mut len) = r.u32().map(u64::from) else {
            break;
        };
        let wide = len == 0xffff_ffff;
        if wide {
            len = r.u64()?;
        }
        let body = r.at;
        let Some(end) = body
            .checked_add(usize::try_from(len).ok()?)
            .filter(|&e| e <= s.info.len())
        else {
            break;
        };
        let unit = read_unit(&s, start, wide, body, end, &mut out, file_base);
        if let Some(n) = unit {
            file_base += n;
        }
        r.at = end;
    }
    out.lines.sort_by_key(|l| l.addr);
    out.functions.sort_by_key(|f| f.addr);
    (!out.functions.is_empty() || !out.types.is_empty()).then_some(out)
}

/// One compile unit; returns how many files its line table added.
fn read_unit(
    s: &Sections,
    start: u64,
    wide: bool,
    body: usize,
    end: usize,
    out: &mut Debug,
    file_base: usize,
) -> Option<usize> {
    let mut r = R::new(&s.info[..end], body, s.big);
    let version = r.u16()?;
    let (abbrev_off, addr_size, kind) = if version >= 5 {
        let kind = r.u8()?;
        let size = r.u8()?;
        (r.off(wide)?, size, kind)
    } else {
        let off = r.off(wide)?;
        (off, r.u8()?, 1)
    };
    // Only full compile units: not type, skeleton or split ones.
    if !(2..=5).contains(&version) || kind != 1 || !(addr_size == 4 || addr_size == 8) {
        return None;
    }
    let ab = abbrevs(s.abbrev, abbrev_off);
    let mut u = UnitCx {
        version,
        addr_size,
        wide,
        start,
        str_offsets_base: 8,
        addr_base: 8,
        rnglists_base: 12,
    };
    // DIEs, as a tree.
    let mut dies: Vec<Die> = Vec::new();
    let mut stack: Vec<usize> = Vec::new();
    while r.at < end && dies.len() < 1 << 20 {
        let off = r.at as u64;
        let Some(code) = r.uleb() else { break };
        if code == 0 {
            stack.pop();
            continue;
        }
        let Some(a) = ab.get(&code) else { break };
        let mut attrs = Vec::with_capacity(a.attrs.len());
        for &(name, form, implicit) in &a.attrs {
            let form = if form == 0x16 { r.uleb()? } else { form };
            let v = read_val(&mut r, form, implicit, &u, s)?;
            attrs.push((name, v));
        }
        let parent = stack.last().copied();
        let i = dies.len();
        dies.push(Die {
            off,
            tag: a.tag,
            attrs,
            parent,
            children: Vec::new(),
        });
        if let Some(p) = parent {
            dies[p].children.push(i);
        }
        if dies.len() == 1 {
            // The unit's bases, which later forms count from.
            let d = &dies[0];
            if let Some(Val::Sec(v)) = d.get(0x72) {
                u.str_offsets_base = *v;
            }
            if let Some(Val::Sec(v)) = d.get(0x73) {
                u.addr_base = *v;
            }
            if let Some(Val::Sec(v)) = d.get(0x74) {
                u.rnglists_base = *v;
            }
        }
        if a.children {
            stack.push(i);
        }
    }
    let cx = Cx {
        s,
        u: &u,
        dies: &dies,
        by_off: dies.iter().enumerate().map(|(i, d)| (d.off, i)).collect(),
    };
    let cu = dies.first()?;
    let (low, high) = cx.pc_range(cu);
    // The line table: files for decl_file, and rows.
    let files = match cu.get(0x10) {
        Some(Val::Sec(o)) | Some(Val::U(o)) => {
            line_program(s, *o, version, &mut out.lines, file_base as u32)
        }
        _ => Vec::new(),
    };
    let nfiles = files.len();
    out.files.extend(files.iter().cloned());
    // DWARF 5 counts files from 0, earlier versions from 1.
    let file_no = |v: Option<&Val>| -> String {
        match v {
            Some(Val::U(k)) => {
                let k = if version >= 5 {
                    *k as usize
                } else {
                    (*k as usize).saturating_sub(1)
                };
                files.get(k).cloned().unwrap_or_default()
            }
            _ => String::new(),
        }
    };
    let file_of = |d: &Die| -> String { file_no(d.get(0x3a)) };
    out.units.push(Unit {
        name: cx.str_(cu, 0x03).unwrap_or_default(),
        producer: cx.str_(cu, 0x25).unwrap_or_default(),
        language: cx.u(cu, 0x13).unwrap_or(0),
        version,
        low,
        high,
    });
    // Types: one entry for every type DIE of the unit.
    let type_base = out.types.len();
    let mut tmap: HashMap<u64, usize> = HashMap::new();
    let type_tags = [
        0x24, 0x0f, 0x10, 0x42, 0x26, 0x35, 0x37, 0x16, 0x13, 0x17, 0x02, 0x04, 0x01, 0x15, 0x3b,
    ];
    for d in dies.iter().filter(|d| type_tags.contains(&d.tag)) {
        tmap.insert(d.off, type_base + tmap.len());
    }
    let tref = |d: &Die| -> TypeRef {
        match d.get(0x49) {
            Some(Val::Ref(o)) => tmap.get(o).copied(),
            _ => None,
        }
    };
    let mut new_types = vec![Ty::Unknown; tmap.len()];
    for d in dies.iter().filter(|d| type_types(d.tag)) {
        let Some(&k) = tmap.get(&d.off) else { continue };
        let name = cx.str_(d, 0x03).unwrap_or_default();
        let size = cx.u(d, 0x0b).unwrap_or(0);
        new_types[k - type_base] = match d.tag {
            0x24 => Ty::Base { name, size },
            0x3b => Ty::Base {
                name: if name.is_empty() { "void".into() } else { name },
                size: 0,
            },
            0x0f => Ty::Pointer(tref(d)),
            0x10 | 0x42 => Ty::Reference(tref(d)),
            0x26 => Ty::Const(tref(d)),
            0x35 => Ty::Volatile(tref(d)),
            0x37 => Ty::Restrict(tref(d)),
            0x16 => Ty::Typedef { name, of: tref(d) },
            0x13 | 0x17 | 0x02 => {
                let members = d
                    .children
                    .iter()
                    .map(|&c| &dies[c])
                    .filter(|m| m.tag == 0x0d)
                    .map(|m| {
                        // A bit-field's offset is its data_bit_offset, in bits.
                        let bits = cx.u(m, 0x0d);
                        let offset = match m.get(0x38) {
                            Some(Val::U(v)) => *v,
                            Some(Val::I(v)) => *v as u64,
                            _ => cx.u(m, 0x6b).map_or(0, |b| b / 8),
                        };
                        Member {
                            name: cx.str_(m, 0x03).unwrap_or_default(),
                            ty: tref(m),
                            offset,
                            bits,
                        }
                    })
                    .collect();
                let kind = match d.tag {
                    0x17 => "union",
                    0x02 => "class",
                    _ => "struct",
                };
                Ty::Record {
                    kind,
                    name,
                    size,
                    members,
                }
            }
            0x04 => Ty::Enum {
                name,
                size,
                values: d
                    .children
                    .iter()
                    .map(|&c| &dies[c])
                    .filter(|e| e.tag == 0x28)
                    .map(|e| {
                        let v = match e.get(0x1c) {
                            Some(Val::I(v)) => *v,
                            Some(Val::U(v)) => *v as i64,
                            _ => 0,
                        };
                        (cx.str_(e, 0x03).unwrap_or_default(), v)
                    })
                    .collect(),
            },
            0x01 => Ty::Array {
                of: tref(d),
                dims: d
                    .children
                    .iter()
                    .map(|&c| &dies[c])
                    .filter(|e| e.tag == 0x21)
                    .map(|e| cx.u(e, 0x37).or_else(|| cx.u(e, 0x2f).map(|u| u + 1)))
                    .collect(),
            },
            0x15 => Ty::Function {
                ret: tref(d),
                params: d
                    .children
                    .iter()
                    .map(|&c| &dies[c])
                    .filter(|e| e.tag == 0x05)
                    .map(&tref)
                    .collect(),
                variadic: d.children.iter().any(|&c| dies[c].tag == 0x18),
            },
            _ => Ty::Unknown,
        };
    }
    out.types.extend(new_types);
    // Functions: subprograms with code, named from themselves or their
    // abstract origin or specification.
    let origin = |d: &Die| -> Option<&Die> {
        let o = match d.get(0x31).or_else(|| d.get(0x47)) {
            Some(Val::Ref(o)) => *o,
            _ => return None,
        };
        cx.by_off.get(&o).map(|&i| &dies[i])
    };
    let named = |d: &Die| -> Option<String> {
        cx.str_(d, 0x03)
            .or_else(|| origin(d).and_then(|o| cx.str_(o, 0x03)))
    };
    for (i, d) in dies.iter().enumerate().filter(|(_, d)| d.tag == 0x2e) {
        let (lo, hi) = cx.pc_range(d);
        if lo == 0 && hi == 0 {
            continue;
        }
        let o = origin(d);
        let src = |a: u64| d.get(a).is_some();
        let decl = if src(0x3a) { d } else { o.unwrap_or(d) };
        let mut f = Func {
            addr: lo,
            end: hi,
            name: named(d).unwrap_or_default(),
            linkage: cx
                .str_(d, 0x6e)
                .or_else(|| cx.str_(d, 0x2007))
                .or_else(|| o.and_then(|o| cx.str_(o, 0x6e))),
            file: file_of(decl),
            line: cx.u(decl, 0x3b).unwrap_or(0),
            ret: tref(decl),
            external: matches!(decl.get(0x3f), Some(Val::Flag(true))),
            ..Func::default()
        };
        // Parameters from this DIE, or its origin's where it has none.
        let kids = |x: &Die| -> Vec<usize> { x.children.clone() };
        let mut params: Vec<&Die> = kids(d)
            .iter()
            .map(|&c| &dies[c])
            .filter(|c| c.tag == 0x05)
            .collect();
        if params.is_empty() {
            if let Some(o) = o {
                params = kids(o)
                    .iter()
                    .map(|&c| &dies[c])
                    .filter(|c| c.tag == 0x05)
                    .collect();
            }
        }
        for p in params {
            let po = origin(p).unwrap_or(p);
            f.params.push(Var {
                name: cx
                    .str_(p, 0x03)
                    .or_else(|| cx.str_(po, 0x03))
                    .unwrap_or_default(),
                ty: tref(p).or_else(|| tref(po)),
                addr: None,
                file: file_of(po),
                line: cx.u(po, 0x3b).unwrap_or(0),
            });
        }
        f.variadic = kids(decl).iter().any(|&c| dies[c].tag == 0x18);
        // Locals and inlined calls anywhere inside it.
        let mut todo: Vec<usize> = dies[i].children.clone();
        while let Some(c) = todo.pop() {
            let x = &dies[c];
            match x.tag {
                0x34 => {
                    let xo = origin(x).unwrap_or(x);
                    let addr = cx.location_addr(x);
                    f.locals.push(Var {
                        name: named(x).unwrap_or_default(),
                        ty: tref(x).or_else(|| tref(xo)),
                        addr,
                        file: file_of(xo),
                        line: cx.u(xo, 0x3b).unwrap_or(0),
                    });
                }
                0x1d => {
                    let ranges = cx.ranges(x);
                    let file = file_no(x.get(0x58));
                    f.inlined.push(Inlined {
                        name: named(x).unwrap_or_default(),
                        ranges,
                        file,
                        line: cx.u(x, 0x59).unwrap_or(0),
                    });
                    todo.extend(x.children.iter().copied());
                }
                0x0b => todo.extend(x.children.iter().copied()),
                _ => {}
            }
        }
        f.locals.sort_by(|a, b| a.name.cmp(&b.name));
        f.inlined
            .sort_by_key(|x| x.ranges.first().map_or(0, |r| r.0));
        out.functions.push(f);
    }
    // Globals: variables at the unit's top level with an address.
    for d in dies.iter().filter(|d| d.tag == 0x34 && d.parent == Some(0)) {
        let Some(addr) = cx.location_addr(d) else {
            continue;
        };
        let spec = origin(d).unwrap_or(d);
        out.globals.push(Var {
            name: named(d).unwrap_or_default(),
            ty: tref(d).or_else(|| tref(spec)),
            addr: Some(addr),
            file: file_of(spec),
            line: cx.u(spec, 0x3b).unwrap_or(0),
        });
    }
    Some(nfiles)
}

fn type_types(tag: u64) -> bool {
    matches!(
        tag,
        0x24 | 0x0f
            | 0x10
            | 0x42
            | 0x26
            | 0x35
            | 0x37
            | 0x16
            | 0x13
            | 0x17
            | 0x02
            | 0x04
            | 0x01
            | 0x15
            | 0x3b
    )
}

struct Cx<'a> {
    s: &'a Sections<'a>,
    u: &'a UnitCx,
    dies: &'a [Die],
    by_off: HashMap<u64, usize>,
}

impl Cx<'_> {
    fn str_(&self, d: &Die, a: u64) -> Option<String> {
        match d.get(a)? {
            Val::Str(s) => Some(s.clone()),
            Val::StrX(k) => {
                let w = if self.u.wide { 8 } else { 4 };
                let at = self.u.str_offsets_base.checked_add(k.checked_mul(w)?)?;
                let mut r = R::new(self.s.str_offsets, usize::try_from(at).ok()?, self.s.big);
                let off = r.off(self.u.wide)?;
                cstr_at(self.s.str_, off)
            }
            _ => None,
        }
    }
    fn u(&self, d: &Die, a: u64) -> Option<u64> {
        match d.get(a)? {
            Val::U(v) => Some(*v),
            Val::I(v) if *v >= 0 => Some(*v as u64),
            _ => None,
        }
    }
    fn addrx(&self, k: u64) -> Option<u64> {
        let at = self
            .u
            .addr_base
            .checked_add(k.checked_mul(self.u.addr_size as u64)?)?;
        let mut r = R::new(self.s.addr, usize::try_from(at).ok()?, self.s.big);
        r.uint(self.u.addr_size as usize)
    }
    fn addr(&self, d: &Die, a: u64) -> Option<u64> {
        match d.get(a)? {
            Val::Addr(v) => Some(*v),
            Val::AddrX(k) => self.addrx(*k),
            _ => None,
        }
    }
    /// low_pc to high_pc; high_pc is an address or a length.
    fn pc_range(&self, d: &Die) -> (u64, u64) {
        let Some(lo) = self.addr(d, 0x11) else {
            return self.ranges(d).iter().fold((0, 0), |(a, b), r| {
                if a == 0 {
                    *r
                } else {
                    (a.min(r.0), b.max(r.1))
                }
            });
        };
        let hi = match d.get(0x12) {
            Some(Val::Addr(v)) => *v,
            Some(Val::AddrX(k)) => self.addrx(*k).unwrap_or(lo),
            Some(Val::U(n)) => lo.wrapping_add(*n),
            _ => lo,
        };
        (lo, hi)
    }
    /// The address ranges of a DIE: low_pc/high_pc, or DW_AT_ranges.
    fn ranges(&self, d: &Die) -> Vec<(u64, u64)> {
        if self.addr(d, 0x11).is_some() {
            let (lo, hi) = self.pc_range(d);
            return vec![(lo, hi)];
        }
        let base = self
            .dies
            .first()
            .and_then(|cu| self.addr(cu, 0x11))
            .unwrap_or(0);
        let w = self.u.addr_size as usize;
        match d.get(0x55) {
            Some(Val::RngX(k)) => {
                let wbytes = if self.u.wide { 8 } else { 4 };
                let Some(at) = self.u.rnglists_base.checked_add(k * wbytes) else {
                    return Vec::new();
                };
                let mut r = R::new(self.s.rnglists, at as usize, self.s.big);
                let Some(off) = r.off(self.u.wide) else {
                    return Vec::new();
                };
                self.rnglist(self.u.rnglists_base + off, base)
            }
            Some(Val::Sec(o)) if self.u.version >= 5 => self.rnglist(*o, base),
            Some(Val::Sec(o)) => {
                // DWARF 4: pairs of addresses, a base selector, then 0, 0.
                let mut out = Vec::new();
                let mut b = base;
                let mut r = R::new(self.s.ranges, *o as usize, self.s.big);
                for _ in 0..4096 {
                    let (Some(x), Some(y)) = (r.uint(w), r.uint(w)) else {
                        break;
                    };
                    if x == 0 && y == 0 {
                        break;
                    }
                    let all = if w == 8 { u64::MAX } else { u32::MAX as u64 };
                    if x == all {
                        b = y;
                    } else {
                        out.push((b.wrapping_add(x), b.wrapping_add(y)));
                    }
                }
                out
            }
            _ => Vec::new(),
        }
    }
    fn rnglist(&self, at: u64, mut base: u64) -> Vec<(u64, u64)> {
        let w = self.u.addr_size as usize;
        let mut r = R::new(self.s.rnglists, at as usize, self.s.big);
        let mut out = Vec::new();
        for _ in 0..4096 {
            let Some(kind) = r.u8() else { break };
            let pair = match kind {
                0 => break,
                1 => {
                    base = r.uleb().and_then(|k| self.addrx(k)).unwrap_or(base);
                    None
                }
                2 => r
                    .uleb()
                    .zip(r.uleb())
                    .and_then(|(a, b)| Some((self.addrx(a)?, self.addrx(b)?))),
                3 => r
                    .uleb()
                    .zip(r.uleb())
                    .and_then(|(a, n)| self.addrx(a).map(|a| (a, a + n))),
                4 => r.uleb().zip(r.uleb()).map(|(a, b)| (base + a, base + b)),
                5 => {
                    base = r.uint(w).unwrap_or(base);
                    None
                }
                6 => r.uint(w).zip(r.uint(w)),
                7 => r.uint(w).zip(r.uleb()).map(|(a, n)| (a, a + n)),
                _ => break,
            };
            if let Some(p) = pair {
                out.push(p);
            }
        }
        out
    }
    /// A variable's address when its location is one: DW_OP_addr or addrx.
    fn location_addr(&self, d: &Die) -> Option<u64> {
        let Some(Val::Block(b)) = d.get(0x02) else {
            return None;
        };
        let mut r = R::new(b, 0, self.s.big);
        match r.u8()? {
            0x03 => r.uint(self.u.addr_size as usize),
            0xa1 | 0xfb => self.addrx(r.uleb()?),
            _ => None,
        }
    }
}

// ---- the line table ----

fn line_program(
    s: &Sections,
    at: u64,
    unit_version: u16,
    out: &mut Vec<Line>,
    file_base: u32,
) -> Vec<String> {
    let mut files = Vec::new();
    let Ok(at) = usize::try_from(at) else {
        return files;
    };
    let mut r = R::new(s.line, at, s.big);
    let Some(mut len) = r.u32().map(u64::from) else {
        return files;
    };
    let wide = len == 0xffff_ffff;
    if wide {
        len = match r.u64() {
            Some(v) => v,
            None => return files,
        };
    }
    let Some(end) = usize::try_from(len)
        .ok()
        .and_then(|l| r.at.checked_add(l))
        .filter(|&e| e <= s.line.len())
    else {
        return files;
    };
    let r = &mut R::new(&s.line[..end], r.at, s.big);
    let read = (|| -> Option<()> {
        let version = r.u16()?;
        if version >= 5 {
            r.u8()?;
            r.u8()?;
        }
        let header_len = r.off(wide)?;
        let program = r.at.checked_add(usize::try_from(header_len).ok()?)?;
        let min_inst = r.u8()?.max(1) as u64;
        if version >= 4 {
            r.u8()?;
        }
        let default_stmt = r.u8()? != 0;
        let line_base = r.u8()? as i8 as i64;
        let line_range = r.u8()?.max(1) as u64;
        let opcode_base = r.u8()?;
        let mut lengths = Vec::new();
        for _ in 1..opcode_base {
            lengths.push(r.u8()?);
        }
        let mut dirs: Vec<String> = Vec::new();
        if version >= 5 {
            let dir_forms = entry_formats(r)?;
            let n = r.uleb()?;
            for _ in 0..n.min(4096) {
                let (path, _) = entry(r, &dir_forms, wide, s)?;
                dirs.push(path);
            }
            let file_forms = entry_formats(r)?;
            let n = r.uleb()?;
            for _ in 0..n.min(65536) {
                let (path, dir) = entry(r, &file_forms, wide, s)?;
                files.push(join(
                    dirs.get(dir as usize).map_or("", String::as_str),
                    &path,
                ));
            }
        } else {
            dirs.push(String::new());
            loop {
                let d = r.cstr()?;
                if d.is_empty() {
                    break;
                }
                dirs.push(d);
            }
            loop {
                let f = r.cstr()?;
                if f.is_empty() {
                    break;
                }
                let dir = r.uleb()?;
                r.uleb()?;
                r.uleb()?;
                files.push(join(dirs.get(dir as usize).map_or("", String::as_str), &f));
            }
        }
        let _ = unit_version;
        r.at = program;
        // The state machine. File numbers become indexes into Debug::files.
        let first = if version >= 5 { 0 } else { 1 };
        let reset = |default_stmt| (0u64, 1u64 as i64, 1i64, 0u64, default_stmt);
        let (mut addr, mut file, mut line, mut col, mut stmt) = reset(default_stmt);
        let emit = |out: &mut Vec<Line>, addr: u64, file: i64, line: i64, col: u64, stmt: bool| {
            if out.len() < 1 << 22 {
                out.push(Line {
                    addr,
                    file: file_base + (file - first).max(0) as u32,
                    line: line.clamp(0, u32::MAX as i64) as u32,
                    column: col.min(u16::MAX as u64) as u16,
                    stmt,
                });
            }
        };
        while r.at < end {
            let op = r.u8()?;
            if op >= opcode_base {
                let adj = (op - opcode_base) as u64;
                addr = addr.wrapping_add((adj / line_range) * min_inst);
                line += line_base + (adj % line_range) as i64;
                emit(out, addr, file, line, col, stmt);
                continue;
            }
            match op {
                0 => {
                    let n = r.uleb()? as usize;
                    let next = r.at.checked_add(n)?;
                    match r.u8()? {
                        1 => {
                            emit(out, addr, file, line, col, stmt);
                            (addr, file, line, col, stmt) = reset(default_stmt);
                        }
                        2 => addr = r.uint(n.saturating_sub(1).clamp(1, 8))?,
                        _ => {}
                    }
                    r.at = next;
                }
                1 => emit(out, addr, file, line, col, stmt),
                2 => addr = addr.wrapping_add(r.uleb()? * min_inst),
                3 => line += r.sleb()?,
                4 => file = r.uleb()? as i64,
                5 => col = r.uleb()?,
                6 => stmt = !stmt,
                7 | 10 | 11 => {}
                8 => addr = addr.wrapping_add(((255 - opcode_base as u64) / line_range) * min_inst),
                9 => addr = addr.wrapping_add(r.u16()? as u64),
                12 => {
                    r.uleb()?;
                }
                _ => {
                    for _ in 0..*lengths.get(op as usize - 1).unwrap_or(&0) {
                        r.uleb()?;
                    }
                }
            }
        }
        Some(())
    })();
    let _ = read;
    files
}

fn join(dir: &str, file: &str) -> String {
    if dir.is_empty() || file.starts_with('/') {
        file.to_string()
    } else if dir.ends_with('/') {
        format!("{dir}{file}")
    } else {
        format!("{dir}/{file}")
    }
}

fn entry_formats(r: &mut R) -> Option<Vec<(u64, u64)>> {
    let n = r.u8()?;
    let mut v = Vec::new();
    for _ in 0..n {
        v.push((r.uleb()?, r.uleb()?));
    }
    Some(v)
}

/// One directory or file entry of a DWARF 5 line table: (path, directory).
fn entry(r: &mut R, forms: &[(u64, u64)], wide: bool, s: &Sections) -> Option<(String, u64)> {
    let (mut path, mut dir) = (String::new(), 0);
    for &(what, form) in forms {
        match (what, form) {
            (1, 0x08) => path = r.cstr()?,
            (1, 0x1f) => path = cstr_at(s.line_str, r.off(wide)?)?,
            (1, 0x0e) => path = cstr_at(s.str_, r.off(wide)?)?,
            (2, 0x0b) => dir = r.u8()? as u64,
            (2, 0x05) => dir = r.u16()? as u64,
            (2, 0x0f) => dir = r.uleb()?,
            (_, 0x1e) => {
                r.bytes(16)?;
            }
            (_, 0x0f) => {
                r.uleb()?;
            }
            (_, 0x0b) => {
                r.u8()?;
            }
            (_, 0x05) => {
                r.u16()?;
            }
            (_, 0x06) => {
                r.u32()?;
            }
            (_, 0x07) => {
                r.u64()?;
            }
            (_, 0x08) => {
                r.cstr()?;
            }
            (_, 0x1f) | (_, 0x0e) => {
                r.off(wide)?;
            }
            (_, 0x09) => {
                let n = r.uleb()? as usize;
                r.bytes(n)?;
            }
            _ => return None,
        }
    }
    Some((path, dir))
}

// ---- as C ----

impl Debug {
    /// A type as C, around a declarator: `int (*f)(char)`, `long h[3]`.
    pub fn c_type(&self, t: TypeRef, decl: &str) -> String {
        self.c_type_depth(t, decl, 0)
    }

    fn c_type_depth(&self, t: TypeRef, decl: &str, depth: u32) -> String {
        let join = |base: &str, decl: &str| {
            if decl.is_empty() {
                base.to_string()
            } else {
                format!("{base} {decl}")
            }
        };
        if depth > 32 {
            return join("void", decl);
        }
        let Some(ty) = t.and_then(|k| self.types.get(k)) else {
            return join("void", decl);
        };
        match ty {
            Ty::Base { name, .. } => join(name, decl),
            // A typedef without a name stands for what it names.
            Ty::Typedef { name, of } if name.is_empty() => self.c_type_depth(*of, decl, depth + 1),
            Ty::Typedef { name, .. } => join(name, decl),
            Ty::Record { kind, name, .. } => join(
                &format!(
                    "{} {}",
                    if *kind == "class" { "struct" } else { kind },
                    if name.is_empty() { "anon" } else { name }
                ),
                decl,
            ),
            Ty::Enum { name, .. } => join(
                &format!("enum {}", if name.is_empty() { "anon" } else { name }),
                decl,
            ),
            Ty::Pointer(of) | Ty::Reference(of) => {
                let inner = match of.and_then(|k| self.types.get(k)) {
                    Some(Ty::Array { .. }) | Some(Ty::Function { .. }) => format!("(*{decl})"),
                    _ => format!("*{decl}"),
                };
                self.c_type_depth(*of, &inner, depth + 1)
            }
            Ty::Const(of) => match of.and_then(|k| self.types.get(k)) {
                Some(Ty::Pointer(_)) => {
                    self.c_type_depth(*of, format!("const {decl}").trim_end(), depth + 1)
                }
                _ => format!("const {}", self.c_type_depth(*of, decl, depth + 1)),
            },
            Ty::Volatile(of) => format!("volatile {}", self.c_type_depth(*of, decl, depth + 1)),
            Ty::Restrict(of) => self.c_type_depth(*of, decl, depth + 1),
            Ty::Array { of, dims } => {
                let d: String = dims
                    .iter()
                    .map(|n| n.map_or("[]".to_string(), |n| format!("[{n}]")))
                    .collect();
                self.c_type_depth(*of, &format!("{decl}{d}"), depth + 1)
            }
            Ty::Function {
                ret,
                params,
                variadic,
            } => {
                let mut ps: Vec<String> = params
                    .iter()
                    .map(|p| self.c_type_depth(*p, "", depth + 1))
                    .collect();
                if *variadic {
                    ps.push("...".into());
                }
                if ps.is_empty() {
                    ps.push("void".into());
                }
                self.c_type_depth(*ret, &format!("{decl}({})", ps.join(", ")), depth + 1)
            }
            Ty::Unknown => join("void", decl),
        }
    }

    /// A function's prototype as C: `int packet_ok(const struct packet *p, int limit)`.
    pub fn prototype(&self, f: &Func) -> String {
        let mut ps: Vec<String> = f
            .params
            .iter()
            .enumerate()
            .map(|(k, p)| {
                let n = if p.name.is_empty() {
                    format!("a{}", k + 1)
                } else {
                    p.name.clone()
                };
                self.c_type(p.ty, &n)
            })
            .collect();
        if f.variadic {
            ps.push("...".into());
        }
        if ps.is_empty() {
            ps.push("void".into());
        }
        self.c_type(f.ret, &format!("{}({})", f.name, ps.join(", ")))
    }

    /// Every named structure, union, enum and typedef as C declarations, in
    /// an order C accepts: each after what it contains by value.
    pub fn declarations(&self) -> String {
        let mut out = String::new();
        let mut done: Vec<bool> = vec![false; self.types.len()];
        let mut seen_names: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
        for k in 0..self.types.len() {
            self.declare(k, &mut done, &mut out, &mut seen_names, 0);
        }
        out
    }

    fn declare(
        &self,
        k: usize,
        done: &mut Vec<bool>,
        out: &mut String,
        names: &mut std::collections::BTreeSet<String>,
        depth: u32,
    ) {
        if done[k] || depth > 64 {
            return;
        }
        done[k] = true;
        // What a type holds by value must be declared before it.
        let by_value = |t: TypeRef| -> Vec<usize> {
            let mut v = Vec::new();
            let mut cur = t;
            for _ in 0..16 {
                match cur.and_then(|x| self.types.get(x).map(|y| (x, y))) {
                    Some((x, Ty::Record { .. } | Ty::Enum { .. })) => {
                        v.push(x);
                        break;
                    }
                    Some((x, Ty::Typedef { of, .. })) => {
                        v.push(x);
                        cur = *of;
                    }
                    Some((_, Ty::Const(o) | Ty::Volatile(o) | Ty::Array { of: o, .. })) => cur = *o,
                    _ => break,
                }
            }
            v
        };
        match &self.types[k] {
            Ty::Record {
                kind,
                name,
                members,
                ..
            } if !name.is_empty() => {
                for m in members {
                    for x in by_value(m.ty) {
                        self.declare(x, done, out, names, depth + 1);
                    }
                }
                let kind = if *kind == "class" { "struct" } else { kind };
                if !names.insert(format!("{kind} {name}")) {
                    return;
                }
                out.push_str(&format!("{kind} {name} {{\n"));
                for m in members {
                    let bits = m.bits.map_or(String::new(), |b| format!(" : {b}"));
                    out.push_str(&format!("    {}{bits};\n", self.c_type(m.ty, &m.name)));
                }
                out.push_str("};\n");
            }
            Ty::Enum { name, values, .. } if !name.is_empty() => {
                if !names.insert(format!("enum {name}")) {
                    return;
                }
                let vs: Vec<String> = values.iter().map(|(n, v)| format!("{n} = {v}")).collect();
                out.push_str(&format!("enum {name} {{ {} }};\n", vs.join(", ")));
            }
            Ty::Typedef { name, of } if !name.is_empty() => {
                for x in by_value(*of) {
                    self.declare(x, done, out, names, depth + 1);
                }
                if !names.insert(format!("typedef {name}")) {
                    return;
                }
                out.push_str(&format!("typedef {};\n", self.c_type(*of, name)));
            }
            _ => {}
        }
    }

    /// The source line of an address, as `file:line`.
    pub fn line_at(&self, addr: u64) -> Option<(&str, u32)> {
        let k = self.lines.partition_point(|l| l.addr <= addr);
        let l = self.lines.get(k.checked_sub(1)?)?;
        Some((self.files.get(l.file as usize)?.as_str(), l.line))
    }

    /// Where each statement starts: the rows a listing marks.
    pub fn statements(&self) -> BTreeMap<u64, (u32, u32)> {
        self.lines
            .iter()
            .filter(|l| l.stmt && l.line > 0)
            .map(|l| (l.addr, (l.file, l.line)))
            .collect()
    }
}
