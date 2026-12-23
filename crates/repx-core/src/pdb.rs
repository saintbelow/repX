//! Program databases (PDB, MSF 7.0), the debug information MSVC, clang-cl
//! and lld-link write beside a Windows program, read as IDA's PDB plugin and
//! Ghidra's PDB analyzer do: public symbols, functions with their prototypes
//! and parameter names, types, typedefs and globals.
//!
//! It is read into the same shape as DWARF ([`crate::dwarf::Debug`]), so a
//! program with a PDB gets what one with DWARF gets: names, prototypes in
//! pseudo-C and typed globals. Everything is bounds-checked; a damaged PDB
//! gives what reads and no more.

use crate::dwarf::{Debug, Func, Member, Ty, TypeRef, Unit, Var};
use crate::image::Image;
use std::collections::HashMap;

const MAGIC: &[u8] = b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0";

fn u16_(d: &[u8], o: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        d.get(o..o.checked_add(2)?)?.try_into().ok()?,
    ))
}
fn u32_(d: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        d.get(o..o.checked_add(4)?)?.try_into().ok()?,
    ))
}
fn cstr(d: &[u8], o: usize) -> Option<(String, usize)> {
    let rest = d.get(o..)?;
    let n = rest.iter().position(|&c| c == 0)?;
    Some((String::from_utf8_lossy(&rest[..n]).into_owned(), o + n + 1))
}

/// The streams of an MSF file.
struct Msf<'a> {
    d: &'a [u8],
    block: usize,
    streams: Vec<(u32, Vec<u32>)>,
}

impl<'a> Msf<'a> {
    fn open(d: &'a [u8]) -> Result<Msf<'a>, String> {
        if !d.starts_with(MAGIC) {
            return Err("not a PDB (MSF 7.00)".into());
        }
        let block = u32_(d, 32).ok_or("short header")? as usize;
        if !matches!(block, 512 | 1024 | 2048 | 4096 | 8192 | 16384 | 32768) {
            return Err(format!("block size {block} isn't one an MSF uses"));
        }
        let dir_bytes = u32_(d, 44).ok_or("short header")? as usize;
        let map = u32_(d, 52).ok_or("short header")? as usize;
        // The directory's blocks are listed in the block-map block.
        let n = dir_bytes.div_ceil(block);
        if n > block / 4 {
            return Err("directory too large".into());
        }
        let mut dir = Vec::with_capacity(dir_bytes);
        for k in 0..n {
            let b = u32_(d, map.checked_mul(block).ok_or("bad map")? + 4 * k).ok_or("bad map")?
                as usize;
            let s = d
                .get(b * block..(b + 1) * block)
                .ok_or("directory past the end")?;
            dir.extend_from_slice(s);
        }
        dir.truncate(dir_bytes);
        let count = u32_(&dir, 0).ok_or("empty directory")? as usize;
        if count > 1 << 16 {
            return Err("too many streams".into());
        }
        let sizes: Vec<u32> = (0..count)
            .map(|k| u32_(&dir, 4 + 4 * k).unwrap_or(0))
            .collect();
        let mut at = 4 + 4 * count;
        let mut streams = Vec::with_capacity(count);
        for &size in &sizes {
            let size = if size == u32::MAX { 0 } else { size };
            let nb = (size as usize).div_ceil(block);
            let blocks: Vec<u32> = (0..nb).filter_map(|k| u32_(&dir, at + 4 * k)).collect();
            at += 4 * nb;
            streams.push((size, blocks));
        }
        Ok(Msf { d, block, streams })
    }

    fn stream(&self, k: usize) -> Vec<u8> {
        let Some((size, blocks)) = self.streams.get(k) else {
            return Vec::new();
        };
        let mut v = Vec::with_capacity(*size as usize);
        for &b in blocks {
            let s = (b as usize)
                .checked_mul(self.block)
                .and_then(|o| self.d.get(o..o + self.block));
            match s {
                Some(s) => v.extend_from_slice(s),
                None => break,
            }
        }
        v.truncate(*size as usize);
        v
    }
}

/// The GUID and age of a PDB, as its info stream records them.
pub fn identity(pdb: &[u8]) -> Option<([u8; 16], u32)> {
    let m = Msf::open(pdb).ok()?;
    let s = m.stream(1);
    Some((s.get(12..28)?.try_into().ok()?, u32_(&s, 8)?))
}

/// The GUID, age and PDB path a PE program says it was built with.
pub fn wanted(pe: &[u8]) -> Option<([u8; 16], u32, String)> {
    let at = pe
        .windows(4)
        .enumerate()
        .filter(|(_, w)| *w == b"RSDS")
        .map(|(k, _)| k)
        .find(|&k| {
            cstr(pe, k + 24).is_some_and(|(p, _)| p.to_ascii_lowercase().ends_with(".pdb"))
        })?;
    let guid: [u8; 16] = pe.get(at + 4..at + 20)?.try_into().ok()?;
    let age = u32_(pe, at + 20)?;
    Some((guid, age, cstr(pe, at + 24)?.0))
}

/// Whether this PDB is the one the program was built with (same GUID; the
/// age may be later, as a PDB is updated in place).
pub fn matches(pe: &[u8], pdb: &[u8]) -> bool {
    match (wanted(pe), identity(pdb)) {
        (Some((g, a, _)), Some((h, b))) => g == h && b >= a,
        _ => false,
    }
}

// ---- types ----

struct Types {
    /// Type index -> index into Debug::types.
    map: HashMap<u32, usize>,
    /// Raw records by type index, read lazily.
    recs: HashMap<u32, (u16, Vec<u8>)>,
    begin: u32,
}

fn numeric(d: &[u8], o: usize) -> Option<(i64, usize)> {
    let v = u16_(d, o)?;
    if v < 0x8000 {
        return Some((v as i64, o + 2));
    }
    Some(match v {
        0x8000 => (*d.get(o + 2)? as i8 as i64, o + 3),
        0x8001 => (u16_(d, o + 2)? as i16 as i64, o + 4),
        0x8002 => (u16_(d, o + 2)? as i64, o + 4),
        0x8003 => (u32_(d, o + 2)? as i32 as i64, o + 6),
        0x8004 => (u32_(d, o + 2)? as i64, o + 6),
        0x8009 | 0x800a => (
            i64::from_le_bytes(d.get(o + 2..o + 10)?.try_into().ok()?),
            o + 10,
        ),
        _ => return None,
    })
}

/// A simple (built-in) type's name and size: the low byte is the kind, the
/// mode bits above it say whether it's a pointer to one.
fn simple(ti: u32) -> Option<(&'static str, u64)> {
    Some(match ti & 0xff {
        0x03 => ("void", 0),
        0x08 => ("int", 4),
        0x10 => ("signed char", 1),
        0x20 => ("unsigned char", 1),
        0x70 => ("char", 1),
        0x71 => ("wchar_t", 2),
        0x7a => ("char16_t", 2),
        0x7b => ("char32_t", 4),
        0x7c => ("char8_t", 1),
        0x11 | 0x72 => ("short", 2),
        0x21 | 0x73 => ("unsigned short", 2),
        0x12 => ("long", 4),
        0x22 => ("unsigned long", 4),
        0x74 => ("int", 4),
        0x75 => ("unsigned int", 4),
        0x13 | 0x76 => ("long long", 8),
        0x23 | 0x77 => ("unsigned long long", 8),
        0x40 => ("float", 4),
        0x41 => ("double", 8),
        0x42 => ("long double", 8),
        0x30 => ("_Bool", 1),
        _ => return None,
    })
}

impl Types {
    fn read(tpi: &[u8]) -> Types {
        let mut t = Types {
            map: HashMap::new(),
            recs: HashMap::new(),
            begin: 0x1000,
        };
        let (Some(hdr), Some(begin), Some(end)) = (u32_(tpi, 4), u32_(tpi, 8), u32_(tpi, 12))
        else {
            return t;
        };
        t.begin = begin;
        let mut at = hdr as usize;
        for ti in begin..end.min(begin + (1 << 20)) {
            let Some(len) = u16_(tpi, at) else { break };
            let Some(kind) = u16_(tpi, at + 2) else { break };
            let Some(body) = tpi.get(at + 4..at + 2 + len as usize) else {
                break;
            };
            t.recs.insert(ti, (kind, body.to_vec()));
            at += 2 + len as usize;
        }
        t
    }

    /// The type for index `ti`, made into Debug::types when first asked.
    fn get(&mut self, ti: u32, out: &mut Vec<Ty>, depth: u32) -> TypeRef {
        if ti == 0 {
            return None;
        }
        if let Some(&k) = self.map.get(&ti) {
            return Some(k);
        }
        if depth > 48 {
            return None;
        }
        if ti < self.begin {
            let (name, size) = simple(ti)?;
            let base = out.len();
            out.push(Ty::Base {
                name: name.into(),
                size,
            });
            let mode = (ti >> 8) & 0xf;
            let k = if mode != 0 {
                out.push(Ty::Pointer(Some(base)));
                out.len() - 1
            } else {
                base
            };
            self.map.insert(ti, k);
            return Some(k);
        }
        let (kind, d) = self.recs.get(&ti)?.clone();
        // Reserve the slot first, so a type that refers to itself ends.
        let k = out.len();
        out.push(Ty::Unknown);
        self.map.insert(ti, k);
        let ty = match kind {
            0x1001 => {
                let inner = self.get(u32_(&d, 0).unwrap_or(0), out, depth + 1);
                let mods = u16_(&d, 4).unwrap_or(0);
                match (mods & 1 != 0, mods & 2 != 0) {
                    (true, true) => {
                        out.push(Ty::Volatile(inner));
                        Ty::Const(Some(out.len() - 1))
                    }
                    (true, false) => Ty::Const(inner),
                    (false, true) => Ty::Volatile(inner),
                    _ => Ty::Typedef {
                        name: String::new(),
                        of: inner,
                    },
                }
            }
            0x1002 => {
                let inner = self.get(u32_(&d, 0).unwrap_or(0), out, depth + 1);
                let mode = (u32_(&d, 4).unwrap_or(0) >> 5) & 7;
                if mode == 1 || mode == 4 {
                    Ty::Reference(inner)
                } else {
                    Ty::Pointer(inner)
                }
            }
            0x1008 | 0x1009 => {
                // A procedure, or a member function (with a class and this first).
                let (ret, list) = if kind == 0x1008 {
                    (u32_(&d, 0), u32_(&d, 8))
                } else {
                    (u32_(&d, 0), u32_(&d, 16))
                };
                let ret = self.get(ret.unwrap_or(0), out, depth + 1);
                let (params, variadic) = self.args(list.unwrap_or(0), out, depth);
                Ty::Function {
                    ret,
                    params,
                    variadic,
                }
            }
            0x1503 => {
                let of = self.get(u32_(&d, 0).unwrap_or(0), out, depth + 1);
                let bytes = numeric(&d, 8).map_or(0, |v| v.0 as u64);
                let each = of.map_or(0, |o| size_of(out, o, 0));
                Ty::Array {
                    of,
                    dims: vec![(each > 0).then(|| bytes / each)],
                }
            }
            0x1504..=0x1506 => {
                let union = kind == 0x1506;
                let props = u16_(&d, 2).unwrap_or(0);
                let fields = u32_(&d, 4).unwrap_or(0);
                let size_at = if union { 8 } else { 16 };
                let (size, after) = numeric(&d, size_at).unwrap_or((0, size_at + 2));
                let name = cstr(&d, after).map(|x| x.0).unwrap_or_default();
                // A forward reference: use the definition of the same name.
                if props & 0x80 != 0 {
                    if let Some(def) = self.definition(kind, &name) {
                        let r = self.get(def, out, depth + 1);
                        out[k] = Ty::Typedef {
                            name: String::new(),
                            of: r,
                        };
                        if let Some(r) = r {
                            self.map.insert(ti, r);
                            return Some(r);
                        }
                    }
                }
                let members = self.members(fields, out, depth);
                Ty::Record {
                    kind: if union {
                        "union"
                    } else if kind == 0x1504 {
                        "class"
                    } else {
                        "struct"
                    },
                    name,
                    size: size as u64,
                    members,
                }
            }
            0x1507 => {
                let props = u16_(&d, 2).unwrap_or(0);
                let fields = u32_(&d, 8).unwrap_or(0);
                let name = cstr(&d, 12).map(|x| x.0).unwrap_or_default();
                if props & 0x80 != 0 {
                    if let Some(def) = self.definition(kind, &name) {
                        let r = self.get(def, out, depth + 1);
                        if let Some(r) = r {
                            self.map.insert(ti, r);
                            out[k] = Ty::Typedef {
                                name: String::new(),
                                of: Some(r),
                            };
                            return Some(r);
                        }
                    }
                }
                let size = u32_(&d, 4).and_then(simple).map_or(4, |s| s.1);
                Ty::Enum {
                    name,
                    size,
                    values: self.enumerators(fields),
                }
            }
            0x1205 => return self.get(u32_(&d, 0).unwrap_or(0), out, depth + 1),
            _ => Ty::Unknown,
        };
        out[k] = ty;
        Some(k)
    }

    /// The full definition of a forward-declared record or enum.
    fn definition(&self, kind: u16, name: &str) -> Option<u32> {
        let mut best = None;
        for (&ti, (k, d)) in &self.recs {
            if *k != kind {
                continue;
            }
            let props = u16_(d, 2).unwrap_or(0);
            if props & 0x80 != 0 {
                continue;
            }
            let at = match kind {
                0x1506 => numeric(d, 8).map(|v| v.1),
                0x1507 => Some(12),
                _ => numeric(d, 16).map(|v| v.1),
            };
            if at.and_then(|a| cstr(d, a)).is_some_and(|(n, _)| n == name) {
                best = Some(best.map_or(ti, |b: u32| b.min(ti)));
            }
        }
        best
    }

    fn args(&mut self, list: u32, out: &mut Vec<Ty>, depth: u32) -> (Vec<TypeRef>, bool) {
        let Some((0x1201, d)) = self.recs.get(&list).cloned() else {
            return (Vec::new(), false);
        };
        let n = u32_(&d, 0).unwrap_or(0).min(256) as usize;
        let mut ps = Vec::new();
        let mut variadic = false;
        for k in 0..n {
            match u32_(&d, 4 + 4 * k) {
                Some(0) => variadic = true,
                Some(t) => ps.push(self.get(t, out, depth + 1)),
                None => break,
            }
        }
        (ps, variadic)
    }

    fn members(&mut self, list: u32, out: &mut Vec<Ty>, depth: u32) -> Vec<Member> {
        let Some((0x1203, d)) = self.recs.get(&list).cloned() else {
            return Vec::new();
        };
        let mut v = Vec::new();
        let mut at = 0;
        while at + 2 <= d.len() && v.len() < 4096 {
            let kind = u16_(&d, at).unwrap_or(0);
            if kind == 0x150d {
                let ty = u32_(&d, at + 4).unwrap_or(0);
                let Some((off, after)) = numeric(&d, at + 8) else {
                    break;
                };
                let Some((name, next)) = cstr(&d, after) else {
                    break;
                };
                // A bit-field's type is LF_BITFIELD: its width and position.
                let (bits, off) = match self.recs.get(&ty) {
                    Some((0x1205, b)) => {
                        let len = *b.get(4).unwrap_or(&0) as u64;
                        let pos = *b.get(5).unwrap_or(&0) as u64;
                        (Some(len), off as u64 * 8 + pos)
                    }
                    _ => (None, off as u64),
                };
                let tyr = self.get(ty, out, depth + 1);
                v.push(Member {
                    name,
                    ty: tyr,
                    offset: if bits.is_some() { off / 8 } else { off },
                    bits,
                });
                at = next;
            } else {
                // Members repX doesn't show (bases, methods, nested types):
                // stop rather than guess their length.
                break;
            }
            // Pad bytes (0xF1-0xF3) fill to the next four-byte boundary.
            at = at.next_multiple_of(4).min(d.len());
        }
        v
    }

    fn enumerators(&self, list: u32) -> Vec<(String, i64)> {
        let Some((0x1203, d)) = self.recs.get(&list) else {
            return Vec::new();
        };
        let mut v = Vec::new();
        let mut at = 0;
        while at + 2 <= d.len() && v.len() < 4096 {
            if u16_(d, at) != Some(0x1502) {
                break;
            }
            let Some((val, after)) = numeric(d, at + 4) else {
                break;
            };
            let Some((name, next)) = cstr(d, after) else {
                break;
            };
            v.push((name, val));
            at = next.next_multiple_of(4).min(d.len());
        }
        v
    }
}

fn size_of(t: &[Ty], k: usize, depth: u32) -> u64 {
    if depth > 32 {
        return 0;
    }
    match &t[k] {
        Ty::Base { size, .. } | Ty::Record { size, .. } | Ty::Enum { size, .. } => *size,
        Ty::Pointer(_) | Ty::Reference(_) => 8,
        Ty::Const(o) | Ty::Volatile(o) | Ty::Restrict(o) | Ty::Typedef { of: o, .. } => {
            o.map_or(0, |o| size_of(t, o, depth + 1))
        }
        Ty::Array { of, dims } => {
            dims.iter().map(|d| d.unwrap_or(0)).product::<u64>()
                * of.map_or(0, |o| size_of(t, o, depth + 1))
        }
        _ => 0,
    }
}

// ---- symbols ----

/// Read a PDB for the program `pe`: what it says, in DWARF's shape.
pub fn read(pdb: &[u8], pe: &Image) -> Result<Debug, String> {
    let m = Msf::open(pdb)?;
    let base = pe.program.image_base.unwrap_or(0);
    let sections: Vec<u64> = pe.program.sections.iter().map(|s| s.addr).collect();
    let va = |seg: u16, off: u32| -> Option<u64> {
        Some(base + sections.get((seg as usize).checked_sub(1)?)? + off as u64)
    };
    let mut out = Debug::default();
    let mut tys = Types::read(&m.stream(2));
    let ipi = Types::read(&m.stream(4));
    // DBI: the modules, whose streams hold the functions and their locals.
    let dbi = m.stream(3);
    if dbi.len() < 64 || u32_(&dbi, 0) != Some(u32::MAX) {
        return Err("the PDB has no DBI stream".into());
    }
    let symrec = u16_(&dbi, 20).unwrap_or(u16::MAX);
    let mod_size = u32_(&dbi, 24).unwrap_or(0) as usize;
    let mut at = 64;
    let mods_end = (64 + mod_size).min(dbi.len());
    while at + 64 <= mods_end && out.units.len() < 1 << 16 {
        let stream = u16_(&dbi, at + 34).unwrap_or(u16::MAX);
        let sym_bytes = u32_(&dbi, at + 36).unwrap_or(0) as usize;
        let Some((name, next)) = cstr(&dbi, at + 64) else {
            break;
        };
        let Some((_obj, next)) = cstr(&dbi, next) else {
            break;
        };
        at = next.next_multiple_of(4);
        out.units.push(Unit {
            name,
            version: 0,
            ..Unit::default()
        });
        if stream == u16::MAX {
            continue;
        }
        let s = m.stream(stream as usize);
        module_symbols(&s, 4, sym_bytes.min(s.len()), &mut tys, &ipi, &va, &mut out);
    }
    // The global symbol stream: global data with its types, typedefs, and
    // public symbols for code no procedure record covers.
    if symrec != u16::MAX {
        let s = m.stream(symrec as usize);
        module_symbols(&s, 0, s.len(), &mut tys, &ipi, &va, &mut out);
        let mut at = 0;
        while at + 4 <= s.len() {
            let len = u16_(&s, at).unwrap_or(0) as usize;
            let kind = u16_(&s, at + 2).unwrap_or(0);
            if len < 2 {
                break;
            }
            if kind == 0x110e {
                let flags = u32_(&s, at + 4).unwrap_or(0);
                if let (Some(off), Some(seg), Some((name, _))) =
                    (u32_(&s, at + 8), u16_(&s, at + 12), cstr(&s, at + 14))
                {
                    if let Some(a) = va(seg, off) {
                        if flags & 2 != 0 && !out.functions.iter().any(|f| f.addr == a) {
                            out.functions.push(Func {
                                addr: a,
                                end: a,
                                name: name.clone(),
                                linkage: Some(name),
                                external: true,
                                ..Func::default()
                            });
                        } else if flags & 2 == 0 && !out.globals.iter().any(|g| g.addr == Some(a)) {
                            out.globals.push(Var {
                                name,
                                addr: Some(a),
                                ..Var::default()
                            });
                        }
                    }
                }
            }
            at += 2 + len;
        }
    }
    out.functions.sort_by_key(|f| f.addr);
    out.globals.sort_by_key(|g| g.addr);
    Ok(out)
}

fn module_symbols(
    s: &[u8],
    mut at: usize,
    end: usize,
    tys: &mut Types,
    ipi: &Types,
    va: &dyn Fn(u16, u32) -> Option<u64>,
    out: &mut Debug,
) {
    // Nesting: a procedure, blocks and inline sites inside it. Locals count
    // for the procedure only at its own level, not an inlined callee's.
    let mut stack: Vec<u16> = Vec::new();
    let mut current: Option<usize> = None;
    while at + 4 <= end {
        let len = u16_(s, at).unwrap_or(0) as usize;
        let kind = u16_(s, at + 2).unwrap_or(0);
        if len < 2 {
            break;
        }
        let r = at + 4;
        match kind {
            0x1110 | 0x110f | 0x1147 | 0x1146 => {
                let size = u32_(s, r + 12).unwrap_or(0);
                let ty = u32_(s, r + 24).unwrap_or(0);
                let off = u32_(s, r + 28).unwrap_or(0);
                let seg = u16_(s, r + 32).unwrap_or(0);
                let name = cstr(s, r + 35).map(|x| x.0).unwrap_or_default();
                // The _ID forms point at an LF_FUNC_ID, which holds the type.
                let ty = if kind >= 0x1146 {
                    ipi.recs
                        .get(&ty)
                        .and_then(|(k, d)| (*k == 0x1601).then(|| u32_(d, 4)).flatten())
                        .unwrap_or(0)
                } else {
                    ty
                };
                if let Some(a) = va(seg, off) {
                    let fty = tys.get(ty, &mut out.types, 0);
                    let (ret, variadic) = match fty.and_then(|k| out.types.get(k)) {
                        Some(Ty::Function { ret, variadic, .. }) => (*ret, *variadic),
                        _ => (None, false),
                    };
                    out.functions.retain(|f| f.addr != a);
                    out.functions.push(Func {
                        addr: a,
                        end: a + size as u64,
                        name,
                        ret,
                        variadic,
                        external: kind == 0x1110 || kind == 0x1147,
                        ..Func::default()
                    });
                    current = Some(out.functions.len() - 1);
                    // Parameter types come from the procedure type; names from
                    // S_LOCAL records below.
                    if let Some(Ty::Function { params, .. }) =
                        fty.and_then(|k| out.types.get(k)).cloned()
                    {
                        let f = out.functions.last_mut().unwrap();
                        f.params = params
                            .iter()
                            .map(|t| Var {
                                ty: *t,
                                ..Var::default()
                            })
                            .collect();
                    }
                }
                stack.push(kind);
            }
            0x1103 | 0x114d => stack.push(kind),
            0x0006 | 0x114f | 0x114e => {
                stack.pop();
                if stack.is_empty() {
                    current = None;
                }
            }
            0x113e => {
                // S_LOCAL: a parameter when its flags say so.
                let ty = u32_(s, r).unwrap_or(0);
                let flags = u16_(s, r + 4).unwrap_or(0);
                let name = cstr(s, r + 6).map(|x| x.0).unwrap_or_default();
                if let (Some(c), Some(&top)) = (current, stack.last()) {
                    if matches!(top, 0x1110 | 0x110f | 0x1147 | 0x1146) {
                        let tyr = tys.get(ty, &mut out.types, 0);
                        let f = &mut out.functions[c];
                        if flags & 1 != 0 {
                            if let Some(p) = f.params.iter_mut().find(|p| p.name.is_empty()) {
                                p.name = name;
                                if p.ty.is_none() {
                                    p.ty = tyr;
                                }
                            }
                        } else {
                            f.locals.push(Var {
                                name,
                                ty: tyr,
                                ..Var::default()
                            });
                        }
                    }
                }
            }
            0x110d | 0x110c => {
                let ty = u32_(s, r).unwrap_or(0);
                let off = u32_(s, r + 4).unwrap_or(0);
                let seg = u16_(s, r + 8).unwrap_or(0);
                let name = cstr(s, r + 10).map(|x| x.0).unwrap_or_default();
                if let Some(a) = va(seg, off) {
                    let tyr = tys.get(ty, &mut out.types, 0);
                    match current {
                        Some(c) => out.functions[c].locals.push(Var {
                            name,
                            ty: tyr,
                            addr: Some(a),
                            ..Var::default()
                        }),
                        None => out.globals.push(Var {
                            name,
                            ty: tyr,
                            addr: Some(a),
                            ..Var::default()
                        }),
                    }
                }
            }
            0x1108 => {
                // S_UDT: a typedef, when its name isn't the type's own.
                let ty = u32_(s, r).unwrap_or(0);
                let name = cstr(s, r + 4).map(|x| x.0).unwrap_or_default();
                let tyr = tys.get(ty, &mut out.types, 0);
                let own = match tyr.and_then(|k| out.types.get(k)) {
                    Some(Ty::Record { name: n, .. } | Ty::Enum { name: n, .. }) => n == &name,
                    _ => false,
                };
                if !own
                    && !name.is_empty()
                    && !out
                        .types
                        .iter()
                        .any(|t| matches!(t, Ty::Typedef { name: n, .. } if *n == name))
                {
                    out.types.push(Ty::Typedef { name, of: tyr });
                }
            }
            _ => {}
        }
        at += 2 + len;
    }
}
