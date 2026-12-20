//! One virtual address space over any native executable format.
//!
//! Parsers keep each format's own conventions (PE sections are RVAs, a Mach-O
//! entry is a file offset, object files have no addresses at all). [`Image`]
//! settles those differences once, so everything above it only deals in
//! virtual addresses.
//!
//! Relocatable ELF objects are laid out and relocated here, with undefined
//! symbols given addresses in a synthetic `extern` region, so `call printf`
//! in a `.o` reads the same as in a linked program.

use crate::arch::{Arch, Endianness, WordSize};
use crate::format::Format;
use crate::parse::{Perms, Program, SymKind};
use crate::read::{u16_at, u32_at, u64_at};
use std::collections::{BTreeMap, HashMap};

/// A contiguous mapped range.
#[derive(Clone, Debug)]
pub struct Region {
    pub name: String,
    pub va: u64,
    pub size: u64,
    /// Offset of the first byte in the file; `len` bytes are backed by it and
    /// the rest is zero-filled.
    pub off: usize,
    pub len: usize,
    pub perms: Perms,
    /// Holds instructions (not merely mapped executable).
    pub code: bool,
}

impl Region {
    pub fn contains(&self, va: u64) -> bool {
        va >= self.va && va - self.va < self.size
    }
}

#[derive(Clone, Debug)]
pub struct Image {
    pub program: Program,
    /// File bytes, with relocations applied for object files.
    pub data: Vec<u8>,
    /// Sorted by address, non-overlapping lookups by binary search.
    pub regions: Vec<Region>,
    pub entry: Option<u64>,
    /// Names for addresses, from symbols (leading Mach-O `_` removed).
    pub names: BTreeMap<u64, String>,
    /// Import slots and stubs -> imported name.
    pub imports: HashMap<u64, String>,
    /// Function starts recorded by the format or its symbols.
    pub seeds: Vec<u64>,
}

/// Drop the C-symbol underscore Mach-O adds.
pub fn plain_name(format: Format, name: &str) -> &str {
    match format {
        Format::MachO | Format::MachOFat => name.strip_prefix('_').unwrap_or(name),
        _ => name,
    }
}

const EXTERN: &str = "extern";

/// Where an object file's global offset table is pretended to be. Any value
/// works, because code only uses differences from it.
const GOT: u64 = 0xf00;

impl Image {
    /// Map `bytes`. `None` if the format has no native code image.
    pub fn load(bytes: &[u8]) -> Option<Image> {
        Self::from_program(bytes, crate::parse::parse(bytes)?)
    }

    /// Map an already-parsed program (e.g. a chosen fat slice).
    pub fn from_program(bytes: &[u8], program: Program) -> Option<Image> {
        if program.format == Format::Wasm {
            return None;
        }
        let mut im = Image {
            data: bytes.to_vec(),
            regions: Vec::new(),
            entry: program.entry,
            names: BTreeMap::new(),
            imports: HashMap::new(),
            seeds: Vec::new(),
            program,
        };
        let object = im.program.format == Format::Elf
            && u16_at(bytes, 0x10, im.program.endianness) == Some(1);
        if object {
            im.link_object();
        } else {
            im.map();
            im.name();
        }
        im.regions.sort_by_key(|r| r.va);
        im.seeds
            .retain(|&a| im.regions.iter().any(|r| r.code && r.contains(a)));
        im.seeds.sort_unstable();
        im.seeds.dedup();
        Some(im)
    }

    /// Map headerless code (shellcode, firmware, a memory dump) at `base`.
    pub fn raw(bytes: &[u8], arch: Arch, base: u64) -> Image {
        let mut program = Program::from_detection(&crate::format::detect(&[]));
        program.arch = arch;
        program.endianness = Endianness::Little;
        program.word_size = match arch {
            Arch::X86 | Arch::Arm => WordSize::Bits32,
            _ => WordSize::Bits64,
        };
        Image {
            data: bytes.to_vec(),
            regions: vec![Region {
                name: "raw".into(),
                va: base,
                size: bytes.len() as u64,
                off: 0,
                len: bytes.len(),
                perms: Perms::rwx(true, true, true),
                code: true,
            }],
            entry: Some(base),
            names: BTreeMap::from([(base, "start".into())]),
            imports: HashMap::new(),
            seeds: vec![base],
            program,
        }
    }

    pub fn arch(&self) -> Arch {
        self.program.arch
    }

    pub fn ptr_size(&self) -> usize {
        if self.program.word_size == WordSize::Bits32 {
            4
        } else {
            8
        }
    }

    /// Map `(address, size)` onto `(file offset, bytes in the file)`.
    fn add(&mut self, name: &str, at: (u64, u64), file: (u64, u64), perms: Perms, code: bool) {
        let ((va, size), (off, backed)) = (at, file);
        let off = usize::try_from(off)
            .unwrap_or(usize::MAX)
            .min(self.data.len());
        let len = usize::try_from(backed.min(size))
            .unwrap_or(usize::MAX)
            .min(self.data.len() - off);
        if size != 0 && va.checked_add(size).is_some() {
            self.regions.push(Region {
                name: name.into(),
                va,
                size,
                off,
                len,
                perms,
                code,
            });
        }
    }

    fn map(&mut self) {
        let p = self.program.clone();
        match p.format {
            Format::Pe => {
                let base = p.image_base.unwrap_or(0);
                for s in &p.sections {
                    self.add(
                        &s.name,
                        (base.wrapping_add(s.addr), s.size),
                        (s.offset, s.size),
                        s.perms,
                        s.perms.x,
                    );
                }
            }
            Format::MachO | Format::MachOFat => {
                for s in p.sections.iter().filter(|s| s.addr != 0) {
                    let file = if s.offset == p.file_base { 0 } else { s.size }; // zerofill
                    self.add(
                        &s.name,
                        (s.addr, s.size),
                        (s.offset, file),
                        s.perms,
                        s.kind == "code",
                    );
                }
                if self.regions.is_empty() {
                    for s in &p.segments {
                        self.add(
                            &s.name,
                            (s.vaddr, s.vsize),
                            (s.file_off + p.file_base, s.file_size),
                            s.perms,
                            s.perms.x,
                        );
                    }
                }
                // LC_MAIN gives a file offset into the image.
                self.entry = p.entry.and_then(|e| {
                    p.segments
                        .iter()
                        .find(|s| s.perms.x && e >= s.file_off && e - s.file_off < s.file_size)
                        .map(|s| s.vaddr + (e - s.file_off))
                });
            }
            _ => {
                for s in p.sections.iter().filter(|s| s.addr != 0 && s.perms.r) {
                    let file = if s.kind == "NOBITS" { 0 } else { s.size };
                    self.add(
                        &s.name,
                        (s.addr, s.size),
                        (s.offset, file),
                        s.perms,
                        s.perms.x,
                    );
                }
                // Section headers are optional at run time; segments are not.
                if !self.regions.iter().any(|r| r.code) {
                    self.regions.clear();
                    for s in p.segments.iter().filter(|s| s.name == "LOAD") {
                        self.add(
                            &s.name,
                            (s.vaddr, s.vsize),
                            (s.file_off, s.file_size),
                            s.perms,
                            s.perms.x,
                        );
                    }
                }
            }
        }
    }

    fn name(&mut self) {
        let p = &self.program;
        for s in p.symbols.iter().filter(|s| s.defined && s.value != 0) {
            let code = self.regions.iter().any(|r| r.code && r.contains(s.value));
            if matches!(s.kind, SymKind::File | SymKind::Section) || s.name.starts_with('$') {
                continue; // ARM mapping symbols ($x, $d) aren't names
            }
            let name = plain_name(p.format, &s.name);
            // Prefer a global name when several symbols share an address.
            let slot = self
                .names
                .entry(s.value)
                .or_insert_with(|| name.to_string());
            if s.global {
                *slot = name.to_string();
            }
            if code && s.kind == SymKind::Function {
                self.seeds.push(s.value);
            }
        }
        for (va, n) in &p.slots {
            self.imports
                .insert(*va, plain_name(p.format, n).to_string());
        }
        self.seeds.extend(&p.starts);
        if let Some(e) = self.entry {
            self.seeds.push(e);
            self.names.entry(e).or_insert_with(|| "entry".into());
        }
        // Constructor tables are code pointers the loader calls.
        let ptr = self.ptr_size() as u64;
        let tables: Vec<(u64, u64)> = self
            .regions
            .iter()
            .filter(|r| {
                matches!(r.name.as_str(), ".init_array" | ".fini_array" | ".ctors")
                    || r.name.ends_with("__mod_init_func")
            })
            .map(|r| (r.va, r.size / ptr))
            .collect();
        for (va, n) in tables {
            for i in 0..n.min(4096) {
                self.seeds.extend(self.ptr(va + i * ptr));
            }
        }
    }

    /// The region containing `va`.
    pub fn region(&self, va: u64) -> Option<&Region> {
        let i = self.regions.partition_point(|r| r.va <= va);
        self.regions[..i]
            .iter()
            .rev()
            .take(4)
            .find(|r| r.contains(va))
    }

    pub fn is_code(&self, va: u64) -> bool {
        self.region(va).is_some_and(|r| r.code)
    }

    /// File-backed bytes from `va` to the end of its region.
    pub fn bytes(&self, va: u64) -> &[u8] {
        self.region(va)
            .and_then(|r| {
                let d = usize::try_from(va - r.va).ok()?;
                self.data.get(r.off.checked_add(d)?..r.off + r.len)
            })
            .unwrap_or(&[])
    }

    /// Where `va` lives in the file.
    pub fn file_offset(&self, va: u64) -> Option<usize> {
        let r = self.region(va)?;
        let d = usize::try_from(va - r.va).ok()?;
        (d < r.len).then(|| r.off + d)
    }

    /// The address a file offset is mapped at.
    pub fn va_of(&self, off: usize) -> Option<u64> {
        self.regions
            .iter()
            .find(|r| off >= r.off && off - r.off < r.len)
            .map(|r| r.va + (off - r.off) as u64)
    }

    pub fn u32(&self, va: u64) -> Option<u32> {
        u32_at(self.bytes(va), 0, self.program.endianness)
    }

    /// Read a pointer-sized value.
    pub fn ptr(&self, va: u64) -> Option<u64> {
        let b = self.bytes(va);
        if self.ptr_size() == 4 {
            u32_at(b, 0, self.program.endianness).map(u64::from)
        } else {
            u64_at(b, 0, self.program.endianness)
        }
    }

    /// The printable NUL-terminated string at `va`, if there is one.
    pub fn string(&self, va: u64) -> Option<String> {
        let b = self.bytes(va);
        let n = b.iter().take(4096).position(|&c| c == 0)?;
        let s = std::str::from_utf8(&b[..n]).ok()?;
        let fine = n >= 2
            && s.chars()
                .all(|c| !c.is_control() || matches!(c, '\n' | '\t' | '\r' | '\x1b'));
        fine.then(|| s.to_string())
    }

    /// Lay out a relocatable ELF object and apply its relocations.
    fn link_object(&mut self) {
        let p = self.program.clone();
        let (end, is64) = (p.endianness, p.word_size == WordSize::Bits64);
        // Section index -> assigned address.
        let mut at = vec![0u64; p.sections.len()];
        // Where non-PIE programs usually load: high enough that ordinary
        // constants like 4096 aren't mistaken for addresses.
        let mut next = 0x40_0000u64;
        for (i, s) in p
            .sections
            .iter()
            .enumerate()
            .filter(|(_, s)| s.perms.r && s.size > 0)
        {
            at[i] = next;
            let file = if s.kind == "NOBITS" { 0 } else { s.size };
            self.add(
                &s.name,
                (next, s.size),
                (s.offset, file),
                s.perms,
                s.perms.x,
            );
            next = next.saturating_add(s.size).saturating_add(0x1f) & !0xf;
        }
        let word = if is64 { 8usize } else { 4 };
        let mut externs: BTreeMap<String, u64> = BTreeMap::new();
        let extern_base = (next + 0xfff) & !0xfff;
        let b = self.data.clone();
        // Read symbol `i` of the symbol table in section `t`: (address, name, function).
        let mut resolve = |t: usize, i: usize| -> Option<u64> {
            let tab = p.sections.get(t)?;
            let o = usize::try_from(tab.offset)
                .ok()?
                .checked_add(i.checked_mul(if is64 { 24 } else { 16 })?)?;
            let (name, shndx, value) = if is64 {
                (
                    u32_at(&b, o, end)?,
                    u16_at(&b, o + 6, end)?,
                    u64_at(&b, o + 8, end)?,
                )
            } else {
                (
                    u32_at(&b, o, end)?,
                    u16_at(&b, o + 14, end)?,
                    u32_at(&b, o + 4, end)? as u64,
                )
            };
            if shndx != 0 {
                return Some(at.get(shndx as usize)?.wrapping_add(value));
            }
            let strs = p.sections.iter().find(|s| s.name == ".strtab")?;
            let n = crate::read::cstr_at(
                &b,
                usize::try_from(strs.offset)
                    .ok()?
                    .checked_add(name as usize)?,
            )?;
            if n.is_empty() {
                return None;
            }
            if n == "_GLOBAL_OFFSET_TABLE_" {
                return Some(GOT);
            }
            let k = externs.len() as u64;
            Some(*externs.entry(n).or_insert(extern_base + k * 16))
        };
        let symtab = p.sections.iter().position(|s| s.kind == "SYMTAB");
        let mut patches: Vec<(usize, u64, u32, u64, Option<i64>)> = Vec::new();
        for s in p
            .sections
            .iter()
            .filter(|s| matches!(s.kind.as_str(), "RELA" | "REL"))
        {
            let rela = s.kind == "RELA";
            let target = s
                .name
                .strip_prefix(if rela { ".rela" } else { ".rel" })
                .unwrap_or("");
            let Some(ti) = p
                .sections
                .iter()
                .position(|t| t.name == target && t.perms.r)
            else {
                continue;
            };
            let Some(symtab) = symtab else { break };
            let stride = word * if rela { 3 } else { 2 };
            for k in 0..(s.size as usize / stride).min(1_000_000) {
                let o = s.offset as usize + k * stride;
                let read = |i: usize| {
                    if is64 {
                        u64_at(&b, o + i * 8, end)
                    } else {
                        u32_at(&b, o + i * 4, end).map(u64::from)
                    }
                };
                let (Some(off), Some(info)) = (read(0), read(1)) else {
                    break;
                };
                let (sym, ty) = if is64 {
                    ((info >> 32) as usize, info as u32)
                } else {
                    ((info >> 8) as usize, info as u32 & 0xff)
                };
                let Some(value) = resolve(symtab, sym) else {
                    continue;
                };
                let addend = if rela {
                    read(2).map(|a| {
                        if is64 {
                            a as i64
                        } else {
                            a as u32 as i32 as i64
                        }
                    })
                } else {
                    None
                };
                let file = (p.sections[ti].offset as usize).saturating_add(off as usize);
                if off < p.sections[ti].size {
                    patches.push((file, at[ti].wrapping_add(off), ty, value, addend));
                }
            }
        }
        for (file, place, ty, value, addend) in patches {
            relocate(&mut self.data, p.arch, file, place, ty, value, addend);
        }
        // Symbols were parsed without their section, so look them up again.
        let places = symtab
            .map(|t| object_symbols(&b, &p, t, &at, is64))
            .unwrap_or_default();
        for s in p
            .symbols
            .iter()
            .filter(|s| s.defined && !s.name.starts_with('$'))
        {
            if matches!(s.kind, SymKind::File | SymKind::Section) {
                continue;
            }
            if let Some(&va) = places.get(&s.name) {
                self.names.insert(va, s.name.clone());
                if s.kind == SymKind::Function {
                    self.seeds.push(va);
                }
            }
        }
        if !externs.is_empty() {
            self.regions.push(Region {
                name: EXTERN.into(),
                va: extern_base,
                size: externs.len() as u64 * 16,
                off: 0,
                len: 0,
                perms: Perms::default(),
                code: false,
            });
            self.imports
                .extend(externs.into_iter().map(|(n, a)| (a, n)));
        }
        self.entry = None;
    }
}

/// Addresses of an object file's defined symbols, by name. Stops at the first
/// entry outside the file, whatever size the section header claims.
fn object_symbols(b: &[u8], p: &Program, t: usize, at: &[u64], is64: bool) -> HashMap<String, u64> {
    let mut out = HashMap::new();
    let end = p.endianness;
    let strs = p.sections.iter().find(|s| s.name == ".strtab");
    let (Some(tab), Some(strs)) = (p.sections.get(t), strs) else {
        return out;
    };
    let stride = if is64 { 24 } else { 16 };
    let read = |i: u64| -> Option<(String, usize, u64)> {
        let o = usize::try_from(tab.offset.checked_add(i.checked_mul(stride)?)?).ok()?;
        let name = strs.offset.checked_add(u32_at(b, o, end)? as u64)?;
        let (shndx, value) = if is64 {
            (u16_at(b, o + 6, end)?, u64_at(b, o + 8, end)?)
        } else {
            (u16_at(b, o + 14, end)?, u32_at(b, o + 4, end)? as u64)
        };
        let name = crate::read::cstr_at(b, usize::try_from(name).ok()?).unwrap_or_default();
        Some((name, shndx as usize, value))
    };
    for (name, shndx, value) in (0..tab.size / stride).map_while(read) {
        if let Some(a) = at.get(shndx).filter(|&&a| a != 0 && shndx != 0) {
            out.entry(name).or_insert(a.wrapping_add(value));
        }
    }
    out
}

/// Apply the relocation kinds compilers emit for code and data references.
fn relocate(
    d: &mut [u8],
    arch: Arch,
    file: usize,
    place: u64,
    ty: u32,
    value: u64,
    addend: Option<i64>,
) {
    let get32 = |d: &[u8]| {
        d.get(file..file + 4)
            .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    };
    let Some(old) = get32(d) else { return };
    let mut put32 = |v: u32| d[file..file + 4].copy_from_slice(&v.to_le_bytes());
    let s = value.wrapping_add(addend.unwrap_or(old as i32 as i64) as u64);
    let pc = s.wrapping_sub(place);
    match (arch, ty) {
        // R_X86_64_{PC32,PLT32,GOTPCREL,GOTPCRELX,REX_GOTPCRELX}
        (Arch::X86_64, 2 | 4 | 9 | 41 | 42) => put32(pc as u32),
        (Arch::X86_64, 10 | 11) => put32(s as u32),
        (Arch::X86_64, 1) | (Arch::AArch64, 257) => {
            let v = value.wrapping_add(addend.unwrap_or(0) as u64);
            if let Some(b) = d.get_mut(file..file + 8) {
                b.copy_from_slice(&v.to_le_bytes());
            }
        }
        (Arch::X86, 1) => put32(s as u32),
        // R_386_{PC32,PLT32,GOTPC}, then GOTOFF
        (Arch::X86, 2 | 4 | 10) => put32(pc as u32),
        (Arch::X86, 9) => put32(s.wrapping_sub(GOT) as u32),
        // R_AARCH64_{JUMP26,CALL26}
        (Arch::AArch64, 282 | 283) => put32(old & 0xfc00_0000 | (pc >> 2) as u32 & 0x03ff_ffff),
        // ADR_PREL_PG_HI21 and the GOT form
        (Arch::AArch64, 275 | 276 | 311) => {
            let pages = ((s & !0xfff).wrapping_sub(place & !0xfff) as i64 >> 12) as u32;
            put32(old & 0x9f00_001f | (pages & 3) << 29 | (pages >> 2 & 0x7_ffff) << 5);
        }
        // ADD_ABS_LO12_NC and the scaled load/store forms
        (Arch::AArch64, 277 | 278 | 284 | 285 | 286 | 299 | 312) => {
            let scale = match ty {
                284 => 1,
                285 => 2,
                286 | 312 => 3,
                299 => 4,
                _ => 0,
            };
            put32(old & !(0xfff << 10) | ((s as u32 & 0xfff) >> scale) << 10);
        }
        _ => {}
    }
}
