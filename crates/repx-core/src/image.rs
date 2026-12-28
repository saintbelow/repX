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
use std::collections::{BTreeMap, HashMap, HashSet};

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
    /// What the file calls the places whose names an analyst's have taken in
    /// `names`, or that it has no name for them: to go back to.
    pub renamed: BTreeMap<u64, Option<String>>,
    /// Import slots and stubs -> imported name.
    pub imports: HashMap<u64, String>,
    /// Function starts recorded by the format or its symbols.
    pub seeds: Vec<u64>,
    /// Names and imports as the file spells them, where `names` and
    /// `imports` show them demangled (see `demangle::show`).
    pub mangled: BTreeMap<u64, String>,
    pub mangled_imports: BTreeMap<u64, String>,
    /// Each function's exception landing pads (C++ `catch` and cleanup
    /// code), which only unwinding reaches: explored as part of it.
    pub landing: BTreeMap<u64, Vec<u64>>,
    /// In an object file: where the linker would write (address, bytes),
    /// which a library signature leaves open.
    pub relocated: Vec<(u64, u8)>,
    /// Where a loader writes an address, sorted: the slots of imports, and
    /// what relocations and fixups adjust. Each is a pointer, whatever its
    /// bytes may read as.
    pub pointers: Vec<u64>,
    /// The slots of a global offset table that lead back into this image, and
    /// where: a library reaches what it exports through them, since another
    /// library may replace it. The compiler never writes to one.
    pub bound: BTreeMap<u64, u64>,
    /// Texts that no zero ends, where the compiler writes them so (see
    /// [`crate::pool`]).
    pub texts: BTreeMap<u64, Text>,
    /// Where each section of an ELF or COFF object was put, 0 where it
    /// wasn't: the file itself gives no addresses.
    pub placed: Vec<u64>,
}

/// A text without a terminator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Text {
    /// Bytes.
    pub len: u32,
    /// Whether the program says its length, rather than what follows it.
    pub sure: bool,
}

impl Text {
    /// Whether it is long enough to be text rather than chance.
    pub fn fine(&self) -> bool {
        self.sure || self.len as usize >= crate::pool::LEAST
    }
}

/// Drop the C-symbol underscore Mach-O adds.
pub fn plain_name(format: Format, name: &str) -> &str {
    match format {
        Format::MachO | Format::MachOFat => name.strip_prefix('_').unwrap_or(name),
        _ => name,
    }
}

const EXTERN: &str = "extern";
const OBJECT_BASE: u64 = 0x40_0000;
const MAX_RELOCATIONS: usize = 1_000_000;

/// Where an object file's global offset table is pretended to be. Any value
/// works, because code only uses differences from it.
const GOT: u64 = 0xf00;

impl Image {
    /// Whether the file loads at one address only, so that it keeps no record
    /// of the pointers in its data.
    pub fn fixed(&self) -> bool {
        let (b, end) = (&self.data, self.program.endianness);
        let half = |o: usize| u16_at(b, o, end).unwrap_or(0);
        let word = |o: usize| u32_at(b, o, end).unwrap_or(0);
        match self.program.format {
            Format::Elf => half(0x10) == 2,
            // An executable without MH_PIE.
            Format::MachO | Format::MachOFat => {
                let at = usize::try_from(self.program.file_base).unwrap_or(0);
                word(at.saturating_add(12)) == 2 && word(at.saturating_add(24)) & 0x20_0000 == 0
            }
            // RELOCS_STRIPPED, or no DYNAMIC_BASE.
            Format::Pe => {
                let pe = word(0x3c) as usize;
                half(pe.saturating_add(22)) & 1 != 0 || half(pe.saturating_add(94)) & 0x40 == 0
            }
            Format::Coff => false,
            _ => true,
        }
    }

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
            renamed: BTreeMap::new(),
            imports: HashMap::new(),
            seeds: Vec::new(),
            mangled: BTreeMap::new(),
            mangled_imports: BTreeMap::new(),
            landing: BTreeMap::new(),
            relocated: Vec::new(),
            pointers: Vec::new(),
            bound: BTreeMap::new(),
            texts: BTreeMap::new(),
            placed: Vec::new(),
            program,
        };
        let end = im.program.endianness;
        let macho = im.program.file_base as usize;
        let object = match im.program.format {
            Format::Elf => u16_at(bytes, 0x10, end) == Some(1),
            Format::MachO | Format::MachOFat => u32_at(bytes, macho + 12, end) == Some(1),
            Format::Coff => true,
            _ => false,
        };
        if object {
            match im.program.format {
                Format::Elf => im.link_elf(),
                Format::Coff => im.link_coff(),
                _ => im.link_macho(),
            }
        } else {
            im.map();
            im.regions.sort_by_key(|r| r.va);
            // Pointers first: tables of constructors hold some.
            match im.program.format {
                Format::Elf => im.apply_relative(),
                Format::MachO | Format::MachOFat => im.apply_fixups(),
                _ => {}
            }
            im.name();
        }
        im.regions.sort_by_key(|r| r.va);
        im.note_pointers();
        im.landing = crate::eh::landing_pads(&im);
        // Unwind entries start functions, where .eh_frame_hdr didn't say.
        if !object {
            let starts = crate::eh::fde_starts(&im);
            im.seeds.extend(starts);
        }
        im.arm_mode();
        im.seeds
            .retain(|&a| im.regions.iter().any(|r| r.code && r.contains(a)));
        im.seeds.sort_unstable();
        im.seeds.dedup();
        Some(im)
    }

    /// Write the pointers a loader fills in a library or program that may
    /// load anywhere: its relative relocations (RELA addends, REL's own
    /// words, and RELR's packed lists), at load address 0, so vtables,
    /// typeinfo and pointer tables read as they will in memory.
    fn apply_relative(&mut self) {
        let end = self.program.endianness;
        let b = self.data.clone();
        let is64 = b.get(4) == Some(&2);
        let (word, shoff, shentsize, shnum) = if is64 {
            (
                8usize,
                u64_at(&b, 0x28, end).unwrap_or(0) as usize,
                u16_at(&b, 0x3a, end).unwrap_or(0) as usize,
                u16_at(&b, 0x3c, end).unwrap_or(0) as usize,
            )
        } else {
            (
                4usize,
                u32_at(&b, 0x20, end).unwrap_or(0) as usize,
                u16_at(&b, 0x2e, end).unwrap_or(0) as usize,
                u16_at(&b, 0x30, end).unwrap_or(0) as usize,
            )
        };
        let machine = u16_at(&b, 0x12, end).unwrap_or(0);
        // R_*_RELATIVE for each machine whose loaders use it.
        let relative: u32 = match machine {
            62 | 3 => 8,    // x86-64, i386
            183 => 1027,    // AArch64
            40 => 23,       // ARM
            243 | 258 => 3, // RISC-V, LoongArch
            21 => 22,       // PowerPC64
            20 => 22,       // PowerPC
            _ => return,
        };
        if shoff == 0 || shentsize == 0 || shnum > 4096 {
            return;
        }
        // Those that write the address of a symbol, whole: into its slot of the
        // global offset table, and anywhere (with an addend).
        let (slots, whole): (&[u32], u32) = match machine {
            62 | 3 => (&[6, 7], 1),
            183 => (&[1025, 1026], 257),
            40 => (&[21, 22], 2),
            243 | 258 => (&[5], if is64 { 2 } else { 1 }),
            21 => (&[20, 21], 38),
            _ => (&[20, 21], 1),
        };
        // The address of a symbol that this file defines itself, by the
        // section header of its table. The resolver of an indirect function
        // isn't the function, and a thread's variable has no one address.
        let symbol = |table: usize, i: usize| -> Option<u64> {
            let h = shoff.checked_add(table.checked_mul(shentsize)?)?;
            let (off, size) = if is64 {
                (u64_at(&b, h + 24, end)? as usize, 24)
            } else {
                (u32_at(&b, h + 16, end)? as usize, 16)
            };
            let s = off.checked_add(i.checked_mul(size)?)?;
            let (value, info, section) = if is64 {
                (
                    u64_at(&b, s + 8, end)?,
                    *b.get(s + 4)?,
                    u16_at(&b, s + 6, end)?,
                )
            } else {
                let value = u64::from(u32_at(&b, s + 4, end)?);
                (value, *b.get(s + 12)?, u16_at(&b, s + 14, end)?)
            };
            (section != 0 && value != 0 && !matches!(info & 0xf, 6 | 10)).then_some(value)
        };
        let mut writes: Vec<(u64, u64)> = Vec::new();
        let mut own: HashSet<u64> = HashSet::new();
        let read_word = |data: &[u8], va: u64, im: &Image| -> Option<u64> {
            let off = im.file_offset(va)?;
            if word == 8 {
                u64_at(data, off, end)
            } else {
                u32_at(data, off, end).map(u64::from)
            }
        };
        for i in 0..shnum {
            let h = shoff + i * shentsize;
            let Some(ty) = u32_at(&b, h + 4, end) else {
                break;
            };
            let (off, size) = if is64 {
                (
                    u64_at(&b, h + 24, end).unwrap_or(0) as usize,
                    u64_at(&b, h + 32, end).unwrap_or(0) as usize,
                )
            } else {
                (
                    u32_at(&b, h + 16, end).unwrap_or(0) as usize,
                    u32_at(&b, h + 20, end).unwrap_or(0) as usize,
                )
            };
            let flags = if is64 {
                u64_at(&b, h + 8, end).unwrap_or(0)
            } else {
                u32_at(&b, h + 8, end).unwrap_or(0) as u64
            };
            // Only what the loader reads: allocated relocation sections.
            if flags & 2 == 0 || off.checked_add(size).map_or(true, |e| e > b.len()) {
                continue;
            }
            let link = u32_at(&b, h + if is64 { 40 } else { 24 }, end).unwrap_or(0) as usize;
            match ty {
                4 | 9 => {
                    let rela = ty == 4;
                    let entry = word * if rela { 3 } else { 2 };
                    for k in 0..(size / entry).min(MAX_RELOCATIONS) {
                        let o = off + k * entry;
                        let (at, info, addend) = if is64 {
                            (
                                u64_at(&b, o, end).unwrap_or(0),
                                u64_at(&b, o + 8, end).unwrap_or(0),
                                if rela { u64_at(&b, o + 16, end) } else { None },
                            )
                        } else {
                            (
                                u32_at(&b, o, end).unwrap_or(0) as u64,
                                u32_at(&b, o + 4, end).unwrap_or(0) as u64,
                                if rela {
                                    u32_at(&b, o + 8, end).map(|v| v as i32 as i64 as u64)
                                } else {
                                    None
                                },
                            )
                        };
                        let kind = if is64 {
                            (info & 0xffff_ffff) as u32
                        } else {
                            (info & 0xff) as u32
                        };
                        let slot = slots.contains(&kind);
                        let mut to = 0;
                        if kind != relative {
                            let i = info >> if is64 { 32 } else { 8 };
                            let known = (slot || kind == whole)
                                .then(|| symbol(link, i as usize))
                                .flatten();
                            let Some(s) = known else { continue };
                            to = s;
                            own.insert(at);
                            // RISC-V fills its table with whole addresses.
                            let table = |r: &Region| r.name.starts_with(".got");
                            if slot || self.region(at).is_some_and(table) {
                                self.bound.insert(at, s);
                            }
                        }
                        let value = match addend {
                            Some(a) => a,
                            None if slot => 0,
                            None => match read_word(&b, at, self) {
                                Some(v) => v,
                                None => continue,
                            },
                        };
                        let value = to.wrapping_add(value);
                        writes.push((at, if is64 { value } else { value & 0xffff_ffff }));
                    }
                }
                19 => {
                    // SHT_RELR: an address, then bitmaps of the words after it.
                    let mut next = 0u64;
                    for k in 0..(size / word).min(MAX_RELOCATIONS) {
                        let e = if word == 8 {
                            u64_at(&b, off + k * 8, end).unwrap_or(0)
                        } else {
                            u32_at(&b, off + k * 4, end).unwrap_or(0) as u64
                        };
                        if e & 1 == 0 {
                            if let Some(v) = read_word(&b, e, self) {
                                writes.push((e, v));
                            }
                            next = e.wrapping_add(word as u64);
                        } else {
                            let mut bits = e >> 1;
                            let mut at = next;
                            while bits != 0 {
                                if bits & 1 == 1 {
                                    if let Some(v) = read_word(&b, at, self) {
                                        writes.push((at, v));
                                    }
                                }
                                bits >>= 1;
                                at = at.wrapping_add(word as u64);
                            }
                            next = next.wrapping_add((word as u64) * (word as u64 * 8 - 1));
                        }
                    }
                }
                _ => {}
            }
        }
        for (at, value) in writes {
            self.put_pointer(at, value);
        }
        // What this file defines is no import.
        self.program.slots.retain(|(at, _)| !own.contains(at));
    }

    /// Write the pointers dyld fills in, as [`Image::apply_relative`] does for
    /// ELF. Programs for recent systems don't store them: a chained fixup
    /// packs each one with the distance to the next. The slots it binds to
    /// other images' symbols are imports.
    fn apply_fixups(&mut self) {
        use crate::structure::macho::{fixes, Fix};
        let slice = usize::try_from(self.program.file_base).unwrap_or(usize::MAX);
        let fixes = self.data.get(slice..).map(fixes).unwrap_or_default();
        if fixes.is_empty() {
            return;
        }
        // A name may be bound though this image defines it too, as C++
        // templates are: any copy will do, and this one is at hand.
        let own: HashMap<String, u64> = self
            .program
            .symbols
            .iter()
            .filter(|s| s.defined && s.value != 0)
            .map(|s| (s.name.clone(), s.value))
            .collect();
        for (at, fix) in fixes {
            match fix {
                Fix::Rebase(to) => self.put_pointer(at, to),
                Fix::Bind(name, more) => {
                    // "libSystem/_printf": the library, then its symbol.
                    let symbol = name.split_once('/').map_or(&*name, |n| n.1);
                    if let Some(to) = own.get(symbol) {
                        self.put_pointer(at, to.wrapping_add(more as u64));
                        continue;
                    }
                    let name = plain_name(self.program.format, symbol);
                    if !name.is_empty() && self.region(at).is_some() {
                        self.imports.insert(at, name.to_string());
                    }
                }
            }
        }
    }

    /// Gather [`Image::pointers`]: beside those [`Image::put_pointer`] wrote,
    /// what the file adjusts, the slots of imports, and the whole addresses in
    /// an object file. Addresses inside code belong to its instructions.
    fn note_pointers(&mut self) {
        let word = self.ptr_size();
        let holds = |at: u64| {
            self.region(at)
                .is_some_and(|r| !r.code && at - r.va < r.len as u64)
        };
        let mut all = self.pointers.clone();
        all.extend(&self.program.pointers);
        all.extend(self.imports.keys());
        let whole = self
            .relocated
            .iter()
            .filter(|(_, n)| usize::from(*n) == word);
        all.extend(
            whole
                .map(|(a, _)| *a)
                .filter(|&a| self.ptr(a).is_some_and(|to| self.region(to).is_some())),
        );
        all.retain(|&a| holds(a));
        all.sort_unstable();
        all.dedup();
        self.pointers = all;
    }

    /// What a call or a jump through a slot reaches, where that is certain:
    /// the slot itself for an import, or a place in this image.
    pub fn through(&self, slot: u64) -> Option<u64> {
        if self.imports.contains_key(&slot) {
            return Some(slot);
        }
        self.bound.get(&slot).copied()
    }

    /// The first pointer a loader writes from one address up to another.
    pub fn pointer_in(&self, from: u64, to: u64) -> Option<u64> {
        let i = self.pointers.partition_point(|&a| a < from);
        self.pointers.get(i).copied().filter(|&a| a < to)
    }

    /// Store a pointer in the bytes mapped at an address.
    fn put_pointer(&mut self, at: u64, value: u64) {
        self.pointers.push(at);
        let word = self.ptr_size();
        let little = self.program.endianness == Endianness::Little;
        let bytes = if little {
            value.to_le_bytes()
        } else {
            (value << (64 - 8 * word as u32)).to_be_bytes()
        };
        let Some(off) = self.file_offset(at) else {
            return;
        };
        if let Some(dst) = off
            .checked_add(word)
            .and_then(|e| self.data.get_mut(off..e))
        {
            dst.copy_from_slice(&bytes[..word]);
        }
    }

    /// Map headerless code (shellcode, firmware, a memory dump) at `base`.
    pub fn raw(bytes: &[u8], arch: Arch, base: u64) -> Image {
        let mut program = Program::from_detection(&crate::format::detect(&[]));
        program.arch = arch;
        program.endianness = match arch.endianness() {
            Endianness::Big => Endianness::Big,
            _ => Endianness::Little,
        };
        program.word_size = match arch.word_size() {
            WordSize::Bits32 => WordSize::Bits32,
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
            renamed: BTreeMap::new(),
            imports: HashMap::new(),
            seeds: vec![base],
            mangled: BTreeMap::new(),
            mangled_imports: BTreeMap::new(),
            landing: BTreeMap::new(),
            relocated: Vec::new(),
            pointers: Vec::new(),
            bound: BTreeMap::new(),
            texts: BTreeMap::new(),
            placed: Vec::new(),
            program,
        }
    }

    pub fn arch(&self) -> Arch {
        self.program.arch
    }

    /// 32-bit ARM code is ARM or Thumb. An odd entry point, a majority of
    /// odd function symbols, or more `$t` than `$a` mapping symbols makes
    /// the image Thumb; either way the low address bit, which only marks
    /// the mode, is dropped from names and function starts. A binary that
    /// mixes both modes decodes in its majority mode.
    fn arm_mode(&mut self) {
        let thumb = match self.program.arch {
            Arch::Arm | Arch::ArmBe => false,
            Arch::Thumb | Arch::ThumbBe => true,
            _ => return,
        };
        let (mut odd, mut even, mut t, mut a) = (0usize, 0usize, 0usize, 0usize);
        for s in self.program.symbols.iter().filter(|s| s.defined) {
            match s.name.as_str() {
                n if n == "$t" || n.starts_with("$t.") => t += 1,
                n if n == "$a" || n.starts_with("$a.") => a += 1,
                _ if s.kind == SymKind::Function => {
                    if s.value & 1 == 1 {
                        odd += 1
                    } else {
                        even += 1
                    }
                }
                _ => {}
            }
        }
        let entry_odd = self.entry.is_some_and(|e| e & 1 == 1);
        if !thumb && (entry_odd || odd > even || (odd == even && t > a)) {
            self.program.arch = match self.program.arch {
                Arch::ArmBe => Arch::ThumbBe,
                _ => Arch::Thumb,
            };
        }
        for a in &mut self.seeds {
            *a &= !1;
        }
        if let Some(e) = &mut self.entry {
            *e &= !1;
        }
        let names = std::mem::take(&mut self.names);
        for (va, n) in names {
            self.names.entry(va & !1).or_insert(n);
        }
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
            // ARM's mapping symbols ($x, $d) and an assembler's local labels
            // (.L0) aren't names.
            let label = s.name.starts_with('$') || s.name.starts_with(".L");
            if matches!(s.kind, SymKind::File | SymKind::Section) || label {
                continue;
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
        let started: Vec<u64> = self.startup().into_iter().map(|s| s.0).collect();
        self.seeds.extend(started);
    }

    /// Code the loader runs by itself, and when: constructors, destructors
    /// and thread-local storage callbacks. Malware likes to start there,
    /// before a debugger stops at the entry point.
    pub fn startup(&self) -> Vec<(u64, &'static str)> {
        const BEFORE: &str = "runs before the entry point";
        const AFTER: &str = "runs as the program ends";
        let p = &self.program;
        let mut out: Vec<(u64, &'static str)> = Vec::new();
        let callback = "TLS callback: runs before the entry point, and for each thread";
        out.extend(p.callbacks.iter().map(|&a| (a, callback)));
        let ptr = self.ptr_size() as u64;
        for r in &self.regions {
            let name = r.name.rsplit(',').next().unwrap_or(&r.name);
            let (when, step) = match name {
                ".init" if r.code => {
                    out.push((r.va, BEFORE));
                    continue;
                }
                ".fini" if r.code => {
                    out.push((r.va, AFTER));
                    continue;
                }
                ".init_array" | ".preinit_array" | ".ctors" | "__mod_init_func" => (BEFORE, ptr),
                ".fini_array" | ".dtors" | "__mod_term_func" => (AFTER, ptr),
                // Offsets from the header, which newer Mach-O linkers write.
                "__init_offsets" => (BEFORE, 4),
                _ => continue,
            };
            let text = p.segments.iter().find(|s| s.name == "__TEXT");
            let base = text.map_or(0, |s| s.vaddr);
            for i in 0..(r.len as u64 / step).min(4096) {
                let at = r.va + i * step;
                let to = if name == "__init_offsets" {
                    self.u32(at).map(|o| base.wrapping_add(u64::from(o)))
                } else {
                    self.ptr(at)
                };
                // The low bit of an ARM address says which mode it is in.
                let to = to.map(|t| match p.arch {
                    Arch::Arm | Arch::ArmBe | Arch::Thumb | Arch::ThumbBe => t & !1,
                    _ => t,
                });
                out.extend(to.filter(|t| self.is_code(*t)).map(|t| (t, when)));
            }
        }
        out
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

    /// The library each import comes from, by the address of its slot or
    /// stub, where the format says: a PE's import tables, a Mach-O's
    /// two-level names. ELF finds names in any library it loads.
    pub fn import_libraries(&self) -> HashMap<u64, &str> {
        let p = &self.program;
        let mut out: HashMap<u64, &str> = HashMap::new();
        for &(va, k) in &p.slot_library {
            if let Some(l) = p.libraries.get(k as usize) {
                out.insert(va, l);
            }
        }
        let bound: HashMap<&str, &str> = p
            .symbols
            .iter()
            .filter(|s| !s.defined)
            .filter_map(|s| {
                let l = crate::parse::import_library(p, s)?;
                Some((plain_name(p.format, &s.name), l))
            })
            .collect();
        if !bound.is_empty() {
            for (&va, n) in &self.imports {
                // Names may show demangled; the file has the other spelling.
                let n = self.mangled_imports.get(&va).unwrap_or(n);
                if let Some(l) = bound.get(n.as_str()) {
                    out.entry(va).or_insert(l);
                }
            }
        }
        out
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

    /// The printable string at `va`, if there is one: up to its NUL, or as
    /// long as the program says.
    pub fn string(&self, va: u64) -> Option<String> {
        let b = self.bytes(va);
        if let Some(t) = self.texts.get(&va) {
            let s = b.get(..t.len as usize).filter(|_| t.fine())?;
            return std::str::from_utf8(s).ok().map(str::to_string);
        }
        let n = b.iter().take(4096).position(|&c| c == 0)?;
        let s = std::str::from_utf8(&b[..n]).ok()?;
        let fine = n >= 2
            && s.chars()
                .all(|c| !c.is_control() || matches!(c, '\n' | '\t' | '\r' | '\x1b'));
        // An address may read as text, but never is.
        let end = va.saturating_add(n as u64);
        (fine && self.pointer_in(va, end).is_none()).then(|| s.to_string())
    }

    /// Whether an instruction can start at an address: most processors want
    /// theirs aligned.
    pub fn may_start(&self, va: u64) -> bool {
        use Arch::*;
        let step = match self.program.arch {
            AArch64 | PowerPc | PowerPcLe | PowerPc64 | PowerPc64Le | Sparc | Sparc64 | Hexagon => {
                4
            }
            RiscV32 | RiscV64 | S390 | SuperH | SuperHLe | M68k | Msp430 | Avr => 2,
            // On ARM and MIPS an odd address means the shorter instructions.
            _ => 1,
        };
        va % step == 0
    }

    /// Give every loadable section an address, high enough that ordinary
    /// constants like 4096 aren't mistaken for pointers. Returns the address
    /// of each section (0 if not loaded) and the first free one.
    fn lay_out(
        &mut self,
        load: impl Fn(&crate::parse::Section) -> bool,
        code: impl Fn(&crate::parse::Section) -> bool,
    ) -> (Vec<u64>, u64) {
        let sections = self.program.sections.clone();
        let mut at = vec![0u64; sections.len()];
        let mut next = OBJECT_BASE;
        for (i, s) in sections
            .iter()
            .enumerate()
            .filter(|(_, s)| load(s) && s.size > 0)
        {
            at[i] = next;
            let file = if s.kind == "NOBITS" || s.offset == 0 {
                0
            } else {
                s.size
            };
            self.add(&s.name, (next, s.size), (s.offset, file), s.perms, code(s));
            next = next.saturating_add(s.size).saturating_add(0x1f) & !0xf;
        }
        self.placed.clone_from(&at);
        (at, next)
    }

    /// Map undefined symbols into the synthetic region.
    fn add_externs(&mut self, x: Externs) {
        if !x.at.is_empty() {
            let size = x.at.len() as u64 * 16;
            self.regions.push(Region {
                name: EXTERN.into(),
                va: x.base,
                size,
                off: 0,
                len: 0,
                perms: Perms::default(),
                code: false,
            });
            for (n, a) in x.at {
                let name = self.object_name(&n).to_string();
                self.imports.insert(a, name);
            }
        }
        self.entry = None;
    }

    /// 32-bit Windows prefixes C names with an underscore, like Mach-O.
    fn object_name<'n>(&self, name: &'n str) -> &'n str {
        match (self.program.format, self.program.arch) {
            (Format::Coff, Arch::X86) => name.strip_prefix('_').unwrap_or(name),
            (f, _) => plain_name(f, name),
        }
    }

    fn name_object_symbol(&mut self, name: &str, va: u64, function: bool) {
        if name.is_empty()
            || name.starts_with('$')
            || name.starts_with("ltmp")
            || name.starts_with("l_.")
        {
            return; // assembler-local labels
        }
        let name = self.object_name(name).to_string();
        self.names.insert(va, name);
        if function {
            self.seeds.push(va);
        }
    }

    /// COFF: addends are stored in the code, and calls are relative to the
    /// end of the field.
    fn link_coff(&mut self) {
        use crate::parse::coff;
        let b = self.data.clone();
        let Some(l) = coff::layout(&b) else {
            // An import stub has no code; its symbol is all there is.
            return;
        };
        let (at, next) = self.lay_out(
            |s| s.perms.r && !s.name.starts_with(".debug"),
            |s| s.perms.x,
        );
        let mut x = Externs::after(next);
        let mut resolve = |i: usize| -> Option<u64> {
            let r = coff::record(&b, &l, i)?;
            match r.section {
                0 => Some(x.get(&r.name)),
                n if n > 0 => at
                    .get(n as usize - 1)
                    .filter(|&&a| a != 0)
                    .map(|a| a + r.value as u64),
                _ => None,
            }
        };
        let mut patches = Vec::new();
        for (i, &base) in at.iter().enumerate().filter(|(_, a)| **a != 0) {
            let data = u32_at(&b, l.sections + i * 40 + 20, Endianness::Little);
            let data = data.unwrap_or(0) as usize;
            for r in l.relocations(&b, i) {
                let (off, ty) = (r.offset, r.ty);
                let (Some(value), file) = (resolve(r.symbol as usize), data + off as usize) else {
                    continue;
                };
                let old = u32_at(&b, file, Endianness::Little).unwrap_or(0) as i32 as i64;
                let (fix, addend) = match (l.arch, ty) {
                    (Arch::X86_64, 4..=9) => (Fix::Pc32, old - (ty as i64)),
                    (Arch::X86, 0x14) => (Fix::Pc32, old - 4),
                    (Arch::X86_64, 1) | (Arch::AArch64, 14) => (
                        Fix::Abs64,
                        u64_at(&b, file, Endianness::Little).unwrap_or(0) as i64,
                    ),
                    (Arch::X86_64, 2 | 3) | (Arch::X86, 6 | 7) | (Arch::AArch64, 1 | 2) => {
                        (Fix::Abs32, old)
                    }
                    (Arch::AArch64, 3) => (Fix::Branch26, 0),
                    (Arch::AArch64, 4) => (Fix::Page21, 0),
                    (Arch::AArch64, 6 | 7) => (Fix::Low12, 0),
                    _ => continue,
                };
                patches.push(Patch {
                    file,
                    place: base + off as u64,
                    fix,
                    value,
                    addend,
                });
            }
        }
        let mut named = Vec::new();
        let mut i = 0;
        while let Some(r) = (i < l.symbol_count)
            .then(|| coff::record(&b, &l, i))
            .flatten()
        {
            i += 1 + r.aux;
            let section = usize::try_from(r.section - 1)
                .ok()
                .filter(|&s| at.get(s).is_some_and(|&a| a != 0));
            if let Some(s) = section
                .filter(|_| matches!(r.class, 2 | 3) && !(r.class == 3 && r.aux > 0 && !r.function))
            {
                let code = self.program.sections[s].perms.x;
                named.push((
                    r.name,
                    at[s] + r.value as u64,
                    code && (r.function || r.class == 2),
                ));
            }
        }
        patches.iter().for_each(|p| p.apply(&mut self.data));
        self.relocated
            .extend(patches.iter().map(|p| (p.place, p.width())));
        for (n, va, f) in named {
            self.name_object_symbol(&n, va, f);
        }
        self.add_externs(x);
    }

    /// Mach-O `.o`: sections already have addresses in one space starting at
    /// zero, so moving them is a single shift.
    fn link_macho(&mut self) {
        let p = self.program.clone();
        let (b, end, base) = (self.data.clone(), p.endianness, p.file_base as usize);
        for s in &p.sections {
            let file = if s.offset == p.file_base { 0 } else { s.size };
            self.add(
                &s.name,
                (s.addr.wrapping_add(OBJECT_BASE), s.size),
                (s.offset, file),
                s.perms,
                s.kind == "code",
            );
        }
        let top = p
            .sections
            .iter()
            .map(|s| s.addr.saturating_add(s.size))
            .max()
            .unwrap_or(0);
        let mut x = Externs::after(OBJECT_BASE.saturating_add(top));
        let is64 = p.word_size == WordSize::Bits64;
        let mut patches = Vec::new();
        for s in crate::parse::macho::object_relocations(&b, base, end) {
            let file = s.data + s.offset as usize;
            let place = (s.addr + s.offset as u64).wrapping_add(OBJECT_BASE);
            let value = match (&s.symbol, s.target) {
                (Some(n), None) => x.get(n),
                (_, Some(v)) => v.wrapping_add(OBJECT_BASE),
                _ => continue,
            };
            let old = u32_at(&b, file, end).unwrap_or(0) as i32 as i64;
            let (fix, addend) = match (p.arch, s.kind) {
                (_, 0) if s.length == 3 => (Fix::Abs64, u64_at(&b, file, end).unwrap_or(0) as i64),
                (Arch::X86_64, 1..=4) => (Fix::Pc32, old - 4),
                (Arch::X86_64, 6..=8) => (Fix::Pc32, old - 4 - [1, 2, 4][s.kind as usize - 6]),
                (Arch::AArch64, 2) => (Fix::Branch26, s.addend),
                (Arch::AArch64, 3 | 5) => (Fix::Page21, s.addend),
                (Arch::AArch64, 4 | 6) => (Fix::Low12, s.addend),
                _ => continue,
            };
            // A pointer to something in this file already holds its address.
            let addend = if fix == Fix::Abs64 && s.section_relative {
                addend - s.target.unwrap_or(0) as i64
            } else {
                addend
            };
            patches.push(Patch {
                file,
                place,
                fix,
                value,
                addend,
            });
        }
        patches.iter().for_each(|p| p.apply(&mut self.data));
        self.relocated
            .extend(patches.iter().map(|p| (p.place, p.width())));
        if !is64 {
            self.program
                .notes
                .push("32-bit Mach-O object: references aren't resolved".into());
        }
        for s in p.symbols.iter().filter(|s| s.defined) {
            let va = s.value.wrapping_add(OBJECT_BASE);
            let code = self.regions.iter().any(|r| r.code && r.contains(va));
            self.name_object_symbol(&s.name, va, code);
        }
        self.add_externs(x);
    }

    /// Lay out a relocatable ELF object and apply its relocations.
    fn link_elf(&mut self) {
        let p = self.program.clone();
        let (end, is64) = (p.endianness, p.word_size == WordSize::Bits64);
        let (at, next) = self.lay_out(|s| s.perms.r, |s| s.perms.x);
        let word = if is64 { 8usize } else { 4 };
        let mut externs = Externs::after(next);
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
            Some(externs.get(&n))
        };
        let symtab = p.sections.iter().position(|s| s.kind == "SYMTAB");
        let mut patches: Vec<Patch> = Vec::new();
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
                let Some(fix) = elf_fix(p.arch, ty).filter(|_| off < p.sections[ti].size) else {
                    continue;
                };
                let place = at[ti].wrapping_add(off);
                let stored = || u32_at(&b, file, end).unwrap_or(0) as i32 as i64;
                patches.push(Patch {
                    file,
                    place,
                    fix,
                    value,
                    addend: addend.unwrap_or_else(stored),
                });
            }
        }
        patches.iter().for_each(|p| p.apply(&mut self.data));
        self.relocated
            .extend(patches.iter().map(|p| (p.place, p.width())));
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
        self.add_externs(externs);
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

/// Addresses for symbols defined elsewhere, 16 bytes apart.
struct Externs {
    base: u64,
    at: BTreeMap<String, u64>,
}

impl Externs {
    fn after(next: u64) -> Externs {
        Externs {
            base: next.saturating_add(0xfff) & !0xfff,
            at: BTreeMap::new(),
        }
    }

    fn get(&mut self, name: &str) -> u64 {
        // `__imp_x` is the pointer to `x`; they are the same import.
        let name = name.strip_prefix("__imp_").unwrap_or(name);
        let next = self.base + self.at.len() as u64 * 16;
        *self.at.entry(name.to_string()).or_insert(next)
    }
}

/// What a relocation writes, independent of the object format.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Fix {
    /// `S + A - P`, 32 bits.
    Pc32,
    Abs32,
    Abs64,
    /// `S + A - GOT`, 32 bits.
    GotOffset,
    /// AArch64 `b`/`bl`.
    Branch26,
    /// AArch64 `adrp`.
    Page21,
    /// AArch64 `add` or scaled load/store of the low 12 bits.
    Low12,
}

struct Patch {
    file: usize,
    place: u64,
    fix: Fix,
    value: u64,
    addend: i64,
}

/// The ELF relocation types compilers emit for code and data references.
fn elf_fix(arch: Arch, ty: u32) -> Option<Fix> {
    Some(match (arch, ty) {
        // R_X86_64_{PC32,PLT32,GOTPCREL,GOTPCRELX,REX_GOTPCRELX}
        (Arch::X86_64, 2 | 4 | 9 | 41 | 42) => Fix::Pc32,
        (Arch::X86_64, 10 | 11) | (Arch::X86, 1) => Fix::Abs32,
        (Arch::X86_64, 1) | (Arch::AArch64, 257) => Fix::Abs64,
        // R_386_{PC32,PLT32,GOTPC}, then GOTOFF
        (Arch::X86, 2 | 4 | 10) => Fix::Pc32,
        (Arch::X86, 9) => Fix::GotOffset,
        // R_AARCH64_{JUMP26,CALL26}
        (Arch::AArch64, 282 | 283) => Fix::Branch26,
        // ADR_PREL_PG_HI21 and the GOT form
        (Arch::AArch64, 275 | 276 | 311) => Fix::Page21,
        // ADD_ABS_LO12_NC and the scaled load/store forms
        (Arch::AArch64, 277 | 278 | 284 | 285 | 286 | 299 | 312) => Fix::Low12,
        _ => return None,
    })
}

impl Patch {
    /// How many bytes the relocation writes.
    fn width(&self) -> u8 {
        match self.fix {
            Fix::Abs64 => 8,
            _ => 4,
        }
    }

    fn apply(&self, d: &mut [u8]) {
        let s = self.value.wrapping_add(self.addend as u64);
        let pc = s.wrapping_sub(self.place);
        if self.fix == Fix::Abs64 {
            if let Some(b) = self
                .file
                .checked_add(8)
                .and_then(|e| d.get_mut(self.file..e))
            {
                b.copy_from_slice(&s.to_le_bytes());
            }
            return;
        }
        let Some(b) = self
            .file
            .checked_add(4)
            .and_then(|e| d.get_mut(self.file..e))
        else {
            return;
        };
        let old = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
        let new = match self.fix {
            Fix::Pc32 => pc as u32,
            Fix::Abs32 | Fix::Abs64 => s as u32,
            Fix::GotOffset => s.wrapping_sub(GOT) as u32,
            Fix::Branch26 => old & 0xfc00_0000 | (pc >> 2) as u32 & 0x03ff_ffff,
            Fix::Page21 => {
                let pages = ((s & !0xfff).wrapping_sub(self.place & !0xfff) as i64 >> 12) as u32;
                old & 0x9f00_001f | (pages & 3) << 29 | (pages >> 2 & 0x7_ffff) << 5
            }
            Fix::Low12 => {
                // Loads and stores scale the offset by their access size.
                let scale = match (old >> 24 & 0x3b, old >> 26 & 1, old >> 23 & 1) {
                    (0x39, 1, 1) => 4,
                    (0x39, ..) => old >> 30,
                    _ => 0,
                };
                old & !(0xfff << 10) | ((s as u32 & 0xfff) >> scale) << 10
            }
        };
        b.copy_from_slice(&new.to_le_bytes());
    }
}
