//! Windows object files: COFF `.obj`/`.o`, `/bigobj`, and the short import
//! stubs that make up import libraries.
//!
//! COFF objects have no magic number, so [`machine`] checks that the header
//! is consistent with the file before claiming one.

use super::{Perms, Program, Section, SymKind, Symbol};
use crate::arch::{Arch, Endianness::Little, WordSize};
use crate::format::{Detection, Format};
use crate::read::{cstr_at, fixed_name, u16_at, u32_at, u8_at};

const MAX_SYMBOLS: usize = 1_000_000;
const MAX_RELOCATIONS: usize = 1_000_000;
/// Class id that marks a `/bigobj` header.
const BIGOBJ: [u8; 16] = [
    0xc7, 0xa1, 0xba, 0xd1, 0xee, 0xba, 0xa9, 0x4b, 0xaf, 0x20, 0xfa, 0xf6, 0x6a, 0xa4, 0xdc, 0xb8,
];

fn arch(machine: u16) -> Option<Arch> {
    Some(match machine {
        0x8664 => Arch::X86_64,
        0x014c => Arch::X86,
        0xaa64 => Arch::AArch64,
        0x01c0 => Arch::Arm,
        0x01c2 | 0x01c4 => Arch::Thumb,
        _ => return None,
    })
}

/// Where the tables are, for either header form.
pub struct Layout {
    pub arch: Arch,
    pub machine: u16,
    pub sections: usize,
    pub count: usize,
    pub symbols: usize,
    pub symbol_count: usize,
    /// Symbol records are 18 bytes, or 20 under `/bigobj`.
    pub stride: usize,
}

pub fn layout(b: &[u8]) -> Option<Layout> {
    let big = b.get(..4) == Some(&[0, 0, 0xff, 0xff]) && b.get(12..28) == Some(&BIGOBJ);
    let l = if big {
        Layout {
            arch: arch(u16_at(b, 6, Little)?)?,
            machine: u16_at(b, 6, Little)?,
            sections: 56,
            count: u32_at(b, 44, Little)? as usize,
            symbols: u32_at(b, 48, Little)? as usize,
            symbol_count: u32_at(b, 52, Little)? as usize,
            stride: 20,
        }
    } else {
        // An image has an optional header; an object doesn't.
        if u16_at(b, 16, Little)? != 0 {
            return None;
        }
        Layout {
            arch: arch(u16_at(b, 0, Little)?)?,
            machine: u16_at(b, 0, Little)?,
            sections: 20,
            count: u16_at(b, 2, Little)? as usize,
            symbols: u32_at(b, 8, Little)? as usize,
            symbol_count: u32_at(b, 12, Little)? as usize,
            stride: 18,
        }
    };
    let table_end = l.sections.checked_add(l.count.checked_mul(40)?)?;
    let symbols_end = l
        .symbols
        .checked_add(l.symbol_count.checked_mul(l.stride)?)?;
    let fits = l.count > 0 && table_end <= b.len() && symbols_end <= b.len();
    // Every section's data must be inside the file too.
    let sane = fits
        && (0..l.count).all(|i| {
            let h = l.sections + i * 40;
            let (size, at) = (
                u32_at(b, h + 16, Little).unwrap_or(0) as usize,
                u32_at(b, h + 20, Little).unwrap_or(0) as usize,
            );
            at == 0 || at.checked_add(size).is_some_and(|e| e <= b.len())
        });
    sane.then_some(l)
}

/// One relocation: where its record is in the file, which byte of its
/// section it changes, the symbol it names and its type.
pub struct Relocation {
    pub at: usize,
    pub offset: u32,
    pub symbol: u32,
    pub ty: u16,
}

impl Layout {
    /// The name of a section, counted from 0.
    pub fn section(&self, b: &[u8], i: usize) -> String {
        let strings = self.symbols + self.symbol_count * self.stride;
        section_name(b, self.sections + i * 40, strings)
    }

    /// The relocations of a section, counted from 0.
    pub fn relocations(&self, b: &[u8], i: usize) -> Vec<Relocation> {
        let h = self.sections + i * 40;
        let word = |o: usize| u32_at(b, h + o, Little).unwrap_or(0) as usize;
        let table = word(24);
        let mut count = u16_at(b, h + 32, Little).unwrap_or(0) as usize;
        let mut first = 0;
        if count == 0xffff && word(36) & 0x0100_0000 != 0 {
            // More than fit: the first record holds the count.
            count = u32_at(b, table, Little).unwrap_or(0) as usize;
            first = 1;
        }
        (first..count.min(MAX_RELOCATIONS))
            .map_while(|k| {
                let at = table + k * 10;
                Some(Relocation {
                    at,
                    offset: u32_at(b, at, Little)?,
                    symbol: u32_at(b, at + 4, Little)?,
                    ty: u16_at(b, at + 8, Little)?,
                })
            })
            .collect()
    }
}

/// A short import object: `(architecture, symbol, library)`.
fn import(b: &[u8]) -> Option<(Arch, String, String)> {
    if b.get(..4) != Some(&[0, 0, 0xff, 0xff]) || u16_at(b, 4, Little)? != 0 {
        return None;
    }
    let name = cstr_at(b, 20)?;
    let dll = cstr_at(b, 20 + name.len() + 1)?;
    (!name.is_empty() && !dll.is_empty()).then_some((arch(u16_at(b, 6, Little)?)?, name, dll))
}

/// Architecture, if this is a COFF object or import stub.
pub fn machine(b: &[u8]) -> Option<Arch> {
    import(b).map(|i| i.0).or_else(|| layout(b).map(|l| l.arch))
}

/// A name of up to 8 bytes, or `/offset` into the string table.
fn section_name(b: &[u8], at: usize, strings: usize) -> String {
    let short = fixed_name(b, at, 8).unwrap_or_default();
    let long = short
        .strip_prefix('/')
        .and_then(|n| n.parse::<usize>().ok());
    long.and_then(|o| cstr_at(b, strings.checked_add(o)?))
        .unwrap_or(short)
}

/// One symbol record: name, value, 1-based section (0 undefined, negative
/// special), type, storage class, and how many auxiliary records follow.
pub struct Record {
    pub name: String,
    pub value: u32,
    pub section: i32,
    pub function: bool,
    pub class: u8,
    pub aux: usize,
}

pub fn record(b: &[u8], l: &Layout, i: usize) -> Option<Record> {
    let at = l.symbols.checked_add(i.checked_mul(l.stride)?)?;
    let strings = l.symbols + l.symbol_count * l.stride;
    let name = if u32_at(b, at, Little)? == 0 {
        cstr_at(b, strings.checked_add(u32_at(b, at + 4, Little)? as usize)?)?
    } else {
        fixed_name(b, at, 8)?
    };
    let wide = l.stride == 20;
    let section = if wide {
        u32_at(b, at + 12, Little)? as i32
    } else {
        u16_at(b, at + 12, Little)? as i16 as i32
    };
    let t = at + if wide { 16 } else { 14 };
    Some(Record {
        name,
        value: u32_at(b, at + 8, Little)?,
        section,
        function: u16_at(b, t, Little)? >> 4 == 2,
        class: u8_at(b, t + 2)?,
        aux: u8_at(b, t + 3)? as usize,
    })
}

pub fn parse(b: &[u8], det: &Detection) -> Option<Program> {
    let mut p = Program::from_detection(det);
    p.format = Format::Coff;
    let symbol = |name: String, value: u64, kind, global, defined| Symbol {
        name,
        value,
        size: 0,
        kind,
        global,
        defined,
        lib_ordinal: None,
    };
    if let Some((_, name, dll)) = import(b) {
        p.notes.push(format!("import stub: {name} from {dll}"));
        p.symbols
            .push(symbol(name, 0, SymKind::Function, true, false));
        p.libraries.push(dll);
        return Some(p);
    }
    let l = layout(b)?;
    for i in 0..l.count {
        let h = l.sections + i * 40;
        let flags = u32_at(b, h + 36, Little)?;
        p.sections.push(Section {
            name: l.section(b, i),
            addr: 0,
            offset: u32_at(b, h + 20, Little)? as u64,
            size: u32_at(b, h + 16, Little)? as u64,
            kind: if flags & 0x20 != 0 {
                "code"
            } else if flags & 0x80 != 0 {
                "NOBITS"
            } else {
                "data"
            }
            .into(),
            perms: Perms::rwx(
                flags & 0x4000_0000 != 0,
                flags & 0x8000_0000 != 0,
                flags & 0x2000_0000 != 0,
            ),
        });
    }
    let mut i = 0;
    while i < l.symbol_count.min(MAX_SYMBOLS) {
        let Some(r) = record(b, &l, i) else { break };
        i += 1 + r.aux;
        // External (2) and static (3); a static at 0 with aux records names
        // its section.
        let names_section = r.class == 3 && r.value == 0 && r.aux > 0 && !r.function;
        if !matches!(r.class, 2 | 3) || names_section || r.section < 0 || r.name.is_empty() {
            continue;
        }
        let code = r.section > 0
            && p.sections
                .get(r.section as usize - 1)
                .is_some_and(|s| s.perms.x);
        let kind = if r.function || (code && r.class == 2) {
            SymKind::Function
        } else {
            SymKind::Object
        };
        p.symbols.push(symbol(
            r.name,
            r.value as u64,
            kind,
            r.class == 2,
            r.section > 0,
        ));
    }
    p.word_size = if matches!(l.arch, Arch::X86 | Arch::Arm | Arch::Thumb) {
        WordSize::Bits32
    } else {
        WordSize::Bits64
    };
    p.notes
        .push("relocatable object: not linked, so addresses are assigned by repX".into());
    Some(p)
}
