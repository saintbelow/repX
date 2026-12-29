//! Mach-O structural parser (thin + fat, 32- and 64-bit, both byte orders).
//!
//! Walks the mach_header and its load commands: `LC_SEGMENT(_64)` for segments
//! and their sections, `LC_SYMTAB` for the symbol/string tables, `LC_MAIN` /
//! `LC_UNIXTHREAD` for the entry point, and `LC_LOAD_DYLIB` family for linked
//! libraries. Fat/universal images are parsed per slice at the slice's file
//! offset. All reads are bounds-checked relative to the whole buffer.

use super::{Perms, Program, Section, Segment, SymKind, Symbol};
use crate::arch::{Arch, Endianness, WordSize};
use crate::format::Format;
use crate::read::{cstr_at, fixed_name, to_usize, u16_at, u32_at, u64_at, u8_at};

const LC_SEGMENT: u32 = 0x1;
const LC_SYMTAB: u32 = 0x2;
const LC_UNIXTHREAD: u32 = 0x5;
const LC_DYSYMTAB: u32 = 0xb;
const LC_FUNCTION_STARTS: u32 = 0x26;
const LC_LOAD_DYLIB: u32 = 0xc;
const LC_SEGMENT_64: u32 = 0x19;
const LC_LOAD_WEAK_DYLIB: u32 = 0x8000_0018;
const LC_MAIN: u32 = 0x8000_0028;
const LC_CODE_SIGNATURE: u32 = 0x1d;
const LC_REEXPORT_DYLIB: u32 = 0x8000_001f;
const LC_LAZY_LOAD_DYLIB: u32 = 0x20;
const LC_LOAD_UPWARD_DYLIB: u32 = 0x8000_0023;

const CPU_ARCH_ABI64: u32 = 0x0100_0000;
const MAX_SYMBOLS: usize = 200_000;
const MAX_LOAD_CMDS: u32 = 10_000; // ncmds sanity cap

/// The fat-header slice table: `(cputype, file offset)` per slice, or `None`
/// if `b` is not a fat image. Truncated tables yield the entries that fit.
fn fat_slices(b: &[u8]) -> Option<Vec<(u32, usize)>> {
    let magic = u32_at(b, 0, Endianness::Big)?;
    let is64_fat = magic == 0xcafe_babf;
    if magic != 0xcafe_babe && !is64_fat {
        return None;
    }
    let nfat = u32_at(b, 4, Endianness::Big)?.min(0x20) as usize;
    let entry_size = if is64_fat { 32 } else { 20 };
    let mut out = Vec::with_capacity(nfat);
    for i in 0..nfat {
        let off = 8 + i * entry_size;
        // fat_arch{,_64}: cputype, cpusubtype, offset, ... (all big-endian).
        let cputype = match u32_at(b, off, Endianness::Big) {
            Some(c) => c,
            None => break,
        };
        let slice_off = if is64_fat {
            u64_at(b, off + 8, Endianness::Big).and_then(to_usize)
        } else {
            u32_at(b, off + 8, Endianness::Big).map(|v| v as usize)
        };
        match slice_off {
            Some(o) => out.push((cputype, o)),
            None => break,
        }
    }
    Some(out)
}

/// The Mach-O cputype of the machine repX is running on, if it has one.
fn host_cputype() -> Option<u32> {
    if cfg!(target_arch = "aarch64") {
        Some(12 | CPU_ARCH_ABI64)
    } else if cfg!(target_arch = "x86_64") {
        Some(7 | CPU_ARCH_ABI64)
    } else {
        None // e.g. wasm32: no native slice to prefer
    }
}

/// Parse the slice matching the host architecture (what `otool`/`lldb` pick
/// by default), falling back to the first slice.
pub fn parse_fat_preferred(b: &[u8]) -> Option<Program> {
    let slices = fat_slices(b)?;
    let idx = host_cputype()
        .and_then(|host| slices.iter().position(|&(c, _)| c == host))
        .unwrap_or(0);
    let mut p = parse_fat_slice(b, idx)?;
    p.notes.push(format!(
        "parsed slice {idx} of {} ({}); choose another with --slice N",
        slices.len(),
        p.arch
    ));
    Some(p)
}

/// Parse slice `index` of a fat/universal image at its file offset.
pub fn parse_fat_slice(b: &[u8], index: usize) -> Option<Program> {
    let &(_, slice_off) = fat_slices(b)?.get(index)?;
    parse_thin(b, slice_off)
}

/// Parse a thin Mach-O image whose header begins at `image_off` in `b`.
pub fn parse_thin(b: &[u8], image_off: usize) -> Option<Program> {
    let magic = u32_at(b, image_off, Endianness::Big)?;
    let (end, is64) = match magic {
        0xfeed_face => (Endianness::Big, false),
        0xfeed_facf => (Endianness::Big, true),
        0xcefa_edfe => (Endianness::Little, false),
        0xcffa_edfe => (Endianness::Little, true),
        _ => return None,
    };
    let cputype = u32_at(b, image_off + 4, end)?;
    let ncmds = u32_at(b, image_off + 16, end)?.min(MAX_LOAD_CMDS);

    let mut p = Program {
        format: Format::MachO,
        arch: macho_arch(cputype),
        endianness: end,
        word_size: if is64 {
            WordSize::Bits64
        } else {
            WordSize::Bits32
        },
        entry: None,
        image_base: None,
        code_signature: None,
        segments: Vec::new(),
        sections: Vec::new(),
        symbols: Vec::new(),
        libraries: Vec::new(),
        file_base: image_off as u64,
        starts: Vec::new(),
        slots: Vec::new(),
        pointers: Vec::new(),
        slot_library: Vec::new(),
        callbacks: Vec::new(),
        notes: Vec::new(),
    };
    if image_off != 0 {
        p.notes
            .push(format!("fat slice at file offset 0x{image_off:x}"));
    }

    let header_size = if is64 { 32 } else { 28 };
    let mut cmd_off = match image_off.checked_add(header_size) {
        Some(v) => v,
        None => return Some(p),
    };

    let (mut symtab, mut indirect, mut starts) = (None, None, None);
    let mut pointers: Vec<PointerSection> = Vec::new();
    for _ in 0..ncmds {
        let cmd = match u32_at(b, cmd_off, end) {
            Some(v) => v,
            None => {
                p.notes.push("load command table truncated".into());
                break;
            }
        };
        let cmdsize = u32_at(b, cmd_off + 4, end).unwrap_or(0) as usize;
        if cmdsize < 8 {
            p.notes
                .push("zero/short load command size; stopping walk".into());
            break;
        }
        match cmd {
            LC_SEGMENT_64 | LC_SEGMENT => {
                parse_segment(b, &mut p, cmd_off, image_off, is64, end, &mut pointers)
            }
            LC_SYMTAB => {
                symtab = Some(cmd_off);
                parse_symtab(b, &mut p, cmd_off, image_off, is64, end)
            }
            LC_DYSYMTAB => {
                indirect = u32_at(b, cmd_off + 56, end).zip(u32_at(b, cmd_off + 60, end));
            }
            LC_FUNCTION_STARTS => {
                starts = u32_at(b, cmd_off + 8, end).zip(u32_at(b, cmd_off + 12, end));
            }
            LC_CODE_SIGNATURE => {
                // linkedit_data_command: dataoff, datasize (image-relative).
                if let (Some(off), Some(size)) =
                    (u32_at(b, cmd_off + 8, end), u32_at(b, cmd_off + 12, end))
                {
                    p.code_signature = Some((off as u64 + image_off as u64, size as u64));
                }
            }
            LC_MAIN => {
                p.entry = u64_at(b, cmd_off + 8, end);
                p.notes
                    .push("entry is an LC_MAIN file offset, not a vaddr".into());
            }
            LC_UNIXTHREAD => {
                p.notes
                    .push("LC_UNIXTHREAD present (entry in thread state; not decoded)".into());
            }
            LC_LOAD_DYLIB | LC_LOAD_WEAK_DYLIB | LC_REEXPORT_DYLIB | LC_LAZY_LOAD_DYLIB
            | LC_LOAD_UPWARD_DYLIB => {
                // dylib_command: name is an lc_str offset (u32 @ +8) measured
                // from the start of THIS load command. Every one of these
                // commands takes a library ordinal, in order, so always push
                // an entry — a missing name must not shift later ordinals.
                let name = u32_at(b, cmd_off + 8, end)
                    .and_then(|off| cmd_off.checked_add(off as usize))
                    .and_then(|o| cstr_at(b, o))
                    .filter(|n| !n.is_empty())
                    .unwrap_or_else(|| "<unnamed dylib>".into());
                p.libraries.push(name);
            }
            _ => {}
        }
        cmd_off = match cmd_off.checked_add(cmdsize) {
            Some(v) => v,
            None => break,
        };
    }
    if let Some((off, size)) = starts {
        p.starts = function_starts(b, &p, image_off + off as usize, size as usize);
    }
    if let (Some(sym), Some((off, count))) = (symtab, indirect) {
        let names = IndirectNames {
            symoff: image_off + u32_at(b, sym + 8, end).unwrap_or(0) as usize,
            nsyms: u32_at(b, sym + 12, end).unwrap_or(0),
            stroff: image_off + u32_at(b, sym + 16, end).unwrap_or(0) as usize,
            table: image_off + off as usize,
            count,
            nlist: if is64 { 16 } else { 12 },
        };
        for s in &pointers {
            for i in 0..(s.size / s.stride).min(MAX_SYMBOLS as u64) {
                if let Some(n) = names.get(b, s.first as u64 + i, end) {
                    p.slots.push((s.addr.wrapping_add(i * s.stride), n));
                }
            }
        }
    }
    Some(p)
}

/// A section whose entries are named by the indirect symbol table.
struct PointerSection {
    addr: u64,
    size: u64,
    stride: u64,
    first: u32,
}

struct IndirectNames {
    symoff: usize,
    nsyms: u32,
    stroff: usize,
    table: usize,
    count: u32,
    nlist: usize,
}

impl IndirectNames {
    fn get(&self, b: &[u8], i: u64, end: Endianness) -> Option<String> {
        if i >= self.count as u64 {
            return None;
        }
        // INDIRECT_SYMBOL_LOCAL / _ABS set high bits, so they fail the range.
        let sym = u32_at(b, self.table.checked_add(i as usize * 4)?, end)?;
        if sym >= self.nsyms {
            return None;
        }
        let strx = u32_at(b, self.symoff.checked_add(sym as usize * self.nlist)?, end)?;
        cstr_at(b, self.stroff.checked_add(strx as usize)?).filter(|s| !s.is_empty())
    }
}

/// `LC_FUNCTION_STARTS`: ULEB128 deltas from the start of `__TEXT`.
fn function_starts(b: &[u8], p: &Program, off: usize, size: usize) -> Vec<u64> {
    let mut out = Vec::new();
    let Some(data) = off.checked_add(size).and_then(|e| b.get(off..e)) else {
        return out;
    };
    let Some(mut addr) = p
        .segments
        .iter()
        .find(|s| s.name == "__TEXT")
        .map(|s| s.vaddr)
    else {
        return out;
    };
    let (mut value, mut shift) = (0u64, 0u32);
    for &c in data {
        if shift < 64 {
            value |= ((c & 0x7f) as u64) << shift;
        }
        shift += 7;
        if c & 0x80 == 0 {
            if value == 0 {
                break; // terminator / padding
            }
            addr = addr.wrapping_add(value);
            out.push(addr);
            (value, shift) = (0, 0);
        }
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn parse_segment(
    b: &[u8],
    p: &mut Program,
    cmd_off: usize,
    image_off: usize,
    is64: bool,
    end: Endianness,
    pointers: &mut Vec<PointerSection>,
) {
    let name = fixed_name(b, cmd_off + 8, 16).unwrap_or_default();
    let (vmaddr, vmsize, fileoff, filesize, initprot, nsects, sect_base) = if is64 {
        (
            u64_at(b, cmd_off + 24, end).unwrap_or(0),
            u64_at(b, cmd_off + 32, end).unwrap_or(0),
            u64_at(b, cmd_off + 40, end).unwrap_or(0),
            u64_at(b, cmd_off + 48, end).unwrap_or(0),
            u32_at(b, cmd_off + 60, end).unwrap_or(0),
            u32_at(b, cmd_off + 64, end).unwrap_or(0),
            cmd_off + 72,
        )
    } else {
        (
            u32_at(b, cmd_off + 24, end).unwrap_or(0) as u64,
            u32_at(b, cmd_off + 28, end).unwrap_or(0) as u64,
            u32_at(b, cmd_off + 32, end).unwrap_or(0) as u64,
            u32_at(b, cmd_off + 36, end).unwrap_or(0) as u64,
            u32_at(b, cmd_off + 44, end).unwrap_or(0),
            u32_at(b, cmd_off + 48, end).unwrap_or(0),
            cmd_off + 56,
        )
    };
    p.segments.push(Segment {
        name: name.clone(),
        vaddr: vmaddr,
        vsize: vmsize,
        file_off: fileoff,
        file_size: filesize,
        perms: vm_prot(initprot),
    });

    // Sections within the segment.
    let sect_size = if is64 { 80 } else { 68 };
    for i in 0..nsects as usize {
        let so = match sect_base.checked_add(i.saturating_mul(sect_size)) {
            Some(v) => v,
            None => break,
        };
        let sectname = match fixed_name(b, so, 16) {
            Some(n) => n,
            None => break,
        };
        let (addr, size, offset) = if is64 {
            (
                u64_at(b, so + 32, end).unwrap_or(0),
                u64_at(b, so + 40, end).unwrap_or(0),
                u32_at(b, so + 48, end).unwrap_or(0) as u64,
            )
        } else {
            (
                u32_at(b, so + 32, end).unwrap_or(0) as u64,
                u32_at(b, so + 36, end).unwrap_or(0) as u64,
                u32_at(b, so + 40, end).unwrap_or(0) as u64,
            )
        };
        let tail = so + if is64 { 64 } else { 56 };
        let flags = u32_at(b, tail, end).unwrap_or(0);
        let stride = match flags & 0xff {
            // non-lazy, lazy, and lazy-dylib symbol pointers
            6 | 7 | 0x10 => {
                if is64 {
                    8
                } else {
                    4
                }
            }
            8 => u32_at(b, tail + 8, end).unwrap_or(0) as u64, // stubs
            _ => 0,
        };
        if stride != 0 {
            pointers.push(PointerSection {
                addr,
                size,
                stride,
                first: u32_at(b, tail + 4, end).unwrap_or(0),
            });
        }
        // Section file offset is image-relative; report whole-file offset.
        let file_offset = offset.wrapping_add(image_off as u64);
        p.sections.push(Section {
            name: format!("{name},{sectname}"),
            addr,
            offset: file_offset,
            size,
            // S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS
            kind: if flags & 0x8000_0400 != 0 {
                "code"
            } else {
                "section"
            }
            .into(),
            // Mach-O sections inherit the segment's protection; reuse initprot.
            perms: vm_prot(initprot),
        });
    }
}

fn parse_symtab(
    b: &[u8],
    p: &mut Program,
    cmd_off: usize,
    image_off: usize,
    is64: bool,
    end: Endianness,
) {
    // symtab_command: symoff, nsyms, stroff, strsize (u32 each).
    let symoff = u32_at(b, cmd_off + 8, end).unwrap_or(0) as usize;
    let nsyms = u32_at(b, cmd_off + 12, end).unwrap_or(0) as usize;
    let stroff = u32_at(b, cmd_off + 16, end).unwrap_or(0) as usize;
    // Offsets in LC_SYMTAB are image-relative.
    let sym_base = symoff.wrapping_add(image_off);
    let str_base = stroff.wrapping_add(image_off);
    let nlist_size = if is64 { 16 } else { 12 };
    for i in 0..nsyms {
        if p.symbols.len() >= MAX_SYMBOLS {
            p.notes.push(format!("symbol list capped at {MAX_SYMBOLS}"));
            return;
        }
        let o = match sym_base.checked_add(i.saturating_mul(nlist_size)) {
            Some(v) => v,
            None => break,
        };
        let n_strx = match u32_at(b, o, end) {
            Some(v) => v,
            None => break,
        };
        let n_type = u8_at(b, o + 4).unwrap_or(0);
        let n_sect = u8_at(b, o + 5).unwrap_or(0);
        let n_value = if is64 {
            u64_at(b, o + 8, end).unwrap_or(0)
        } else {
            u32_at(b, o + 8, end).unwrap_or(0) as u64
        };
        // n_type: N_STAB mask 0xe0 (debug), N_TYPE 0x0e, N_EXT 0x01.
        if n_type & 0xe0 != 0 {
            continue; // skip debug (STAB) entries
        }
        let name = str_base
            .checked_add(n_strx as usize)
            .and_then(|so| cstr_at(b, so))
            .unwrap_or_default();
        if name.is_empty() {
            continue;
        }
        let n_type_field = n_type & 0x0e;
        let defined = n_type_field == 0x0e /*N_SECT*/ || n_type_field == 0x02 /*N_ABS*/;
        let global = n_type & 0x01 != 0;
        // Mach-O symbols carry no type/size; classify by section membership.
        let kind = if defined && n_sect != 0 {
            SymKind::Function // best-effort: defined-in-section ≈ code/data symbol
        } else {
            SymKind::Other
        };
        // Two-level namespace: an import's n_desc high byte is the 1-based
        // ordinal of the dylib it binds to (GET_LIBRARY_ORDINAL).
        let n_desc = u16_at(b, o + 6, end).unwrap_or(0);
        p.symbols.push(Symbol {
            name,
            value: n_value,
            size: 0,
            kind,
            global,
            defined,
            lib_ordinal: (!defined).then_some((n_desc >> 8) as u8),
        });
    }
}

/// One relocation of a Mach-O object file.
pub struct Relocation {
    /// File offset and address of the section it is in.
    pub data: usize,
    pub addr: u64,
    /// Offset within that section.
    pub offset: u32,
    pub kind: u8,
    /// log2 of the field's size.
    pub length: u8,
    /// From a preceding `ARM64_RELOC_ADDEND`.
    pub addend: i64,
    /// Undefined symbol, or the address of a defined one or of a section.
    pub symbol: Option<String>,
    pub target: Option<u64>,
    pub section_relative: bool,
}

/// Relocations of the 64-bit object file at `base`, with symbols looked up.
pub fn object_relocations(b: &[u8], base: usize, end: Endianness) -> Vec<Relocation> {
    let mut out = Vec::new();
    let word = |o: usize| u32_at(b, o, end);
    let mut sections: Vec<(u64, usize, usize, usize)> = Vec::new();
    let mut symtab = None;
    let mut at = base + 32;
    for _ in 0..word(base + 16).unwrap_or(0).min(MAX_LOAD_CMDS) {
        let (Some(cmd), Some(size)) = (word(at), word(at + 4).filter(|&s| s >= 8)) else {
            break;
        };
        if cmd == LC_SEGMENT_64 {
            for i in 0..word(at + 64).unwrap_or(0).min(0xffff) as usize {
                let s = at + 72 + i * 80;
                let (Some(addr), Some(off), Some(rel), Some(n)) = (
                    u64_at(b, s + 32, end),
                    word(s + 48),
                    word(s + 56),
                    word(s + 60),
                ) else {
                    break;
                };
                sections.push((addr, base + off as usize, base + rel as usize, n as usize));
            }
        } else if cmd == LC_SYMTAB {
            symtab = word(at + 8).zip(word(at + 16));
        }
        at += size as usize;
    }
    let Some((syms, strs)) = symtab else {
        return out;
    };
    for &(addr, data, rel, n) in &sections {
        let mut addend = 0i64;
        for k in 0..n.min(MAX_SYMBOLS * 8) {
            let (Some(offset), Some(info)) = (word(rel + k * 8), word(rel + k * 8 + 4)) else {
                break;
            };
            let (number, kind, external) = (
                (info & 0xff_ffff) as usize,
                (info >> 28) as u8,
                info >> 27 & 1 == 1,
            );
            if kind == 10 {
                // Applies to the next relocation; a signed 24-bit value.
                addend = ((number as i64) << 40) >> 40;
                continue;
            }
            let (mut symbol, mut target) = (None, None);
            if external {
                let s = base + syms as usize + number * 16;
                let defined = u8_at(b, s + 4).is_some_and(|t| t & 0x0e != 0);
                if defined {
                    target = u64_at(b, s + 8, end);
                } else {
                    symbol = word(s).and_then(|o| cstr_at(b, base + strs as usize + o as usize));
                }
            } else {
                target = number
                    .checked_sub(1)
                    .and_then(|i| sections.get(i))
                    .map(|s| s.0);
            }
            out.push(Relocation {
                data,
                addr,
                offset,
                kind,
                length: (info >> 25 & 3) as u8,
                addend: std::mem::take(&mut addend),
                symbol,
                target,
                section_relative: !external,
            });
        }
    }
    out
}

/// VM protection bits -> [`Perms`] (READ=1, WRITE=2, EXECUTE=4).
fn vm_prot(initprot: u32) -> Perms {
    Perms::rwx(initprot & 1 != 0, initprot & 2 != 0, initprot & 4 != 0)
}

fn macho_arch(cputype: u32) -> Arch {
    match cputype {
        7 => Arch::X86,
        c if c == 7 | CPU_ARCH_ABI64 => Arch::X86_64,
        12 => Arch::Arm,
        c if c == 12 | CPU_ARCH_ABI64 => Arch::AArch64,
        other => Arch::Unknown(other),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a minimal 64-bit little-endian Mach-O with one __TEXT segment
    /// (one __text section), an LC_MAIN, and an LC_LOAD_DYLIB.
    fn tiny_macho() -> Vec<u8> {
        let mut b = Vec::new();
        // mach_header_64: magic CFFAEDFE on disk (LE of 0xFEEDFACF).
        b.extend_from_slice(&0xfeed_facfu32.to_le_bytes());
        b.extend_from_slice(&(12u32 | CPU_ARCH_ABI64).to_le_bytes()); // arm64
        b.extend_from_slice(&0u32.to_le_bytes()); // cpusubtype
        b.extend_from_slice(&2u32.to_le_bytes()); // filetype = EXECUTE
        b.extend_from_slice(&3u32.to_le_bytes()); // ncmds = 3
        b.extend_from_slice(&0u32.to_le_bytes()); // sizeofcmds (unused here)
        b.extend_from_slice(&0u32.to_le_bytes()); // flags
        b.extend_from_slice(&0u32.to_le_bytes()); // reserved

        // --- LC_SEGMENT_64 (__TEXT) with one section (__text) ---
        let seg_size = 72 + 80;
        b.extend_from_slice(&LC_SEGMENT_64.to_le_bytes());
        b.extend_from_slice(&(seg_size as u32).to_le_bytes());
        let mut segname = [0u8; 16];
        segname[..6].copy_from_slice(b"__TEXT");
        b.extend_from_slice(&segname);
        b.extend_from_slice(&0x1_0000_0000u64.to_le_bytes()); // vmaddr
        b.extend_from_slice(&0x4000u64.to_le_bytes()); // vmsize
        b.extend_from_slice(&0u64.to_le_bytes()); // fileoff
        b.extend_from_slice(&0x4000u64.to_le_bytes()); // filesize
        b.extend_from_slice(&5u32.to_le_bytes()); // maxprot R|X
        b.extend_from_slice(&5u32.to_le_bytes()); // initprot R|X
        b.extend_from_slice(&1u32.to_le_bytes()); // nsects
        b.extend_from_slice(&0u32.to_le_bytes()); // flags
                                                  // section_64 __text
        let mut sect = [0u8; 16];
        sect[..6].copy_from_slice(b"__text");
        b.extend_from_slice(&sect); // sectname
        b.extend_from_slice(&segname); // segname
        b.extend_from_slice(&0x1_0000_1000u64.to_le_bytes()); // addr
        b.extend_from_slice(&0x100u64.to_le_bytes()); // size
        b.extend_from_slice(&0x1000u32.to_le_bytes()); // offset
                                                       // section_64 is 80 bytes; 52 written so far -> 28 bytes of tail fields
                                                       // (align/reloff/nreloc/flags/reserved1..3).
        b.extend_from_slice(&[0u8; 80 - 52]);

        // --- LC_MAIN ---
        b.extend_from_slice(&LC_MAIN.to_le_bytes());
        b.extend_from_slice(&24u32.to_le_bytes()); // cmdsize
        b.extend_from_slice(&0x1000u64.to_le_bytes()); // entryoff
        b.extend_from_slice(&0u64.to_le_bytes()); // stacksize

        // --- LC_LOAD_DYLIB (/usr/lib/libSystem.B.dylib) ---
        let libname = b"/usr/lib/libSystem.B.dylib\0";
        let dylib_fixed = 24usize; // cmd,cmdsize,nameoff,ts,cur,compat
        let cmdsize = (dylib_fixed + libname.len() + 3) & !3; // 4-byte align
        b.extend_from_slice(&LC_LOAD_DYLIB.to_le_bytes());
        b.extend_from_slice(&(cmdsize as u32).to_le_bytes());
        b.extend_from_slice(&(dylib_fixed as u32).to_le_bytes()); // name offset
        b.extend_from_slice(&0u32.to_le_bytes()); // timestamp
        b.extend_from_slice(&0u32.to_le_bytes()); // current_version
        b.extend_from_slice(&0u32.to_le_bytes()); // compat_version
        b.extend_from_slice(libname);
        while b.len() % 4 != 0 {
            b.push(0);
        }
        // pad out so section file offset 0x1000 is in-range (bounds-checked anyway)
        b.resize(b.len().max(0x1200), 0);
        b
    }

    #[test]
    fn parses_segment_section_entry_and_dylib() {
        let b = tiny_macho();
        let p = parse_thin(&b, 0).unwrap();
        assert_eq!(p.arch, Arch::AArch64);
        assert_eq!(p.word_size, WordSize::Bits64);
        assert_eq!(p.entry, Some(0x1000));

        let text_seg = p.segments.iter().find(|s| s.name == "__TEXT").unwrap();
        assert_eq!(text_seg.vaddr, 0x1_0000_0000);
        assert!(text_seg.perms.r && text_seg.perms.x && !text_seg.perms.w);

        let text = p
            .sections
            .iter()
            .find(|s| s.name == "__TEXT,__text")
            .expect("named section");
        assert_eq!(text.addr, 0x1_0000_1000);

        assert_eq!(p.libraries, vec!["/usr/lib/libSystem.B.dylib".to_string()]);
    }

    #[test]
    fn code_signature_points_at_a_superblob() {
        // Every slice of a signed system binary: the parsed LC_CODE_SIGNATURE
        // range must start with the CS SuperBlob magic 0xfade0cc0 (big-endian).
        if let Ok(b) = std::fs::read("/bin/ls") {
            for i in 0..4 {
                let Some(p) = parse_fat_slice(&b, i) else {
                    break;
                };
                let (off, size) = p.code_signature.expect("signed slice");
                assert!(size > 0 && off as usize + size as usize <= b.len());
                assert_eq!(
                    u32_at(&b, off as usize, Endianness::Big),
                    Some(0xfade_0cc0),
                    "slice {i}"
                );
            }
        }
    }

    #[test]
    fn truncated_commands_do_not_panic() {
        let mut b = tiny_macho();
        b.truncate(40); // cut off mid load-command
        let p = parse_thin(&b, 0).unwrap();
        assert_eq!(p.format, Format::MachO);
    }

    #[test]
    fn real_fat_binary_slices_if_present() {
        // /bin/ls on macOS is a fat binary; only assert when it exists.
        if let Ok(bytes) = std::fs::read("/bin/ls") {
            if crate::format::detect(&bytes).format == Format::MachOFat {
                let p = parse_fat_preferred(&bytes).expect("parse preferred slice");
                if cfg!(target_arch = "aarch64") {
                    assert_eq!(p.arch, Arch::AArch64, "should prefer the host slice");
                }
                let all: Vec<_> = (0..4).filter_map(|i| parse_fat_slice(&bytes, i)).collect();
                assert!(all.len() >= 2, "fat /bin/ls has >= 2 slices");
                assert_eq!(p.format, Format::MachO);
                assert!(!p.segments.is_empty(), "expected segments in a real slice");
            }
        }
    }
}
