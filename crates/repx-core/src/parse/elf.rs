//! ELF structural parser (32- and 64-bit, both endiannesses).
//!
//! Walks the ELF header, program headers (segments), section headers, the
//! symbol tables (`.symtab` / `.dynsym`), and the `.dynamic` section for
//! `DT_NEEDED` library dependencies. Everything is bounds-checked against the
//! file buffer; a truncated or malformed field produces a note and stops that
//! sub-walk rather than panicking.

use super::{Perms, Program, Section, Segment, SymKind, Symbol};
use crate::arch::{Endianness, WordSize};
use crate::format::Detection;
use crate::read::{cstr_at, to_usize, u16_at, u32_at, u64_at, u8_at};

// Program-header types we name; others are shown as PT_<hex>.
const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;
const PT_INTERP: u32 = 3;
const PT_NOTE: u32 = 4;
const PT_PHDR: u32 = 6;
const PT_TLS: u32 = 7;
const PT_GNU_EH_FRAME: u32 = 0x6474_e550;
const PT_GNU_STACK: u32 = 0x6474_e551;
const PT_GNU_RELRO: u32 = 0x6474_e552;

// Section-header types.
const SHT_SYMTAB: u32 = 2;
const SHT_STRTAB: u32 = 3;
const SHT_DYNAMIC: u32 = 6;
const SHT_DYNSYM: u32 = 11;
const SHT_RELA: u32 = 4;
const SHT_REL: u32 = 9;

// Dynamic tags.
const DT_NULL: u64 = 0;
const DT_NEEDED: u64 = 1;

// Upper bound on symbols we materialize, so a bogus huge table can't OOM us.
const MAX_SYMBOLS: usize = 200_000;

pub fn parse(b: &[u8], det: &Detection) -> Option<Program> {
    let mut p = Program::from_detection(det);
    let end = p.endianness;
    let is64 = p.word_size == WordSize::Bits64;
    if p.endianness == Endianness::Unknown || p.word_size == WordSize::Unknown {
        p.notes
            .push("ELF ident class/data byte unrecognized".into());
        return Some(p);
    }

    // --- ELF header fields (layout differs between Elf32 and Elf64) ---
    let (e_entry, e_phoff, e_shoff, phentsize_off, shoff_header_off) = if is64 {
        (
            u64_at(b, 0x18, end),
            u64_at(b, 0x20, end),
            u64_at(b, 0x28, end),
            0x36usize,
            0x3cusize,
        )
    } else {
        (
            u32_at(b, 0x18, end).map(u64::from),
            u32_at(b, 0x1c, end).map(u64::from),
            u32_at(b, 0x20, end).map(u64::from),
            0x2ausize,
            0x30usize,
        )
    };
    // Relocatable objects (ET_REL) carry e_entry = 0: "no entry", not address 0.
    p.entry = e_entry.filter(|&e| e != 0);

    let phentsize = u16_at(b, phentsize_off, end).unwrap_or(0) as usize;
    let phnum = u16_at(b, phentsize_off + 2, end).unwrap_or(0) as usize;
    let shentsize = u16_at(b, shoff_header_off - 2, end).unwrap_or(0) as usize;
    let shnum = u16_at(b, shoff_header_off, end).unwrap_or(0) as usize;
    let shstrndx = u16_at(b, shoff_header_off + 2, end).unwrap_or(0) as usize;

    parse_segments(b, &mut p, e_phoff, phentsize, phnum, is64, end);
    let shstr_base = parse_sections(b, &mut p, e_shoff, shentsize, shnum, shstrndx, is64, end);
    parse_symbols(b, &mut p, e_shoff, shentsize, shnum, is64, end);
    parse_dynamic_libs(b, &mut p, shstr_base, is64, end);
    // In a relocatable object r_offset is section-relative, not an address.
    if u16_at(b, 0x10, end) != Some(1) {
        parse_slots(b, &mut p, e_shoff, shentsize, shnum, is64, end);
    }
    parse_eh_frame_hdr(b, &mut p, end);

    if p.segments.is_empty() && p.sections.is_empty() {
        p.notes
            .push("no program/section headers recovered (stripped or truncated?)".into());
    }
    Some(p)
}

/// Dynamic relocations that bind a symbol name the pointer slot it fills, so
/// a call through the GOT can be shown as a call to `printf`.
fn parse_slots(
    b: &[u8],
    p: &mut Program,
    shoff: Option<u64>,
    shentsize: usize,
    shnum: usize,
    is64: bool,
    end: Endianness,
) {
    let Some(base) = shoff.and_then(to_usize).filter(|&v| v != 0) else {
        return;
    };
    let stride = if shentsize != 0 {
        shentsize
    } else if is64 {
        64
    } else {
        40
    };
    let header = |i: usize| -> Option<(u32, usize, usize, usize)> {
        let off = base.checked_add(i.checked_mul(stride)?)?;
        let ty = u32_at(b, off + 4, end)?;
        Some(if is64 {
            (
                ty,
                to_usize(u64_at(b, off + 24, end)?)?,
                to_usize(u64_at(b, off + 32, end)?)?,
                u32_at(b, off + 40, end)? as usize,
            )
        } else {
            (
                ty,
                u32_at(b, off + 16, end)? as usize,
                u32_at(b, off + 20, end)? as usize,
                u32_at(b, off + 24, end)? as usize,
            )
        })
    };
    for i in 0..shnum {
        let Some((ty @ (SHT_RELA | SHT_REL), off, size, link)) = header(i) else {
            continue;
        };
        let Some((SHT_DYNSYM | SHT_SYMTAB, syms, _, strs)) = header(link) else {
            continue;
        };
        let Some((_, strtab, _, _)) = header(strs) else {
            continue;
        };
        let word = if is64 { 8 } else { 4 };
        let entry = word * if ty == SHT_RELA { 3 } else { 2 };
        for k in 0..(size / entry).min(MAX_SYMBOLS) {
            let Some(o) = off.checked_add(k * entry) else {
                break;
            };
            let (addr, sym) = if is64 {
                let (Some(a), Some(i)) = (u64_at(b, o, end), u64_at(b, o + 8, end)) else {
                    break;
                };
                (a, (i >> 32) as usize)
            } else {
                let (Some(a), Some(i)) = (u32_at(b, o, end), u32_at(b, o + 4, end)) else {
                    break;
                };
                (a as u64, (i >> 8) as usize)
            };
            if sym == 0 {
                continue;
            }
            let name = sym
                .checked_mul(if is64 { 24 } else { 16 })
                .and_then(|s| u32_at(b, syms.checked_add(s)?, end))
                .and_then(|n| cstr_at(b, strtab.checked_add(n as usize)?))
                .filter(|n| !n.is_empty());
            if let Some(n) = name {
                p.slots.push((addr, n));
            }
        }
    }
}

/// The binary-search table in `.eh_frame_hdr` lists every function that has
/// unwind info, which is nearly all of them even in a stripped file.
fn parse_eh_frame_hdr(b: &[u8], p: &mut Program, end: Endianness) {
    let Some((addr, off)) = p
        .segments
        .iter()
        .find(|s| s.name == "GNU_EH_FRAME")
        .map(|s| (s.vaddr, s.file_off))
        .or_else(|| {
            p.sections
                .iter()
                .find(|s| s.name == ".eh_frame_hdr")
                .map(|s| (s.addr, s.offset))
        })
    else {
        return;
    };
    let Some(off) = to_usize(off) else { return };
    // version 1, count udata4, table datarel|sdata4: what every linker emits.
    if b.get(off) != Some(&1) || b.get(off + 2) != Some(&3) || b.get(off + 3) != Some(&0x3b) {
        return;
    }
    let count = u32_at(b, off + 8, end).unwrap_or(0) as usize;
    for i in 0..count.min(MAX_SYMBOLS) {
        match u32_at(b, off + 12 + i * 8, end) {
            Some(v) => p.starts.push(addr.wrapping_add(v as i32 as u64)),
            None => break,
        }
    }
}

fn parse_segments(
    b: &[u8],
    p: &mut Program,
    phoff: Option<u64>,
    phentsize: usize,
    phnum: usize,
    is64: bool,
    end: Endianness,
) {
    let base = match phoff.and_then(to_usize) {
        Some(0) | None => return,
        Some(v) => v,
    };
    let stride = if phentsize != 0 {
        phentsize
    } else if is64 {
        56
    } else {
        32
    };
    for i in 0..phnum {
        let off = match base.checked_add(i.saturating_mul(stride)) {
            Some(v) => v,
            None => break,
        };
        let p_type = match u32_at(b, off, end) {
            Some(v) => v,
            None => {
                p.notes.push("program header table truncated".into());
                break;
            }
        };
        let (p_flags, p_offset, p_vaddr, p_filesz, p_memsz) = if is64 {
            (
                u32_at(b, off + 4, end).unwrap_or(0),
                u64_at(b, off + 8, end).unwrap_or(0),
                u64_at(b, off + 16, end).unwrap_or(0),
                u64_at(b, off + 32, end).unwrap_or(0),
                u64_at(b, off + 40, end).unwrap_or(0),
            )
        } else {
            (
                u32_at(b, off + 24, end).unwrap_or(0),
                u32_at(b, off + 4, end).unwrap_or(0) as u64,
                u32_at(b, off + 8, end).unwrap_or(0) as u64,
                u32_at(b, off + 16, end).unwrap_or(0) as u64,
                u32_at(b, off + 20, end).unwrap_or(0) as u64,
            )
        };
        // Only loadable segments carry an image; keep the structurally
        // interesting non-LOAD ones (DYNAMIC/INTERP/...) as zero-size markers.
        p.segments.push(Segment {
            name: pt_name(p_type),
            vaddr: p_vaddr,
            vsize: p_memsz,
            file_off: p_offset,
            file_size: p_filesz,
            perms: Perms::rwx(p_flags & 4 != 0, p_flags & 2 != 0, p_flags & 1 != 0),
        });
    }
}

/// Returns the file offset of the section-name string table (shstrtab) so the
/// dynamic-library walk can resolve `.dynstr` by section name.
#[allow(clippy::too_many_arguments)]
fn parse_sections(
    b: &[u8],
    p: &mut Program,
    shoff: Option<u64>,
    shentsize: usize,
    shnum: usize,
    shstrndx: usize,
    is64: bool,
    end: Endianness,
) -> Option<usize> {
    let base = match shoff.and_then(to_usize) {
        Some(0) | None => return None,
        Some(v) => v,
    };
    let stride = if shentsize != 0 {
        shentsize
    } else if is64 {
        64
    } else {
        40
    };
    // Resolve shstrtab base first so we can name every section.
    let shstr_base = shstrtab_offset(b, base, stride, shstrndx, is64, end);

    for i in 0..shnum {
        let off = match base.checked_add(i.saturating_mul(stride)) {
            Some(v) => v,
            None => break,
        };
        let sh_name = match u32_at(b, off, end) {
            Some(v) => v,
            None => {
                p.notes.push("section header table truncated".into());
                break;
            }
        };
        let sh_type = u32_at(b, off + 4, end).unwrap_or(0);
        let (sh_flags, sh_addr, sh_offset, sh_size) = if is64 {
            (
                u64_at(b, off + 8, end).unwrap_or(0),
                u64_at(b, off + 16, end).unwrap_or(0),
                u64_at(b, off + 24, end).unwrap_or(0),
                u64_at(b, off + 32, end).unwrap_or(0),
            )
        } else {
            (
                u32_at(b, off + 8, end).unwrap_or(0) as u64,
                u32_at(b, off + 12, end).unwrap_or(0) as u64,
                u32_at(b, off + 16, end).unwrap_or(0) as u64,
                u32_at(b, off + 20, end).unwrap_or(0) as u64,
            )
        };
        let name = shstr_base
            .and_then(|sb| cstr_at(b, sb.checked_add(sh_name as usize)?))
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| format!("sh{i}"));
        // ELF section flags: WRITE=0x1, ALLOC=0x2, EXECINSTR=0x4. "r" tracks
        // ALLOC (occupies memory at runtime), matching how RE tools show it.
        p.sections.push(Section {
            name,
            addr: sh_addr,
            offset: sh_offset,
            size: sh_size,
            kind: sht_name(sh_type),
            perms: Perms::rwx(
                sh_flags & 0x2 != 0,
                sh_flags & 0x1 != 0,
                sh_flags & 0x4 != 0,
            ),
        });
    }
    shstr_base
}

fn shstrtab_offset(
    b: &[u8],
    base: usize,
    stride: usize,
    shstrndx: usize,
    is64: bool,
    end: Endianness,
) -> Option<usize> {
    let off = base.checked_add(shstrndx.checked_mul(stride)?)?;
    let sh_offset = if is64 {
        u64_at(b, off + 24, end)?
    } else {
        u32_at(b, off + 16, end)? as u64
    };
    to_usize(sh_offset)
}

#[allow(clippy::too_many_arguments)]
fn parse_symbols(
    b: &[u8],
    p: &mut Program,
    shoff: Option<u64>,
    shentsize: usize,
    shnum: usize,
    is64: bool,
    end: Endianness,
) {
    let base = match shoff.and_then(to_usize) {
        Some(0) | None => return,
        Some(v) => v,
    };
    let stride = if shentsize != 0 {
        shentsize
    } else if is64 {
        64
    } else {
        40
    };
    let mut seen: std::collections::HashSet<(String, u64)> = std::collections::HashSet::new();
    for i in 0..shnum {
        let off = match base.checked_add(i.saturating_mul(stride)) {
            Some(v) => v,
            None => break,
        };
        let sh_type = u32_at(b, off + 4, end).unwrap_or(0);
        if sh_type != SHT_SYMTAB && sh_type != SHT_DYNSYM {
            continue;
        }
        // sh_link -> index of the associated string table section.
        let (sh_offset, sh_size, sh_link, sh_entsize) = if is64 {
            (
                u64_at(b, off + 24, end).unwrap_or(0),
                u64_at(b, off + 32, end).unwrap_or(0),
                u32_at(b, off + 40, end).unwrap_or(0) as usize,
                u64_at(b, off + 56, end).unwrap_or(0),
            )
        } else {
            (
                u32_at(b, off + 16, end).unwrap_or(0) as u64,
                u32_at(b, off + 20, end).unwrap_or(0) as u64,
                u32_at(b, off + 24, end).unwrap_or(0) as usize,
                u32_at(b, off + 36, end).unwrap_or(0) as u64,
            )
        };
        let strtab_base = section_offset(b, base, stride, sh_link, is64, end);
        let sym_stride = if sh_entsize != 0 {
            sh_entsize as usize
        } else if is64 {
            24
        } else {
            16
        };
        let tab_off = match to_usize(sh_offset) {
            Some(v) => v,
            None => continue,
        };
        let count = (sh_size as usize).checked_div(sym_stride).unwrap_or(0);
        for s in 0..count {
            if p.symbols.len() >= MAX_SYMBOLS {
                p.notes.push(format!("symbol list capped at {MAX_SYMBOLS}"));
                return;
            }
            let so = match tab_off.checked_add(s.saturating_mul(sym_stride)) {
                Some(v) => v,
                None => break,
            };
            let (st_name, st_info, st_shndx, st_value, st_size) = if is64 {
                (
                    u32_at(b, so, end),
                    u8_at(b, so + 4),
                    u16_at(b, so + 6, end),
                    u64_at(b, so + 8, end),
                    u64_at(b, so + 16, end),
                )
            } else {
                (
                    u32_at(b, so, end),
                    u8_at(b, so + 12),
                    u16_at(b, so + 14, end),
                    u32_at(b, so + 4, end).map(u64::from),
                    u32_at(b, so + 8, end).map(u64::from),
                )
            };
            let (st_name, st_info, st_shndx) = match (st_name, st_info, st_shndx) {
                (Some(a), Some(b), Some(c)) => (a, b, c),
                _ => break,
            };
            let name = strtab_base
                .and_then(|sb| cstr_at(b, sb.checked_add(st_name as usize)?))
                .unwrap_or_default();
            if name.is_empty() {
                continue; // unnamed/section-placeholder entries add no signal
            }
            let bind = st_info >> 4;
            let typ = st_info & 0xf;
            let defined = st_shndx != 0; // SHN_UNDEF == 0 -> an import
            let value = st_value.unwrap_or(0);
            if !seen.insert((name.clone(), value)) {
                continue;
            }
            p.symbols.push(Symbol {
                name,
                value,
                size: st_size.unwrap_or(0),
                kind: match typ {
                    1 => SymKind::Object,
                    2 => SymKind::Function,
                    3 => SymKind::Section,
                    4 => SymKind::File,
                    _ => SymKind::Other,
                },
                global: bind != 0, // STB_LOCAL == 0
                defined,
                lib_ordinal: None,
            });
        }
    }
}

/// File offset of section index `idx`'s data (`sh_offset`).
fn section_offset(
    b: &[u8],
    base: usize,
    stride: usize,
    idx: usize,
    is64: bool,
    end: Endianness,
) -> Option<usize> {
    let off = base.checked_add(idx.checked_mul(stride)?)?;
    let sh_offset = if is64 {
        u64_at(b, off + 24, end)?
    } else {
        u32_at(b, off + 16, end)? as u64
    };
    to_usize(sh_offset)
}

/// Walk `.dynamic` for `DT_NEEDED` entries, resolving names against `.dynstr`.
fn parse_dynamic_libs(
    b: &[u8],
    p: &mut Program,
    _shstr_base: Option<usize>,
    is64: bool,
    end: Endianness,
) {
    // Find the .dynamic segment (PT_DYNAMIC marker we recorded) and the
    // .dynstr section by name from what we already parsed.
    let dyn_seg = p.segments.iter().find(|s| s.name == "DYNAMIC").cloned();
    let dynstr = p
        .sections
        .iter()
        .find(|s| s.name == ".dynstr")
        .map(|s| s.offset)
        .and_then(to_usize);
    let (dyn_off, dyn_size) = match dyn_seg {
        Some(s) => (to_usize(s.file_off), to_usize(s.file_size)),
        None => return,
    };
    let (dyn_off, dyn_size) = match (dyn_off, dyn_size) {
        (Some(o), Some(z)) => (o, z),
        _ => return,
    };
    let stride = if is64 { 16 } else { 8 };
    let count = dyn_size.checked_div(stride).unwrap_or(0);
    for i in 0..count {
        let off = match dyn_off.checked_add(i.saturating_mul(stride)) {
            Some(v) => v,
            None => break,
        };
        let (tag, val) = if is64 {
            (u64_at(b, off, end), u64_at(b, off + 8, end))
        } else {
            (
                u32_at(b, off, end).map(u64::from),
                u32_at(b, off + 4, end).map(u64::from),
            )
        };
        let (tag, val) = match (tag, val) {
            (Some(t), Some(v)) => (t, v),
            _ => break,
        };
        if tag == DT_NULL {
            break;
        }
        if tag == DT_NEEDED {
            if let Some(base) = dynstr {
                if let Some(name) = base.checked_add(val as usize).and_then(|o| cstr_at(b, o)) {
                    if !name.is_empty() {
                        p.libraries.push(name);
                    }
                }
            }
        }
    }
}

fn pt_name(t: u32) -> String {
    match t {
        PT_LOAD => "LOAD".into(),
        PT_DYNAMIC => "DYNAMIC".into(),
        PT_INTERP => "INTERP".into(),
        PT_NOTE => "NOTE".into(),
        PT_PHDR => "PHDR".into(),
        PT_TLS => "TLS".into(),
        PT_GNU_EH_FRAME => "GNU_EH_FRAME".into(),
        PT_GNU_STACK => "GNU_STACK".into(),
        PT_GNU_RELRO => "GNU_RELRO".into(),
        other => format!("PT_0x{other:x}"),
    }
}

fn sht_name(t: u32) -> String {
    match t {
        0 => "NULL".into(),
        1 => "PROGBITS".into(),
        SHT_SYMTAB => "SYMTAB".into(),
        SHT_STRTAB => "STRTAB".into(),
        4 => "RELA".into(),
        SHT_DYNAMIC => "DYNAMIC".into(),
        7 => "NOTE".into(),
        8 => "NOBITS".into(),
        9 => "REL".into(),
        SHT_DYNSYM => "DYNSYM".into(),
        14 => "INIT_ARRAY".into(),
        15 => "FINI_ARRAY".into(),
        other => format!("0x{other:x}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::arch::Endianness::Little;

    /// Hand-assemble a tiny but structurally valid 64-bit LE ELF with one LOAD
    /// segment, a couple of sections (incl. shstrtab), and one symbol.
    fn tiny_elf() -> Vec<u8> {
        let mut b = vec![0u8; 0x400];
        b[..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
        b[4] = 2; // 64-bit
        b[5] = 1; // little-endian
        b[0x10..0x12].copy_from_slice(&2u16.to_le_bytes()); // e_type = EXEC
        b[0x12] = 0x3e; // x86-64
        b[0x18..0x20].copy_from_slice(&0x401000u64.to_le_bytes()); // e_entry
        b[0x20..0x28].copy_from_slice(&0x40u64.to_le_bytes()); // e_phoff
        b[0x28..0x30].copy_from_slice(&0x100u64.to_le_bytes()); // e_shoff
        b[0x36..0x38].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
        b[0x38..0x3a].copy_from_slice(&1u16.to_le_bytes()); // e_phnum
        b[0x3a..0x3c].copy_from_slice(&64u16.to_le_bytes()); // e_shentsize
        b[0x3c..0x3e].copy_from_slice(&3u16.to_le_bytes()); // e_shnum
        b[0x3e..0x40].copy_from_slice(&2u16.to_le_bytes()); // e_shstrndx = 2

        // Program header @ 0x40: PT_LOAD, flags R+X, vaddr 0x400000.
        let ph = 0x40;
        b[ph..ph + 4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
        b[ph + 4..ph + 8].copy_from_slice(&5u32.to_le_bytes()); // R(4)|X(1)
        b[ph + 16..ph + 24].copy_from_slice(&0x400000u64.to_le_bytes()); // p_vaddr
        b[ph + 32..ph + 40].copy_from_slice(&0x200u64.to_le_bytes()); // p_filesz

        // shstrtab contents at file offset 0x300: "\0.text\0.shstrtab\0".
        let shstr = 0x300usize;
        let names = b"\0.text\0.shstrtab\0";
        b[shstr..shstr + names.len()].copy_from_slice(names);

        // Section headers @ 0x100, 64 bytes each. [0]=NULL, [1]=.text, [2]=.shstrtab.
        let sh = 0x100usize;
        // section 1: .text (name offset 1), PROGBITS, ALLOC|EXEC, addr 0x401000.
        let s1 = sh + 64;
        b[s1..s1 + 4].copy_from_slice(&1u32.to_le_bytes()); // sh_name -> ".text"
        b[s1 + 4..s1 + 8].copy_from_slice(&1u32.to_le_bytes()); // PROGBITS
        b[s1 + 8..s1 + 16].copy_from_slice(&0x6u64.to_le_bytes()); // ALLOC|EXEC
        b[s1 + 16..s1 + 24].copy_from_slice(&0x401000u64.to_le_bytes()); // addr
        b[s1 + 24..s1 + 32].copy_from_slice(&0x1000u64.to_le_bytes()); // offset
        b[s1 + 32..s1 + 40].copy_from_slice(&0x40u64.to_le_bytes()); // size
                                                                     // section 2: .shstrtab (name offset 7), STRTAB, offset 0x300.
        let s2 = sh + 128;
        b[s2..s2 + 4].copy_from_slice(&7u32.to_le_bytes()); // -> ".shstrtab"
        b[s2 + 4..s2 + 8].copy_from_slice(&3u32.to_le_bytes()); // STRTAB
        b[s2 + 24..s2 + 32].copy_from_slice(&(shstr as u64).to_le_bytes()); // offset
        b[s2 + 32..s2 + 40].copy_from_slice(&(names.len() as u64).to_le_bytes());
        b
    }

    fn det() -> Detection {
        crate::format::detect(&tiny_elf())
    }

    #[test]
    fn parses_header_and_entry() {
        let b = tiny_elf();
        let p = parse(&b, &det()).unwrap();
        assert_eq!(p.entry, Some(0x401000));
        assert_eq!(p.word_size, WordSize::Bits64);
        assert_eq!(p.endianness, Little);
    }

    #[test]
    fn parses_segment_perms() {
        let b = tiny_elf();
        let p = parse(&b, &det()).unwrap();
        assert_eq!(p.segments.len(), 1);
        let seg = &p.segments[0];
        assert_eq!(seg.name, "LOAD");
        assert_eq!(seg.vaddr, 0x400000);
        assert!(seg.perms.r && seg.perms.x && !seg.perms.w);
        assert!(!p.has_wx_segment());
    }

    #[test]
    fn names_sections_via_shstrtab() {
        let b = tiny_elf();
        let p = parse(&b, &det()).unwrap();
        let names: Vec<&str> = p.sections.iter().map(|s| s.name.as_str()).collect();
        assert!(names.contains(&".text"), "got {names:?}");
        assert!(names.contains(&".shstrtab"), "got {names:?}");
        let text = p.sections.iter().find(|s| s.name == ".text").unwrap();
        assert_eq!(text.addr, 0x401000);
        assert_eq!(text.kind, "PROGBITS");
        assert!(text.perms.x);
    }

    #[test]
    fn hostile_offsets_do_not_panic() {
        // Giant e_shoff / e_phoff must be rejected, not indexed.
        let mut b = tiny_elf();
        b[0x20..0x28].copy_from_slice(&u64::MAX.to_le_bytes()); // e_phoff
        b[0x28..0x30].copy_from_slice(&0xffff_ffff_0000u64.to_le_bytes()); // e_shoff
        let p = parse(&b, &crate::format::detect(&b)).unwrap();
        // Parser returned a Program (possibly empty) without crashing.
        assert_eq!(p.format, crate::format::Format::Elf);
    }
}
