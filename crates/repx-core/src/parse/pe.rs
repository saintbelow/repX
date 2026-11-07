//! PE/COFF structural parser (PE32 and PE32+).
//!
//! Walks the DOS stub to the PE signature, the COFF file header, the optional
//! header (entry point + image base), the section table (with memory
//! permissions), and the import directory for linked DLLs. RVAs are mapped to
//! file offsets through the section table. Header-only and bounds-checked.

use super::{Perms, Program, Section};
use crate::arch::Endianness::Little;
use crate::format::Detection;
use crate::read::{cstr_at, fixed_name, u16_at, u32_at, u64_at};

const DIR_IMPORT: usize = 1; // DataDirectory index of the import table
const MAX_IMPORTS: usize = 4096;

pub fn parse(b: &[u8], det: &Detection) -> Option<Program> {
    let mut p = Program::from_detection(det);

    let pe_off = u32_at(b, 0x3c, Little)? as usize;
    if b.get(pe_off..pe_off.checked_add(4)?) != Some(&[b'P', b'E', 0, 0]) {
        p.notes.push("MZ stub without PE signature".into());
        return Some(p);
    }
    let coff = pe_off + 4;
    let num_sections = u16_at(b, coff + 2, Little).unwrap_or(0) as usize;
    let opt_size = u16_at(b, coff + 16, Little).unwrap_or(0) as usize;
    let opt = coff + 20;

    // Optional header: Magic 0x10b = PE32, 0x20b = PE32+ (64-bit).
    let magic = u16_at(b, opt, Little).unwrap_or(0);
    let pe32plus = magic == 0x20b;
    let aoep = u32_at(b, opt + 16, Little).unwrap_or(0) as u64; // entry RVA
    let image_base = if pe32plus {
        u64_at(b, opt + 24, Little).unwrap_or(0)
    } else {
        u32_at(b, opt + 28, Little).unwrap_or(0) as u64
    };
    p.entry = Some(image_base.wrapping_add(aoep));
    p.image_base = Some(image_base);
    p.notes.push(if pe32plus {
        "PE32+ (64-bit) optional header".into()
    } else {
        "PE32 (32-bit) optional header".into()
    });

    // Data directories (for the import table). Count and base depend on width.
    let (num_dirs_off, dirs_off) = if pe32plus {
        (opt + 108, opt + 112)
    } else {
        (opt + 92, opt + 96)
    };
    let num_dirs = u32_at(b, num_dirs_off, Little).unwrap_or(0) as usize;

    // Section table begins right after the optional header.
    let sect_base = opt + opt_size;
    parse_sections(b, &mut p, sect_base, num_sections);

    // Imports: DataDirectory[1].VirtualAddress -> import descriptor array.
    if num_dirs > DIR_IMPORT {
        let dd = dirs_off + DIR_IMPORT * 8;
        let import_rva = u32_at(b, dd, Little).unwrap_or(0);
        if import_rva != 0 {
            parse_imports(b, &mut p, import_rva, sect_base, num_sections);
        }
    }

    if u32_at(b, coff + 8, Little).unwrap_or(0) != 0 {
        p.notes
            .push("COFF symbol table present but deprecated; not decoded".into());
    }
    Some(p)
}

fn parse_sections(b: &[u8], p: &mut Program, base: usize, n: usize) {
    for i in 0..n {
        let off = match base.checked_add(i.saturating_mul(40)) {
            Some(v) => v,
            None => break,
        };
        let name = match fixed_name(b, off, 8) {
            Some(n) => n,
            None => {
                p.notes.push("section table truncated".into());
                break;
            }
        };
        let vsize = u32_at(b, off + 8, Little).unwrap_or(0) as u64;
        let vaddr = u32_at(b, off + 12, Little).unwrap_or(0) as u64;
        let raw_size = u32_at(b, off + 16, Little).unwrap_or(0) as u64;
        let raw_ptr = u32_at(b, off + 20, Little).unwrap_or(0) as u64;
        let chars = u32_at(b, off + 36, Little).unwrap_or(0);
        p.sections.push(Section {
            name,
            addr: vaddr,
            offset: raw_ptr,
            size: if raw_size != 0 { raw_size } else { vsize },
            kind: format!("0x{:08x}", chars & 0x00ff_0000), // section "type" nibble
            perms: Perms::rwx(
                chars & 0x4000_0000 != 0, // MEM_READ
                chars & 0x8000_0000 != 0, // MEM_WRITE
                chars & 0x2000_0000 != 0, // MEM_EXECUTE
            ),
        });
    }
}

fn parse_imports(b: &[u8], p: &mut Program, import_rva: u32, sect_base: usize, n: usize) {
    let mut idx = 0usize;
    loop {
        if idx >= MAX_IMPORTS {
            p.notes.push("import list capped".into());
            break;
        }
        let desc_rva = import_rva as usize + idx * 20;
        let desc_off = match rva_to_off(b, desc_rva as u64, sect_base, n) {
            Some(v) => v,
            None => break,
        };
        // IMAGE_IMPORT_DESCRIPTOR: Name RVA at +12; all-zero entry terminates.
        let name_rva = u32_at(b, desc_off + 12, Little).unwrap_or(0);
        let first_thunk = u32_at(b, desc_off, Little).unwrap_or(0);
        if name_rva == 0 && first_thunk == 0 {
            break;
        }
        if let Some(noff) = rva_to_off(b, name_rva as u64, sect_base, n) {
            if let Some(name) = cstr_at(b, noff) {
                if !name.is_empty() {
                    p.libraries.push(name);
                }
            }
        }
        idx += 1;
    }
}

/// Map a virtual RVA to a file offset using the section table.
fn rva_to_off(b: &[u8], rva: u64, sect_base: usize, n: usize) -> Option<usize> {
    for i in 0..n {
        let off = sect_base.checked_add(i.checked_mul(40)?)?;
        let vaddr = u32_at(b, off + 12, Little)? as u64;
        let vsize = u32_at(b, off + 8, Little)? as u64;
        let raw_size = u32_at(b, off + 16, Little)? as u64;
        let raw_ptr = u32_at(b, off + 20, Little)? as u64;
        let span = vsize.max(raw_size);
        if rva >= vaddr && rva < vaddr.saturating_add(span) {
            let delta = rva - vaddr;
            return crate::read::to_usize(raw_ptr.checked_add(delta)?);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::format::Format;

    /// Minimal PE32+ with one `.text` section (R+X) and no imports.
    fn tiny_pe() -> Vec<u8> {
        let mut b = vec![0u8; 0x400];
        b[..2].copy_from_slice(b"MZ");
        let pe_off = 0x80usize;
        b[0x3c..0x40].copy_from_slice(&(pe_off as u32).to_le_bytes());
        b[pe_off..pe_off + 4].copy_from_slice(&[b'P', b'E', 0, 0]);
        let coff = pe_off + 4;
        b[coff..coff + 2].copy_from_slice(&0x8664u16.to_le_bytes()); // machine x86-64
        b[coff + 2..coff + 4].copy_from_slice(&1u16.to_le_bytes()); // 1 section
        let opt_size = 0xf0u16;
        b[coff + 16..coff + 18].copy_from_slice(&opt_size.to_le_bytes());
        let opt = coff + 20;
        b[opt..opt + 2].copy_from_slice(&0x20bu16.to_le_bytes()); // PE32+
        b[opt + 16..opt + 20].copy_from_slice(&0x1000u32.to_le_bytes()); // entry RVA
        b[opt + 24..opt + 32].copy_from_slice(&0x1_4000_0000u64.to_le_bytes()); // ImageBase
        b[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes()); // NumberOfRvaAndSizes

        // Section header right after optional header.
        let s = opt + opt_size as usize;
        let mut name = [0u8; 8];
        name[..5].copy_from_slice(b".text");
        b[s..s + 8].copy_from_slice(&name);
        b[s + 8..s + 12].copy_from_slice(&0x200u32.to_le_bytes()); // VirtualSize
        b[s + 12..s + 16].copy_from_slice(&0x1000u32.to_le_bytes()); // VirtualAddress
        b[s + 16..s + 20].copy_from_slice(&0x200u32.to_le_bytes()); // SizeOfRawData
        b[s + 20..s + 24].copy_from_slice(&0x400u32.to_le_bytes()); // PointerToRawData
        b[s + 36..s + 40].copy_from_slice(&0x6000_0020u32.to_le_bytes()); // CODE|EXEC|READ
        b
    }

    #[test]
    fn parses_entry_and_section() {
        let b = tiny_pe();
        let det = crate::format::detect(&b);
        let p = parse(&b, &det).unwrap();
        assert_eq!(p.format, Format::Pe);
        assert_eq!(p.entry, Some(0x1_4000_0000 + 0x1000)); // ImageBase + AOEP
        let text = p.sections.iter().find(|s| s.name == ".text").unwrap();
        assert_eq!(text.addr, 0x1000);
        assert!(text.perms.r && text.perms.x && !text.perms.w);
    }

    #[test]
    fn bad_pe_offset_is_safe() {
        let mut b = tiny_pe();
        b[0x3c..0x40].copy_from_slice(&u32::MAX.to_le_bytes());
        let det = crate::format::detect(&b);
        // detect() will report MZ-without-PE; parse must not panic.
        let _ = parse(&b, &det);
    }
}
