//! PE/COFF structural parser (PE32 and PE32+).
//!
//! Walks the DOS stub to the PE signature, the COFF file header, the optional
//! header (entry point + image base), the section table (with memory
//! permissions), and the import directory for linked DLLs. RVAs are mapped to
//! file offsets through the section table. Header-only and bounds-checked.

use super::{Perms, Program, Section, SymKind, Symbol};
use crate::arch::Endianness::Little;
use crate::format::Detection;
use crate::read::{cstr_at, fixed_name, u16_at, u32_at, u64_at};

const DIR_IMPORT: usize = 1; // DataDirectory index of the import table
const MAX_IMPORTS: usize = 4096;
const MAX_THUNKS: usize = 65_536;
const MAX_FUNCS: usize = 500_000;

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
    // A library may have none, which 0 says.
    p.entry = (aoep != 0).then(|| image_base.wrapping_add(aoep));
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
    let dir = |i: usize| -> Option<(u32, u32)> {
        if i >= num_dirs {
            return None;
        }
        let (rva, size) = (
            u32_at(b, dirs_off + i * 8, Little)?,
            u32_at(b, dirs_off + i * 8 + 4, Little)?,
        );
        (rva != 0).then_some((rva, size))
    };
    let at = |rva: u32| rva_to_off(b, rva as u64, sect_base, num_sections);
    if let Some((rva, size)) = dir(0) {
        parse_exports(b, &mut p, rva, size, &at);
    }
    if let Some((rva, _)) = dir(13) {
        parse_delay_imports(b, &mut p, rva, &at);
    }
    if let Some((rva, size)) = dir(3) {
        parse_pdata(b, &mut p, rva, size, &at);
    }
    if let Some((rva, _)) = dir(9) {
        tls_callbacks(b, &mut p, rva, pe32plus, &at);
    }
    if let Some((rva, size)) = dir(5) {
        base_relocations(b, &mut p, rva, size, &at);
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
        let dll = rva_to_off(b, name_rva as u64, sect_base, n)
            .and_then(|o| cstr_at(b, o))
            .filter(|s| !s.is_empty());
        if let Some(name) = &dll {
            p.libraries.push(name.clone());
        }
        // The lookup table keeps names after binding; fall back to the IAT.
        let iat = u32_at(b, desc_off + 16, Little).unwrap_or(0);
        let names = if first_thunk != 0 { first_thunk } else { iat };
        let wide = p.word_size == crate::arch::WordSize::Bits64;
        let step = if wide { 8u64 } else { 4 };
        for k in 0..MAX_THUNKS as u64 {
            let Some(o) = rva_to_off(b, names as u64 + k * step, sect_base, n) else {
                break;
            };
            let v = if wide {
                u64_at(b, o, Little)
            } else {
                u32_at(b, o, Little).map(u64::from)
            };
            let Some(v) = v.filter(|&v| v != 0) else {
                break;
            };
            let by_ordinal = v >> (step * 8 - 1) == 1;
            let name = if by_ordinal {
                Some(format!("{}#{}", dll.as_deref().unwrap_or("?"), v & 0xffff))
            } else {
                rva_to_off(b, v & 0x7fff_ffff, sect_base, n)
                    .and_then(|o| cstr_at(b, o + 2))
                    .filter(|s| !s.is_empty())
            };
            let Some(name) = name else { continue };
            let slot = p
                .image_base
                .unwrap_or(0)
                .wrapping_add(iat as u64 + k * step);
            p.slots.push((slot, name.clone()));
            if dll.is_some() {
                p.slot_library.push((slot, p.libraries.len() as u32 - 1));
            }
            p.symbols.push(Symbol {
                name,
                value: slot,
                size: 0,
                kind: SymKind::Function,
                global: true,
                defined: false,
                lib_ordinal: None,
            });
        }
        idx += 1;
    }
}

type RvaMap<'a> = &'a dyn Fn(u32) -> Option<usize>;

/// Delay-load imports: their address-table slots are called through like
/// any import's, once the helper has filled them.
fn parse_delay_imports(b: &[u8], p: &mut Program, rva: u32, at: RvaMap) {
    let base = p.image_base.unwrap_or(0);
    let wide = p.word_size == crate::arch::WordSize::Bits64;
    let step = if wide { 8u32 } else { 4 };
    for i in 0..1024u32 {
        let Some(d) = at(rva.wrapping_add(i * 32)) else {
            break;
        };
        let f = |k: usize| u32_at(b, d + 4 * k, Little).unwrap_or(0);
        let attrs = f(0);
        if (0..8).all(|k| f(k) == 0) {
            break;
        }
        // Old descriptors hold addresses, not RVAs.
        let fix = |v: u32| {
            if attrs & 1 != 0 || v == 0 {
                v
            } else {
                (v as u64).wrapping_sub(base) as u32
            }
        };
        let Some(dll) = at(fix(f(1))).and_then(|o| cstr_at(b, o)) else {
            continue;
        };
        p.libraries.push(dll.clone());
        let (iat, names) = (fix(f(3)), fix(f(4)));
        for k in 0..MAX_THUNKS as u32 {
            let Some(o) = at(names.wrapping_add(k * step)) else {
                break;
            };
            let v = if wide {
                u64_at(b, o, Little)
            } else {
                u32_at(b, o, Little).map(u64::from)
            };
            let Some(v) = v.filter(|&v| v != 0) else {
                break;
            };
            let name = if v >> (step * 8 - 1) == 1 {
                format!("{dll}#{}", v & 0xffff)
            } else {
                match at(fix(v as u32 & 0x7fff_ffff)).and_then(|o| cstr_at(b, o + 2)) {
                    Some(n) if !n.is_empty() => n,
                    _ => continue,
                }
            };
            let slot = base.wrapping_add(iat as u64 + (k * step) as u64);
            p.slots.push((slot, name.clone()));
            p.slot_library.push((slot, p.libraries.len() as u32 - 1));
            p.symbols.push(Symbol {
                name,
                value: slot,
                size: 0,
                kind: SymKind::Function,
                global: true,
                defined: false,
                lib_ordinal: None,
            });
        }
    }
}

fn parse_exports(b: &[u8], p: &mut Program, rva: u32, size: u32, at: RvaMap) {
    let Some(d) = at(rva) else { return };
    let field = |o: usize| u32_at(b, d + o, Little).unwrap_or(0);
    let (n_funcs, n_names) = (field(20), field(24));
    let (Some(funcs), Some(names), Some(ords)) = (at(field(28)), at(field(32)), at(field(36)))
    else {
        return;
    };
    let base = p.image_base.unwrap_or(0);
    for i in 0..(n_names as usize).min(MAX_THUNKS) {
        let name = u32_at(b, names + i * 4, Little)
            .and_then(at)
            .and_then(|o| cstr_at(b, o));
        let (Some(name), Some(ord)) = (name, u16_at(b, ords + i * 2, Little)) else {
            break;
        };
        if ord as u32 >= n_funcs {
            continue;
        }
        let Some(f) = u32_at(b, funcs + ord as usize * 4, Little) else {
            break;
        };
        // An address inside the export directory is a forwarder string.
        if f == 0 || (f >= rva && f < rva.saturating_add(size)) {
            continue;
        }
        let code = p
            .sections
            .iter()
            .any(|s| s.perms.x && (f as u64) >= s.addr && (f as u64) < s.addr + s.size);
        p.symbols.push(Symbol {
            name,
            value: base.wrapping_add(f as u64),
            size: 0,
            kind: if code {
                SymKind::Function
            } else {
                SymKind::Object
            },
            global: true,
            defined: true,
            lib_ordinal: None,
        });
    }
}

/// The exception directory lists every non-leaf function on x64 and ARM64.
fn parse_pdata(b: &[u8], p: &mut Program, rva: u32, size: u32, at: RvaMap) {
    let x64 = p.arch == crate::arch::Arch::X86_64;
    let stride = match p.arch {
        crate::arch::Arch::X86_64 => 12,
        crate::arch::Arch::AArch64 => 8,
        _ => return,
    };
    let Some(off) = at(rva) else { return };
    let base = p.image_base.unwrap_or(0);
    for i in 0..(size as usize / stride).min(MAX_FUNCS) {
        let Some(begin) = u32_at(b, off + i * stride, Little).filter(|&v| v != 0) else {
            break;
        };
        // UNW_FLAG_CHAININFO marks a fragment of another function.
        let chained = x64
            && u32_at(b, off + i * stride + 8, Little)
                .and_then(at)
                .and_then(|u| b.get(u))
                .is_some_and(|v| v >> 3 & 4 != 0);
        if !chained {
            p.starts.push(base.wrapping_add(begin as u64));
        }
    }
}

/// TLS callbacks run before the entry point, which is why malware likes them.
fn tls_callbacks(b: &[u8], p: &mut Program, rva: u32, wide: bool, at: RvaMap) {
    let base = p.image_base.unwrap_or(0);
    let ptr = |o: usize| {
        if wide {
            u64_at(b, o, Little)
        } else {
            u32_at(b, o, Little).map(u64::from)
        }
    };
    let step = if wide { 8 } else { 4 };
    let list = at(rva)
        .and_then(|d| ptr(d + 3 * step))
        .and_then(|va| at(u32::try_from(va.checked_sub(base)?).ok()?));
    let Some(list) = list else { return };
    let mut n = 0;
    while let Some(cb) = ptr(list + n * step).filter(|&v| v != 0 && n < 64) {
        p.starts.push(cb);
        p.callbacks.push(cb);
        n += 1;
    }
    if n > 0 {
        p.notes
            .push(format!("{n} TLS callback(s) run before the entry point"));
    }
}

/// The words that hold addresses, a page of them at a time.
fn base_relocations(b: &[u8], p: &mut Program, rva: u32, size: u32, at: RvaMap) {
    /// A whole 32-bit address, and a whole 64-bit one; the other types adjust
    /// halves of an address, or the operands of an instruction.
    const HIGHLOW: u16 = 3;
    const DIR64: u16 = 10;
    const MAX: usize = 4_000_000;
    let base = p.image_base.unwrap_or(0);
    let Some(mut off) = at(rva) else { return };
    let end = off.saturating_add(size as usize).min(b.len());
    while off + 8 <= end && p.pointers.len() < MAX {
        let (Some(page), Some(len)) = (u32_at(b, off, Little), u32_at(b, off + 4, Little)) else {
            break;
        };
        // A block holds its own header at least.
        let len = len as usize;
        if len < 8 {
            break;
        }
        for o in (off + 8..off.saturating_add(len).min(end)).step_by(2) {
            let Some(e) = u16_at(b, o, Little) else { break };
            if matches!(e >> 12, HIGHLOW | DIR64) {
                let rva = u64::from(page) + u64::from(e & 0xfff);
                p.pointers.push(base.wrapping_add(rva));
            }
        }
        off = off.saturating_add(len);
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
