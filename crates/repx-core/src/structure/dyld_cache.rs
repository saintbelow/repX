//! Apple's dyld shared cache: the header, its mappings, the images it
//! holds, and one image extracted as a Mach-O of its own.
//!
//! An image's segments are scattered over the cache's mappings, and its
//! load commands give cache addresses and cache file offsets. Extraction
//! copies each segment out, lays them end to end, and rewrites the offsets in
//! the load commands to match; addresses stay as they are in the cache. The
//! split caches of macOS 12 and later keep some images in sub-cache files;
//! only images in the file given are extracted.

use super::{bytes, cstr, hex, le32, le64, printable, Node, MAX_ITEMS};

pub fn is_cache(b: &[u8]) -> bool {
    b.starts_with(b"dyld_v1 ")
}

/// (address, size, file offset, max prot, init prot)
fn mappings(b: &[u8]) -> Vec<(u64, u64, u64, u32, u32)> {
    let (at, n) = (
        le32(b, 0x10).unwrap_or(0) as usize,
        le32(b, 0x14).unwrap_or(0) as usize,
    );
    (0..n.min(64))
        .map_while(|i| {
            let o = at + 32 * i;
            Some((
                le64(b, o)?,
                le64(b, o + 8)?,
                le64(b, o + 16)?,
                le32(b, o + 24)?,
                le32(b, o + 28)?,
            ))
        })
        .collect()
}

/// The cache file offset of an address.
fn off(maps: &[(u64, u64, u64, u32, u32)], a: u64) -> Option<usize> {
    maps.iter()
        .find(|m| a >= m.0 && a - m.0 < m.1)
        .and_then(|m| usize::try_from(m.2.checked_add(a - m.0)?).ok())
}

/// Every image: (path, address, mach header's file offset if in this file).
pub fn images(b: &[u8]) -> Vec<(String, u64, Option<usize>)> {
    let maps = mappings(b);
    // Caches since macOS 12 moved the image list; the old fields are zero.
    let (mut at, mut n) = (le32(b, 0x18).unwrap_or(0), le32(b, 0x1c).unwrap_or(0));
    let mapping_off = le32(b, 0x10).unwrap_or(0);
    if n == 0 && mapping_off >= 0x1c8 {
        at = le32(b, 0x1c0).unwrap_or(0);
        n = le32(b, 0x1c4).unwrap_or(0);
    }
    (0..(n as usize).min(100_000))
        .map_while(|i| {
            let o = at as usize + 32 * i;
            let addr = le64(b, o)?;
            let path = cstr(b, le32(b, o + 24)? as usize, 1024).map(|s| printable(&s))?;
            Some((path, addr, off(&maps, addr)))
        })
        .collect()
}

/// How big an image is once extracted: its segments' file sizes.
pub fn image_size(b: &[u8], h: usize) -> u64 {
    let ncmds = le32(b, h + 16).unwrap_or(0).min(10_000);
    let mut at = h + 32;
    let mut total = 0u64;
    for _ in 0..ncmds {
        let (Some(cmd), Some(size)) = (le32(b, at), le32(b, at + 4)) else {
            break;
        };
        if cmd == 0x19 {
            let fs = le64(b, at + 48).unwrap_or(0);
            total = total.saturating_add(fs.div_ceil(0x1000) * 0x1000);
        }
        if size < 8 {
            break;
        }
        at += size as usize;
    }
    total
}

/// The structure of a cache.
pub fn structure(b: &[u8]) -> Node {
    let magic = cstr(b, 0, 16).unwrap_or_default();
    let mut root = Node::field("dyld shared cache", printable(magic.trim())).at(0, b.len());
    let mut h = Node::field("Header", "").at(0, le32(b, 0x10).unwrap_or(0) as usize);
    h.add_at("magic", printable(&magic), 0, 16);
    h.add_at("mappings", le32(b, 0x14).unwrap_or(0).to_string(), 0x14, 4);
    if let Some(u) = bytes(b, 0x58, 16) {
        h.add_at(
            "UUID",
            u.iter().map(|x| format!("{x:02X}")).collect::<String>(),
            0x58,
            16,
        );
    }
    if le32(b, 0x10).unwrap_or(0) > 0xd8 {
        h.add_at(
            "platform",
            match le32(b, 0xd8).unwrap_or(0) {
                1 => "macOS".into(),
                2 => "iOS".into(),
                3 => "tvOS".into(),
                4 => "watchOS".into(),
                p => p.to_string(),
            },
            0xd8,
            4,
        );
    }
    if le32(b, 0x10).unwrap_or(0) > 0xe8 {
        h.add_at(
            "shared region",
            format!(
                "0x{:x}, {} bytes",
                le64(b, 0xe0).unwrap_or(0),
                le64(b, 0xe8).unwrap_or(0)
            ),
            0xe0,
            16,
        );
    }
    let cs = (le64(b, 0x28).unwrap_or(0), le64(b, 0x30).unwrap_or(0));
    if cs.1 != 0 {
        h.add("code signature", format!("{} bytes at 0x{:x}", cs.1, cs.0));
    }
    if le32(b, 0x10).unwrap_or(0) > 0x18c {
        let sub = le32(b, 0x18c).unwrap_or(0);
        if sub != 0 {
            h.add("sub-caches", sub.to_string());
        }
    }
    root.push(h);
    let maps = mappings(b);
    let mut mn = Node::field("Mappings", maps.len().to_string());
    for (i, m) in maps.iter().enumerate() {
        let prot = |p: u32| {
            format!(
                "{}{}{}",
                if p & 1 != 0 { 'r' } else { '-' },
                if p & 2 != 0 { 'w' } else { '-' },
                if p & 4 != 0 { 'x' } else { '-' }
            )
        };
        mn.push(
            Node::field(
                format!("0x{:x}", m.0),
                format!("{} bytes, {} (max {})", m.1, prot(m.4), prot(m.3)),
            )
            .at(m.2, m.1)
            .with(Node::field("index", i.to_string())),
        );
    }
    root.push(mn);
    let list = images(b);
    let mut im = Node::field("Images", list.len().to_string());
    for (path, addr, hoff) in list.iter().take(MAX_ITEMS) {
        let mut x = Node::field(path.clone(), hex(*addr));
        match hoff {
            Some(o) => {
                x.off = Some(*o as u64);
                let ncmds = le32(b, o + 16).unwrap_or(0);
                x.value = format!("0x{addr:x}, {ncmds} load commands");
            }
            None => x.value = format!("0x{addr:x}, in a sub-cache file"),
        }
        im.push(x);
    }
    im.capped(list.len());
    root.push(im);
    root
}

/// One image as a Mach-O of its own.
pub fn extract(b: &[u8], index: usize) -> Result<Vec<u8>, String> {
    let list = images(b);
    let (path, _, hoff) = list.get(index).ok_or("there is no such image")?;
    let h = hoff.ok_or_else(|| format!("{path} is in a sub-cache file, not this one"))?;
    let maps = mappings(b);
    if le32(b, h) != Some(0xfeed_facf) {
        return Err(format!(
            "{path}: only 64-bit little-endian images are extracted"
        ));
    }
    let ncmds = le32(b, h + 16).unwrap_or(0).min(10_000) as usize;
    let sizeofcmds = le32(b, h + 20).unwrap_or(0) as usize;
    let header = bytes(b, h, 32 + sizeofcmds).ok_or("the load commands run past the end")?;
    // The segments, in order, and where each goes.
    let mut segs: Vec<(usize, String, u64, u64, u64)> = Vec::new(); // (cmd at, name, vmaddr, fileoff, filesize)
    let mut at = 32;
    for _ in 0..ncmds {
        let (Some(cmd), Some(size)) = (le32(header, at), le32(header, at + 4)) else {
            break;
        };
        if size < 8 || at + size as usize > header.len() {
            return Err(format!("{path}: a load command is damaged"));
        }
        if cmd == 0x19 {
            segs.push((
                at,
                cstr(header, at + 8, 16).unwrap_or_default(),
                le64(header, at + 24).unwrap_or(0),
                le64(header, at + 40).unwrap_or(0),
                le64(header, at + 48).unwrap_or(0),
            ));
        }
        at += size as usize;
    }
    let mut out: Vec<u8> = Vec::new();
    let mut placed: Vec<(String, u64, u64)> = Vec::new(); // (name, old fileoff, new fileoff)
    for (_, name, vm, old, size) in &segs {
        let new = out.len() as u64;
        if *size > 0 {
            let src = off(&maps, *vm).ok_or_else(|| format!("{path}: {name} isn't mapped"))?;
            let n = usize::try_from(*size).map_err(|_| "segment too large")?;
            if out.len() + n > crate::container::MAX_OUTPUT {
                return Err(format!(
                    "{path} unpacks to more than {} bytes",
                    crate::container::MAX_OUTPUT
                ));
            }
            out.extend_from_slice(
                bytes(b, src, n).ok_or_else(|| format!("{path}: {name} runs past the end"))?,
            );
            out.resize(out.len().div_ceil(0x1000) * 0x1000, 0);
        }
        placed.push((name.clone(), *old, new));
    }
    if out.len() < header.len() {
        return Err(format!("{path}: no __TEXT segment holds the header"));
    }
    // Rewrite the copied load commands for the new layout.
    out[..header.len()].copy_from_slice(header);
    let linkedit = placed.iter().find(|p| p.0 == "__LINKEDIT").cloned();
    let shift = |o: u32| -> u32 {
        match &linkedit {
            Some((_, old, new)) if o as u64 >= *old && o != 0 => (o as u64 - old + new) as u32,
            _ => o,
        }
    };
    let put32 =
        |out: &mut Vec<u8>, o: usize, v: u32| out[o..o + 4].copy_from_slice(&v.to_le_bytes());
    let mut at = 32;
    let mut si = 0;
    for _ in 0..ncmds {
        let cmd = le32(&out, at).unwrap_or(0);
        let size = le32(&out, at + 4).unwrap_or(8) as usize;
        match cmd {
            0x19 => {
                if let Some((_, old, new)) = placed.get(si) {
                    out[at + 40..at + 48].copy_from_slice(&new.to_le_bytes());
                    let nsects = le32(&out, at + 64).unwrap_or(0) as usize;
                    for k in 0..nsects.min(256) {
                        let o = at + 72 + 80 * k + 48;
                        if let Some(v) = le32(&out, o).filter(|&v| v != 0) {
                            put32(
                                &mut out,
                                o,
                                (v as u64).wrapping_sub(*old).wrapping_add(*new) as u32,
                            );
                        }
                    }
                }
                si += 1;
            }
            0x2 => {
                for k in [8, 16] {
                    let v = shift(le32(&out, at + k).unwrap_or(0));
                    put32(&mut out, at + k, v);
                }
            }
            0xb => {
                for k in [32, 40, 48, 56, 64, 72] {
                    let v = shift(le32(&out, at + k).unwrap_or(0));
                    put32(&mut out, at + k, v);
                }
            }
            0x22 | 0x8000_0022 => {
                for k in [8, 16, 24, 32, 40] {
                    let v = shift(le32(&out, at + k).unwrap_or(0));
                    put32(&mut out, at + k, v);
                }
            }
            0x1d | 0x1e | 0x26 | 0x29 | 0x2b | 0x2e | 0x8000_0033 | 0x8000_0034 => {
                let v = shift(le32(&out, at + 8).unwrap_or(0));
                put32(&mut out, at + 8, v);
            }
            _ => {}
        }
        at += size.max(8);
    }
    // No longer in the cache.
    let flags = le32(&out, 24).unwrap_or(0) & !0x8000_0000;
    put32(&mut out, 24, flags);
    Ok(out)
}
