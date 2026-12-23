//! Android images: sparse images (`simg`), whose expanded image is the one
//! member, and the parts of boot and vendor boot images as members.
//!
//! Ported from Ghidra 12.0.3's ghidra.file.formats.sparseimage
//! (SparseImageFileSystem, SparseImageDecompressor, SparseHeader,
//! ChunkHeader, SparseConstants) and ghidra.file.formats.android.bootimg
//! (BootImageFileSystem, VendorBootImageFileSystem, VendorBootImageHeaderV3,
//! VendorBootImageHeaderV4, VendorRamdiskTableEntryV4), Apache-2.0; see
//! third_party/ghidra/NOTICE.

use crate::container::Member;
use crate::structure::{cstr, le16, le32, le64, printable, Node};

const SPARSE_MAGIC: u32 = 0xed26_ff3a;
const RAW: u16 = 0xcac1;
const FILL: u16 = 0xcac2;
const DONT_CARE: u16 = 0xcac3;
const CRC32: u16 = 0xcac4;

pub fn is_sparse(b: &[u8]) -> bool {
    le32(b, 0) == Some(SPARSE_MAGIC) && le16(b, 4) == Some(1)
}

struct Sparse {
    head: usize,
    chunk_head: usize,
    block: usize,
    blocks: u64,
    chunks: u32,
    checksum: u32,
}

fn sparse_header(b: &[u8]) -> Result<Sparse, String> {
    if !is_sparse(b) {
        return Err("not an Android sparse image of major version 1".into());
    }
    let g16 = |o| le16(b, o).map(usize::from).ok_or("sparse header cut short");
    let g32 = |o| le32(b, o).ok_or("sparse header cut short");
    let s = Sparse {
        head: g16(8)?,
        chunk_head: g16(10)?,
        block: g32(12)? as usize,
        blocks: u64::from(g32(16)?),
        chunks: g32(20)?,
        checksum: g32(24)?,
    };
    if s.head < 28 || s.chunk_head < 12 {
        return Err("sparse header sizes are too small".into());
    }
    if s.block == 0 || s.block % 4 != 0 {
        return Err(format!("block size {} isn't a multiple of 4", s.block));
    }
    Ok(s)
}

/// Each chunk: its kind, blocks, where its data is and how long it is.
fn chunks(b: &[u8], s: &Sparse) -> Result<Vec<(u16, u64, usize, usize)>, String> {
    let mut out = Vec::new();
    let mut at = s.head;
    for i in 0..s.chunks {
        let kind = le16(b, at).ok_or_else(|| format!("chunk {i} is cut short"))?;
        let blocks = u64::from(le32(b, at + 4).ok_or("chunk header cut short")?);
        let total = le32(b, at + 8).ok_or("chunk header cut short")? as usize;
        let data = at + s.chunk_head;
        let len = total
            .checked_sub(s.chunk_head)
            .ok_or_else(|| format!("chunk {i} is shorter than its header"))?;
        out.push((kind, blocks, data, len));
        at = data.checked_add(len).ok_or("chunk size is impossible")?;
        if out.len() > 1 << 22 {
            return Err("too many chunks".into());
        }
    }
    Ok(out)
}

/// The image a sparse image stands for, as `simg2img` writes it.
pub fn unsparse(b: &[u8], max: usize) -> Result<Vec<u8>, String> {
    let s = sparse_header(b)?;
    let total = s.blocks.saturating_mul(s.block as u64);
    if total > max as u64 {
        return Err(format!("unpacks to more than {max} bytes"));
    }
    let mut out: Vec<u8> = Vec::with_capacity((total as usize).min(1 << 26));
    let limit = total as usize;
    for (i, (kind, blocks, data, len)) in chunks(b, &s)?.into_iter().enumerate() {
        let n = usize::try_from(blocks.saturating_mul(s.block as u64))
            .ok()
            .filter(|n| out.len().saturating_add(*n) <= limit)
            .ok_or_else(|| format!("chunk {i} runs past the image's {total} bytes"))?;
        match kind {
            RAW => {
                let d = b
                    .get(data..data.saturating_add(n))
                    .filter(|_| len >= n)
                    .ok_or_else(|| format!("chunk {i}'s data runs past the end of the file"))?;
                out.extend_from_slice(d);
            }
            FILL => {
                let f = b.get(data..data + 4).ok_or("fill chunk cut short")?;
                let start = out.len();
                out.resize(start + n, 0);
                for (k, x) in out[start..].iter_mut().enumerate() {
                    *x = f[k % 4];
                }
            }
            DONT_CARE => out.resize(out.len() + n, 0),
            CRC32 => {
                let want = le32(b, data).ok_or("checksum chunk cut short")?;
                let have = crate::container::crc32(&out);
                if want != have {
                    return Err(format!(
                        "checksum chunk {i} says 0x{want:08x} but the image so far has 0x{have:08x}"
                    ));
                }
            }
            k => return Err(format!("chunk {i} has unknown type 0x{k:04x}")),
        }
    }
    // Blocks no chunk mentions are zero, as simg2img leaves them.
    out.resize(limit, 0);
    if s.checksum != 0 && s.checksum != crate::container::crc32(&out) {
        return Err("the image's checksum doesn't match".into());
    }
    Ok(out)
}

pub fn sparse_members(b: &[u8]) -> Result<Vec<Member>, String> {
    let s = sparse_header(b)?;
    Ok(vec![super::handled(
        "image.raw".into(),
        s.blocks.saturating_mul(s.block as u64),
        0,
    )])
}

pub fn sparse_structure(b: &[u8]) -> Node {
    let s = match sparse_header(b) {
        Ok(s) => s,
        Err(e) => return Node::problem("Android sparse image", e),
    };
    let mut root = Node::field(
        "Android sparse image",
        format!(
            "{} blocks of {} bytes in {} chunks",
            s.blocks, s.block, s.chunks
        ),
    );
    let mut h = Node::new("Header").at(0, s.head);
    h.add_at(
        "Version",
        format!("{}.{}", le16(b, 4).unwrap_or(0), le16(b, 6).unwrap_or(0)),
        4,
        4,
    );
    h.add_at("Block size", s.block.to_string(), 12, 4);
    h.add_at("Blocks", s.blocks.to_string(), 16, 4);
    h.add_at("Chunks", s.chunks.to_string(), 20, 4);
    h.add_at("Image checksum", format!("0x{:08x}", s.checksum), 24, 4);
    root.push(h);
    match chunks(b, &s) {
        Ok(list) => {
            let mut c = Node::field("Chunks", list.len().to_string());
            let mut block = 0u64;
            for (kind, blocks, data, len) in list.iter().take(crate::structure::MAX_ITEMS) {
                let what = match *kind {
                    RAW => "raw",
                    FILL => "fill",
                    DONT_CARE => "don't care",
                    CRC32 => "checksum",
                    _ => "unknown",
                };
                let mut n = Node::field(
                    what,
                    format!(
                        "blocks {block} to {}",
                        block.saturating_add(*blocks).saturating_sub(1)
                    ),
                )
                .at(data - s.chunk_head, len + s.chunk_head);
                if *kind == FILL {
                    n.add("Fill", format!("0x{:08x}", le32(b, *data).unwrap_or(0)));
                }
                if data.saturating_add(*len) > b.len() {
                    n.warn("Data", "runs past the end of the file");
                }
                block = block.saturating_add(*blocks);
                c.push(n);
            }
            c.capped(list.len());
            root.push(c);
        }
        Err(e) => root.warn("Chunks", e),
    }
    root
}

/// A boot image's parts, named as Ghidra names them.
pub fn boot_members(b: &[u8]) -> Vec<Member> {
    crate::structure::android::parts(b)
        .into_iter()
        .filter(|p| p.2 > 0)
        .map(|(name, off, size)| Member::plain(name.to_lowercase(), off, size))
        .collect()
}

pub fn is_vendor_boot(b: &[u8]) -> bool {
    b.starts_with(b"VNDRBOOT")
}

/// A vendor boot image (header version 3 or 4): its ramdisks, device tree
/// and boot configuration, by name, offset and size.
fn vendor_parts(b: &[u8]) -> Vec<(String, usize, usize)> {
    let g = |o: usize| le32(b, o).unwrap_or(0) as usize;
    let (version, page) = (g(8), g(12));
    let mut out = Vec::new();
    if page == 0 || page > 1 << 20 || !page.is_power_of_two() {
        return out;
    }
    let align = |x: usize| x.saturating_add(page - 1) / page * page;
    let ramdisks = align(g(2096));
    let rs = g(24);
    let dtb = align(ramdisks.saturating_add(rs));
    let ds = g(2100);
    let table = align(dtb.saturating_add(ds));
    if version >= 4 && g(2116) > 0 {
        let (ts, count, each) = (g(2112), g(2116), g(2120));
        for i in 0..count.min(256) {
            let e = table.saturating_add(i.saturating_mul(each));
            if each < 108 || e.saturating_add(each) > b.len() {
                break;
            }
            let name = if count > 1 {
                format!("ramdisk_{i}")
            } else {
                "ramdisk".into()
            };
            out.push((name, ramdisks.saturating_add(g(e + 4)), g(e)));
        }
        if ds > 0 {
            out.push(("dtb".into(), dtb, ds));
        }
        let bc = g(2124);
        if bc > 0 {
            out.push(("bootconfig".into(), align(table.saturating_add(ts)), bc));
        }
        return out;
    }
    out.push(("ramdisk".into(), ramdisks, rs));
    if ds > 0 {
        out.push(("dtb".into(), dtb, ds));
    }
    out
}

pub fn vendor_boot_members(b: &[u8]) -> Vec<Member> {
    vendor_parts(b)
        .into_iter()
        .filter(|p| p.2 > 0)
        .map(|(name, off, size)| Member::plain(name, off, size))
        .collect()
}

pub fn vendor_boot_structure(b: &[u8]) -> Node {
    let g = |o: usize| le32(b, o).unwrap_or(0);
    let version = g(8);
    let mut root = Node::field(
        "Android vendor boot image",
        format!("header version {version}"),
    )
    .at(0, b.len());
    let mut h = Node::new("Header").at(0, g(2096));
    h.add_at("Page size", g(12).to_string(), 12, 4);
    h.add_at("Kernel load address", format!("0x{:x}", g(16)), 16, 4);
    h.add_at("Ramdisk load address", format!("0x{:x}", g(20)), 20, 4);
    h.add_at("Vendor ramdisk size", g(24).to_string(), 24, 4);
    let cmd = cstr(b, 28, 2048).unwrap_or_default();
    h.add_at("Command line", printable(&cmd), 28, 2048);
    h.add_at("Tags at", format!("0x{:x}", g(2076)), 2076, 4);
    let name = cstr(b, 2080, 16).unwrap_or_default();
    h.add_at("Board", printable(&name), 2080, 16);
    h.add_at("Header size", g(2096).to_string(), 2096, 4);
    h.add_at(
        "DTB",
        format!(
            "{} bytes, loaded at 0x{:x}",
            g(2100),
            le64(b, 2104).unwrap_or(0)
        ),
        2100,
        12,
    );
    if version >= 4 {
        h.add_at("Ramdisk table size", g(2112).to_string(), 2112, 4);
        h.add_at("Ramdisk table entries", g(2116).to_string(), 2116, 4);
        h.add_at("Ramdisk table entry size", g(2120).to_string(), 2120, 4);
        h.add_at("Boot configuration size", g(2124).to_string(), 2124, 4);
    }
    root.push(h);
    let parts = vendor_parts(b);
    if parts.is_empty() {
        root.warn(
            "Page size",
            format!("{} isn't one a bootloader reads", g(12)),
        );
    }
    for (name, off, size) in parts {
        let mut n = Node::field(name, format!("{size} bytes")).at(off, size);
        match b.get(off..off.saturating_add(size)) {
            Some(d) if size > 0 => {
                n.add(
                    "Holds",
                    crate::structure::kind(d).unwrap_or(
                        if d.starts_with(&[0xd0, 0x0d, 0xfe, 0xed]) {
                            "device tree blob"
                        } else {
                            "data"
                        },
                    ),
                );
            }
            Some(_) => {}
            None => n.warn("Data", "runs past the end of the file"),
        }
        root.push(n);
    }
    root
}
