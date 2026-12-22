//! The xz container: stream header and footer, blocks with their filter
//! chains (LZMA2, delta and branch converters), checks (CRC32, CRC64,
//! SHA-256) verified, the index, and concatenated streams.

use super::lzma::{self, Result};
use crate::structure::Node;

pub const MAGIC: u64 = crate::structure::masked(&[0xfd, b'7', b'z', b'X', b'Z', 0]);

pub fn is_xz(b: &[u8]) -> bool {
    crate::structure::has_magic(b, 0, MAGIC, 6)
}

/// CRC-64 as ECMA-182 defines it, reflected, the table built at run time.
pub fn crc64(b: &[u8]) -> u64 {
    let mut table = [0u64; 256];
    for (i, t) in table.iter_mut().enumerate() {
        *t = (0..8).fold(i as u64, |c, _| {
            if c & 1 == 1 {
                c >> 1 ^ 0xc96c_5795_d787_0f42
            } else {
                c >> 1
            }
        });
    }
    !b.iter().fold(!0u64, |c, &x| {
        table[((c ^ x as u64) & 0xff) as usize] ^ c >> 8
    })
}

fn vli(b: &[u8], at: &mut usize) -> Result<u64> {
    let mut v = 0u64;
    for i in 0..9 {
        let c = *b.get(*at).ok_or("xz data ends early")?;
        *at += 1;
        v |= ((c & 0x7f) as u64) << (7 * i);
        if c & 0x80 == 0 {
            return Ok(v);
        }
    }
    Err("bad xz number".into())
}

/// A branch converter, undone: x86, ARM, ARM Thumb, ARM64, PowerPC or SPARC
/// addresses back to relative ones.
pub fn unbranch(id: u64, d: &mut [u8], start: u32) -> Result<()> {
    match id {
        0x04 => x86(d, start),
        0x07 => {
            let mut i = 0;
            while i + 4 <= d.len() {
                if d[i + 3] == 0xeb {
                    let src = (d[i + 2] as u32) << 16 | (d[i + 1] as u32) << 8 | d[i] as u32;
                    let dest = (src << 2).wrapping_sub(start.wrapping_add(i as u32 + 8)) >> 2;
                    d[i] = dest as u8;
                    d[i + 1] = (dest >> 8) as u8;
                    d[i + 2] = (dest >> 16) as u8;
                }
                i += 4;
            }
        }
        0x0a => {
            let mut i = 0;
            while i + 4 <= d.len() {
                let mut ins = u32::from_le_bytes([d[i], d[i + 1], d[i + 2], d[i + 3]]);
                let pc = start.wrapping_add(i as u32);
                if ins >> 26 == 0x25 {
                    let v = ins.wrapping_sub(pc >> 2);
                    ins = 0x9400_0000 | (v & 0x03ff_ffff);
                    d[i..i + 4].copy_from_slice(&ins.to_le_bytes());
                } else if ins & 0x9f00_0000 == 0x9000_0000 {
                    let src = (ins >> 29 & 3) | (ins >> 3 & 0x001f_fffc);
                    if (src.wrapping_add(0x0002_0000)) & 0x001c_0000 == 0 {
                        let dest = src.wrapping_sub(pc >> 12);
                        ins &= 0x9000_001f;
                        ins |= (dest & 3) << 29;
                        ins |= (dest & 0x0003_fffc) << 3;
                        ins |= (0u32.wrapping_sub(dest & 0x0002_0000)) & 0x00e0_0000;
                        d[i..i + 4].copy_from_slice(&ins.to_le_bytes());
                    }
                }
                i += 4;
            }
        }
        _ => return Err(format!("the branch filter 0x{id:x} isn't one repX undoes")),
    }
    Ok(())
}

/// The x86 BCJ filter, undone (from the xz reference).
fn x86(d: &mut [u8], start: u32) {
    const ALLOWED: [bool; 8] = [true, true, true, false, true, false, false, false];
    const BIT: [u32; 8] = [0, 1, 2, 2, 3, 3, 3, 3];
    let mut prev_mask = 0u32;
    let mut prev_pos: i64 = -5;
    let mut i = 0usize;
    if d.len() < 5 {
        return;
    }
    let limit = d.len() - 5;
    while i <= limit {
        let b = d[i];
        if b != 0xe8 && b != 0xe9 {
            i += 1;
            continue;
        }
        let off = i as i64 - prev_pos;
        prev_pos = i as i64;
        if off > 5 {
            prev_mask = 0;
        } else {
            for _ in 0..off {
                prev_mask &= 0x77;
                prev_mask <<= 1;
            }
        }
        let mut src = u32::from_le_bytes([d[i + 1], d[i + 2], d[i + 3], d[i + 4]]);
        let test = |v: u8| v == 0 || v == 0xff;
        if test(d[i + 4]) && ALLOWED[(prev_mask >> 1 & 7) as usize] && (prev_mask >> 1) < 0x10 {
            let mut dest;
            loop {
                dest = src.wrapping_sub(start.wrapping_add(i as u32 + 5));
                if prev_mask == 0 {
                    break;
                }
                let k = BIT.get((prev_mask >> 1) as usize).copied().unwrap_or(3) * 8;
                let bb = (dest >> (24 - k)) as u8;
                if !test(bb) {
                    break;
                }
                src = dest ^ ((1u32 << (32 - k)) - 1);
            }
            dest &= 0x01ff_ffff;
            dest |= 0u32.wrapping_sub(dest & 0x0100_0000);
            d[i + 1..i + 5].copy_from_slice(&dest.to_le_bytes());
            i += 5;
            prev_mask = 0;
        } else {
            i += 1;
            prev_mask |= 1;
            if test(d[i + 3]) {
                prev_mask |= 0x10;
            }
        }
    }
}

/// The delta filter, undone.
pub fn undelta(d: &mut [u8], dist: usize) {
    for i in dist..d.len() {
        d[i] = d[i].wrapping_add(d[i - dist]);
    }
}

/// One stream's blocks, decoded; returns the output and where it ended.
fn stream(b: &[u8], start: usize, max: usize, out: &mut Vec<u8>, info: &mut Node) -> Result<usize> {
    if !is_xz(&b[start..]) {
        return Err("not an xz stream".into());
    }
    let flags = b.get(start + 6..start + 8).ok_or("xz header cut short")?;
    let crc = u32::from_le_bytes(
        b.get(start + 8..start + 12)
            .ok_or("xz header cut short")?
            .try_into()
            .map_err(|_| "short")?,
    );
    if crate::container::crc32(flags) != crc {
        return Err("the xz stream header's CRC32 is wrong".into());
    }
    let check = flags[1] & 15;
    let check_size = match check {
        0 => 0,
        1..=3 => 4,
        4..=6 => 8,
        7..=9 => 16,
        _ => 32,
    };
    info.add(
        "Check",
        match check {
            0 => "none",
            1 => "CRC32",
            4 => "CRC64",
            10 => "SHA-256",
            _ => "reserved",
        },
    );
    let mut at = start + 12;
    let mut blocks = 0;
    loop {
        let size_byte = *b.get(at).ok_or("xz data ends early")?;
        if size_byte == 0 {
            break; // the index
        }
        blocks += 1;
        if blocks > 100_000 {
            return Err("too many xz blocks".into());
        }
        let hsize = (size_byte as usize + 1) * 4;
        let h = b.get(at..at + hsize).ok_or("xz block header cut short")?;
        let hcrc = u32::from_le_bytes(h[hsize - 4..].try_into().map_err(|_| "short")?);
        if crate::container::crc32(&h[..hsize - 4]) != hcrc {
            return Err("an xz block header's CRC32 is wrong".into());
        }
        let bflags = h[1];
        let mut p = 2;
        if bflags & 0x40 != 0 {
            vli(h, &mut p)?;
        }
        if bflags & 0x80 != 0 {
            vli(h, &mut p)?;
        }
        let mut filters = Vec::new();
        for _ in 0..(bflags & 3) + 1 {
            let id = vli(h, &mut p)?;
            let n = vli(h, &mut p)? as usize;
            let props = h.get(p..p + n).ok_or("xz filter cut short")?.to_vec();
            p += n;
            filters.push((id, props));
        }
        let (last_id, _) = filters.last().ok_or("no filters")?;
        if *last_id != 0x21 {
            return Err(format!("the xz filter 0x{last_id:x} isn't one repX undoes"));
        }
        let names: Vec<String> = filters
            .iter()
            .map(|(id, _)| {
                match id {
                    0x21 => "LZMA2",
                    0x03 => "delta",
                    0x04 => "x86",
                    0x07 => "ARM",
                    0x08 => "ARM Thumb",
                    0x0a => "ARM64",
                    0x05 => "PowerPC",
                    0x09 => "SPARC",
                    _ => "unknown",
                }
                .to_string()
            })
            .collect();
        let data_at = at + hsize;
        let (mut chunk, used) = lzma::decompress_lzma2(
            b.get(data_at..).ok_or("short")?,
            max.saturating_sub(out.len()),
        )?;
        for (id, props) in filters.iter().rev().skip(1) {
            match id {
                0x03 => undelta(&mut chunk, *props.first().unwrap_or(&0) as usize + 1),
                _ => {
                    let start = props
                        .get(..4)
                        .map_or(0, |s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]));
                    unbranch(*id, &mut chunk, start)?;
                }
            }
        }
        let mut end = data_at + used;
        end += (4 - (end - at) % 4) % 4;
        let check_bytes = b.get(end..end + check_size).ok_or("xz check cut short")?;
        let ok = match check {
            1 => crate::container::crc32(&chunk).to_le_bytes() == check_bytes[..4],
            4 => crc64(&chunk).to_le_bytes() == check_bytes[..8],
            10 => {
                let want: String = check_bytes.iter().map(|x| format!("{x:02x}")).collect();
                crate::hash::sha256(&chunk) == want
            }
            _ => true,
        };
        if !ok {
            return Err("an xz block's check doesn't match: the data is damaged".into());
        }
        info.push(
            Node::field(
                format!("Block {blocks}"),
                format!("{} bytes, filters {}", chunk.len(), names.join(" + ")),
            )
            .at(at, end + check_size - at),
        );
        out.extend_from_slice(&chunk);
        at = end + check_size;
    }
    // Index, then the footer.
    let index_at = at;
    at += 1;
    let records = vli(b, &mut at)?;
    for _ in 0..records.min(100_000) {
        vli(b, &mut at)?;
        vli(b, &mut at)?;
    }
    at += (4 - (at - index_at) % 4) % 4;
    let icrc = b.get(at..at + 4).ok_or("xz index cut short")?;
    if crate::container::crc32(&b[index_at..at]).to_le_bytes() != icrc {
        return Err("the xz index's CRC32 is wrong".into());
    }
    info.push(Node::field("Index", format!("{records} records")).at(index_at, at + 4 - index_at));
    at += 4;
    let footer = b.get(at..at + 12).ok_or("xz footer cut short")?;
    if &footer[10..12] != b"YZ" || footer[8..10] != *flags {
        return Err("the xz stream footer is damaged".into());
    }
    Ok(at + 12)
}

/// Decompress every stream in an xz file.
pub fn decompress(b: &[u8], max: usize) -> Result<Vec<u8>> {
    decompress_info(b, max).map(|x| x.0)
}

pub fn decompress_info(b: &[u8], max: usize) -> Result<(Vec<u8>, Node)> {
    let mut out = Vec::new();
    let mut info = Node::field("xz", "");
    let mut at = 0;
    let mut n = 0;
    while at < b.len() && n < 1024 {
        // Stream padding: zeros, a multiple of four.
        if b[at] == 0 {
            at += 4;
            continue;
        }
        let mut s = Node::field(format!("Stream {}", n + 1), "");
        let before = out.len();
        let end = stream(b, at, max, &mut out, &mut s)?;
        s.value = format!("{} bytes", out.len() - before);
        s = s.at(at, end - at);
        info.push(s);
        at = end;
        n += 1;
    }
    info.value = format!("{n} streams, {} bytes unpacked", out.len());
    Ok((out, info))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc64_matches_the_check_value() {
        assert_eq!(crc64(b"123456789"), 0x995d_c9bb_df19_39fa);
    }
}
