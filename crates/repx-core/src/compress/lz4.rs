//! LZ4: raw blocks, as squashfs stores them; the frame format of the `lz4`
//! tool (`.lz4`), checksums checked; and the legacy format Android and Linux
//! kernels are packed with.
//!
//! Follows Ghidra 12.0.3's ghidra.file.formats.android.lz4
//! (LZ4ArchiveFileSystem, LZ4FrameFileSystem; Apache-2.0, see
//! third_party/ghidra/NOTICE) for what is a member and how it is named.
//! Ghidra decodes through Apache Commons Compress; this decoder is written
//! from LZ4's block and frame format descriptions instead.

pub type Result<T> = std::result::Result<T, String>;

const FRAME: u32 = 0x184d_2204;
const LEGACY: u32 = 0x184c_2102;
/// Skippable frames: 0x184D2A50 to 0x184D2A5F.
const SKIP_MASK: u32 = 0xffff_fff0;
const SKIP: u32 = 0x184d_2a50;

pub fn is_frame(b: &[u8]) -> bool {
    le32(b, 0) == Some(FRAME)
}

pub fn is_legacy(b: &[u8]) -> bool {
    le32(b, 0) == Some(LEGACY)
}

fn le32(b: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        b.get(o..o.checked_add(4)?)?.try_into().ok()?,
    ))
}

/// One raw LZ4 block, appended to `out`, which may hold earlier blocks the
/// block's matches refer back into (linked blocks). At most `max` bytes in
/// all.
pub fn block_into(src: &[u8], out: &mut Vec<u8>, max: usize) -> Result<()> {
    let mut at = 0usize;
    let len = |at: &mut usize, mut n: usize| -> Result<usize> {
        if n == 15 {
            loop {
                let c = *src.get(*at).ok_or("LZ4 length cut short")?;
                *at += 1;
                n = n.checked_add(c as usize).ok_or("LZ4 length too long")?;
                if c != 255 {
                    break;
                }
            }
        }
        Ok(n)
    };
    loop {
        let token = *src.get(at).ok_or("LZ4 block cut short")?;
        at += 1;
        let lit = len(&mut at, (token >> 4) as usize)?;
        let lits = src
            .get(at..at.checked_add(lit).ok_or("bad length")?)
            .ok_or("LZ4 literals run past the end of the block")?;
        if out.len() + lit > max {
            return Err(format!("unpacks to more than {max} bytes"));
        }
        out.extend_from_slice(lits);
        at += lit;
        // The last sequence is literals alone.
        if at == src.len() {
            return Ok(());
        }
        let off = src
            .get(at..at + 2)
            .map(|o| u16::from_le_bytes([o[0], o[1]]) as usize)
            .ok_or("LZ4 offset cut short")?;
        at += 2;
        let n = len(&mut at, (token & 15) as usize)?
            .checked_add(4)
            .ok_or("bad length")?;
        if off == 0 || off > out.len() {
            return Err("LZ4 match refers before the start of the data".into());
        }
        if out.len() + n > max {
            return Err(format!("unpacks to more than {max} bytes"));
        }
        let from = out.len() - off;
        if off >= n {
            out.extend_from_within(from..from + n);
        } else {
            for k in 0..n {
                out.push(out[from + k]);
            }
        }
    }
}

/// One raw LZ4 block on its own.
pub fn block(src: &[u8], max: usize) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    block_into(src, &mut out, max)?;
    Ok(out)
}

/// xxHash32, which frames use for their checksums.
pub fn xxh32(d: &[u8], seed: u32) -> u32 {
    const P1: u32 = 2_654_435_761;
    const P2: u32 = 2_246_822_519;
    const P3: u32 = 3_266_489_917;
    const P4: u32 = 668_265_263;
    const P5: u32 = 374_761_393;
    let round = |a: u32, x: u32| {
        a.wrapping_add(x.wrapping_mul(P2))
            .rotate_left(13)
            .wrapping_mul(P1)
    };
    let word = |c: &[u8]| u32::from_le_bytes([c[0], c[1], c[2], c[3]]);
    let mut at = 0;
    let mut h = if d.len() >= 16 {
        let mut v = [
            seed.wrapping_add(P1).wrapping_add(P2),
            seed.wrapping_add(P2),
            seed,
            seed.wrapping_sub(P1),
        ];
        while at + 16 <= d.len() {
            for (i, x) in v.iter_mut().enumerate() {
                *x = round(*x, word(&d[at + 4 * i..]));
            }
            at += 16;
        }
        v[0].rotate_left(1)
            .wrapping_add(v[1].rotate_left(7))
            .wrapping_add(v[2].rotate_left(12))
            .wrapping_add(v[3].rotate_left(18))
    } else {
        seed.wrapping_add(P5)
    };
    h = h.wrapping_add(d.len() as u32);
    while at + 4 <= d.len() {
        h = h
            .wrapping_add(word(&d[at..]).wrapping_mul(P3))
            .rotate_left(17)
            .wrapping_mul(P4);
        at += 4;
    }
    for &c in &d[at..] {
        h = h
            .wrapping_add((c as u32).wrapping_mul(P5))
            .rotate_left(11)
            .wrapping_mul(P1);
    }
    h ^= h >> 15;
    h = h.wrapping_mul(P2);
    h ^= h >> 13;
    h = h.wrapping_mul(P3);
    h ^ h >> 16
}

/// What a frame's descriptor says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FrameInfo {
    pub independent: bool,
    pub block_checksums: bool,
    pub content_checksum: bool,
    pub content_size: Option<u64>,
    pub block_max: usize,
    pub blocks: usize,
}

/// Decode one frame at `at`; returns where it ends.
fn frame(b: &[u8], at: usize, out: &mut Vec<u8>, max: usize) -> Result<(usize, FrameInfo)> {
    let flg = *b.get(at + 4).ok_or("LZ4 frame header cut short")?;
    let bd = *b.get(at + 5).ok_or("LZ4 frame header cut short")?;
    if flg >> 6 != 1 {
        return Err(format!("LZ4 frame version {} isn't 1", flg >> 6));
    }
    if flg & 2 != 0 || bd & 0x8f != 0 {
        return Err("LZ4 frame header has reserved bits set".into());
    }
    let block_max = match bd >> 4 & 7 {
        4 => 64 << 10,
        5 => 256 << 10,
        6 => 1 << 20,
        7 => 4 << 20,
        n => return Err(format!("LZ4 block size code {n} is invalid")),
    };
    let mut p = at + 6;
    let content_size = if flg & 8 != 0 {
        let s = b.get(p..p + 8).ok_or("LZ4 frame header cut short")?;
        p += 8;
        Some(u64::from_le_bytes(s.try_into().map_err(|_| "short")?))
    } else {
        None
    };
    if flg & 1 != 0 {
        return Err("LZ4 frames with a dictionary aren't supported".into());
    }
    let hc = *b.get(p).ok_or("LZ4 frame header cut short")?;
    if (xxh32(&b[at + 4..p], 0) >> 8) as u8 != hc {
        return Err("LZ4 frame header checksum doesn't match".into());
    }
    p += 1;
    let mut info = FrameInfo {
        independent: flg & 0x20 != 0,
        block_checksums: flg & 0x10 != 0,
        content_checksum: flg & 4 != 0,
        content_size,
        block_max,
        blocks: 0,
    };
    let start = out.len();
    loop {
        let word = le32(b, p).ok_or("LZ4 frame cut short")?;
        p += 4;
        if word == 0 {
            break;
        }
        let n = (word & 0x7fff_ffff) as usize;
        if n > block_max {
            return Err("LZ4 block is larger than the frame allows".into());
        }
        let data = b.get(p..p + n).ok_or("LZ4 block runs past the end")?;
        p += n;
        if info.block_checksums {
            let c = le32(b, p).ok_or("LZ4 block checksum cut short")?;
            p += 4;
            if xxh32(data, 0) != c {
                return Err(format!(
                    "LZ4 block {}'s checksum doesn't match",
                    info.blocks
                ));
            }
        }
        if word & 0x8000_0000 != 0 {
            if out.len() + n > max {
                return Err(format!("unpacks to more than {max} bytes"));
            }
            out.extend_from_slice(data);
        } else if info.independent {
            // Matches can't reach before this block: decode it alone.
            let mut one = Vec::new();
            block_into(data, &mut one, block_max.min(max - out.len().min(max)))?;
            out.extend_from_slice(&one);
        } else {
            block_into(data, out, max)?;
        }
        info.blocks += 1;
    }
    if info.content_checksum {
        let c = le32(b, p).ok_or("LZ4 content checksum cut short")?;
        p += 4;
        if xxh32(&out[start..], 0) != c {
            return Err("LZ4 content checksum doesn't match".into());
        }
    }
    if let Some(s) = info.content_size {
        if s != (out.len() - start) as u64 {
            return Err(format!(
                "LZ4 frame says {s} bytes but holds {}",
                out.len() - start
            ));
        }
    }
    Ok((p, info))
}

/// A `.lz4` file: frames, one after another, and skippable frames between.
pub fn decompress_frames(b: &[u8], max: usize) -> Result<(Vec<u8>, Vec<FrameInfo>)> {
    let mut out = Vec::new();
    let mut infos = Vec::new();
    let mut at = 0;
    while at < b.len() {
        let magic = le32(b, at).ok_or("LZ4 data cut short")?;
        if magic & SKIP_MASK == SKIP {
            let n = le32(b, at + 4).ok_or("skippable frame cut short")? as usize;
            at = at
                .checked_add(8 + n)
                .filter(|&e| e <= b.len())
                .ok_or("skippable frame runs past the end")?;
            continue;
        }
        if magic != FRAME {
            if infos.is_empty() {
                return Err("not an LZ4 frame".into());
            }
            break;
        }
        let (end, info) = frame(b, at, &mut out, max)?;
        infos.push(info);
        at = end;
        if infos.len() > 1 << 16 {
            return Err("too many LZ4 frames".into());
        }
    }
    Ok((out, infos))
}

/// The legacy format: the magic, then blocks of at most 8 MiB, each after
/// its compressed size, to the end of the data (or a size that can't be,
/// such as the length a Linux kernel appends).
pub fn decompress_legacy(b: &[u8], max: usize) -> Result<Vec<u8>> {
    if !is_legacy(b) {
        return Err("not a legacy LZ4 stream".into());
    }
    let mut out = Vec::new();
    let mut at = 4;
    while let Some(n) = le32(b, at) {
        if n == LEGACY {
            at += 4;
            continue;
        }
        let n = n as usize;
        let Some(data) = b.get(at + 4..at + 4 + n) else {
            break;
        };
        if n == 0 {
            break;
        }
        let mut one = Vec::new();
        block_into(data, &mut one, (8 << 20).min(max - out.len().min(max)))?;
        out.extend_from_slice(&one);
        at += 4 + n;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xxh32_matches_the_reference_values() {
        assert_eq!(xxh32(b"", 0), 0x02cc_5d05);
        assert_eq!(xxh32(b"a", 0), 0x550d_7456);
        assert_eq!(xxh32(b"abc", 0), 0x32d1_53ff);
        assert_eq!(
            xxh32(b"Nobody inspects the spammish repetition", 0),
            0xe229_3b2f
        );
    }

    #[test]
    fn blocks_with_overlapping_matches() {
        // "a", then a match of 9 one byte back: "aaaaaaaaaa".
        assert_eq!(
            block(&[0x15, b'a', 1, 0, 0x00], 100).unwrap(),
            b"aaaaaaaaaa"
        );
        assert!(block(&[0x15, b'a', 1, 0, 0x00], 5).is_err());
        assert!(block(&[0x15, b'a', 2, 0, 0x00], 100).is_err());
        assert!(block(&[0xf0], 100).is_err());
    }
}
