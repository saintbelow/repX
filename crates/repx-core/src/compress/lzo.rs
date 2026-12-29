//! LZO1X, as squashfs and UBIFS store blocks with it, and the `.lzo` files
//! of the `lzop` tool, with their checksums.
//!
//! Ghidra 12.0.3 reads no LZO (its squashfs reader refuses LZO blocks);
//! repX's squashfs port needs it. This decoder is written for repX from the
//! public description of the LZO1X bitstream (instruction bytes, literal
//! runs and the three distance classes); the `.lzo` reader from lzop's file
//! layout. Output is capped by the caller.

pub type Result<T> = std::result::Result<T, String>;

struct Input<'a> {
    b: &'a [u8],
    at: usize,
}

impl Input<'_> {
    fn byte(&mut self) -> Result<usize> {
        let c = *self.b.get(self.at).ok_or("LZO data cut short")?;
        self.at += 1;
        Ok(c as usize)
    }

    fn le16(&mut self) -> Result<usize> {
        Ok(self.byte()? | self.byte()? << 8)
    }

    /// A length too long for its field: a run of zero bytes, each worth
    /// 255, then the byte that ends it, added to `base`.
    fn long(&mut self, base: usize) -> Result<usize> {
        let mut n = base;
        loop {
            match self.byte()? {
                0 => {
                    n = n.checked_add(255).ok_or("LZO length too long")?;
                    if n > 1 << 30 {
                        return Err("LZO length too long".into());
                    }
                }
                c => return Ok(n + c),
            }
        }
    }
}

fn literals(i: &mut Input, out: &mut Vec<u8>, n: usize, max: usize) -> Result<()> {
    let s =
        i.b.get(i.at..i.at.checked_add(n).ok_or("bad length")?)
            .ok_or("LZO literals run past the end")?;
    if out.len() + n > max {
        return Err(format!("unpacks to more than {max} bytes"));
    }
    out.extend_from_slice(s);
    i.at += n;
    Ok(())
}

fn copy(out: &mut Vec<u8>, dist: usize, n: usize, max: usize) -> Result<()> {
    if dist == 0 || dist > out.len() {
        return Err("LZO match refers before the start of the data".into());
    }
    if out.len() + n > max {
        return Err(format!("unpacks to more than {max} bytes"));
    }
    let from = out.len() - dist;
    for k in 0..n {
        out.push(out[from + k]);
    }
    Ok(())
}

/// Decompress one LZO1X block (any of LZO1X-1, -1(15) and -999 make it).
pub fn decompress(b: &[u8], max: usize) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut i = Input { b, at: 0 };
    // How many literals the last instruction copied: 0, 1 to 3, or 4 for
    // four or more. It decides what a small instruction byte means.
    let mut state = 0usize;
    if b.first().is_some_and(|&c| c > 17) {
        let n = i.byte()? - 17;
        literals(&mut i, &mut out, n, max)?;
        state = n.min(4);
    }
    loop {
        let t = i.byte()?;
        let (dist, len, after);
        match t {
            0..=15 if state == 0 => {
                // A run of four or more literals.
                let n = if t == 0 { i.long(15)? } else { t } + 3;
                literals(&mut i, &mut out, n, max)?;
                state = 4;
                continue;
            }
            0..=15 => {
                let h = i.byte()?;
                after = t & 3;
                if state == 4 {
                    (dist, len) = ((h << 2) + (t >> 2) + 2049, 3);
                } else {
                    (dist, len) = ((h << 2) + (t >> 2) + 1, 2);
                }
            }
            16..=31 => {
                let n = if t & 7 == 0 { i.long(7)? } else { t & 7 } + 2;
                let d = i.le16()?;
                let far = 16384 + ((t & 8) << 11) + (d >> 2);
                if far == 16384 {
                    // The end: an instruction that copies from nowhere.
                    if n != 3 {
                        return Err("LZO stream ends badly".into());
                    }
                    return Ok(out);
                }
                (dist, len, after) = (far, n, d & 3);
            }
            32..=63 => {
                let n = if t & 31 == 0 { i.long(31)? } else { t & 31 } + 2;
                let d = i.le16()?;
                (dist, len, after) = ((d >> 2) + 1, n, d & 3);
            }
            _ => {
                let h = i.byte()?;
                let n = if t >= 128 {
                    (t >> 5 & 3) + 5
                } else {
                    (t >> 5 & 1) + 3
                };
                (dist, len, after) = ((h << 3) + (t >> 2 & 7) + 1, n, t & 3);
            }
        }
        copy(&mut out, dist, len, max)?;
        literals(&mut i, &mut out, after, max)?;
        state = after;
    }
}

const MAGIC: [u8; 9] = [0x89, b'L', b'Z', b'O', 0, b'\r', b'\n', 0x1a, b'\n'];

pub fn is_lzop(b: &[u8]) -> bool {
    b.starts_with(&MAGIC)
}

fn be16(b: &[u8], o: usize) -> Result<u32> {
    Ok(u16::from_be_bytes(
        b.get(o..o + 2)
            .ok_or("lzop header cut short")?
            .try_into()
            .map_err(|_| "short")?,
    ) as u32)
}

fn be32(b: &[u8], o: usize) -> Result<u32> {
    Ok(u32::from_be_bytes(
        b.get(o..o + 4)
            .ok_or("lzop data cut short")?
            .try_into()
            .map_err(|_| "short")?,
    ))
}

/// An lzop file's header: the name it stores, its method, flags, and
/// where the blocks start.
#[derive(Clone, Debug)]
pub struct Lzop {
    pub name: String,
    pub method: u8,
    pub level: u8,
    pub flags: u32,
    pub mode: u32,
    pub mtime: u64,
    pub version: u32,
    pub data: usize,
}

const ADLER_D: u32 = 1;
const ADLER_C: u32 = 2;
const EXTRA: u32 = 0x40;
const CRC_D: u32 = 0x100;
const CRC_C: u32 = 0x200;
const FILTER: u32 = 0x800;
const HEADER_CRC: u32 = 0x1000;

pub fn header(b: &[u8]) -> Result<Lzop> {
    if !is_lzop(b) {
        return Err("not an lzop file".into());
    }
    let version = be16(b, 9)?;
    let mut at = 13;
    if version >= 0x940 {
        at += 2;
    }
    let method = *b.get(at).ok_or("lzop header cut short")?;
    at += 1;
    let mut level = 0;
    if version >= 0x940 {
        level = *b.get(at).ok_or("lzop header cut short")?;
        at += 1;
    }
    let flags = be32(b, at)?;
    at += 4;
    if flags & FILTER != 0 {
        at += 4;
    }
    let mode = be32(b, at)?;
    let mut mtime = u64::from(be32(b, at + 4)?);
    at += 8;
    if version >= 0x940 {
        mtime |= u64::from(be32(b, at)?) << 32;
        at += 4;
    }
    let n = *b.get(at).ok_or("lzop header cut short")? as usize;
    let name = b.get(at + 1..at + 1 + n).ok_or("lzop header cut short")?;
    let name = String::from_utf8_lossy(name).into_owned();
    at += 1 + n;
    let want = be32(b, at)?;
    let head = &b[9..at];
    let have = if flags & HEADER_CRC != 0 {
        crate::container::crc32(head)
    } else {
        crate::structure::png::adler32(head)
    };
    if want != have {
        return Err("the lzop header's checksum doesn't match".into());
    }
    at += 4;
    if flags & EXTRA != 0 {
        let n = be32(b, at)? as usize;
        at = at
            .checked_add(8 + n)
            .filter(|&e| e <= b.len())
            .ok_or("lzop extra field runs past the end")?;
    }
    if !(1..=3).contains(&method) {
        return Err(format!("lzop method {method} isn't LZO1X"));
    }
    Ok(Lzop {
        name,
        method,
        level,
        flags,
        mode,
        mtime,
        version,
        data: at,
    })
}

/// The file an lzop file holds, every checksum it carries checked.
pub fn decompress_lzop(b: &[u8], max: usize) -> Result<Vec<u8>> {
    let h = header(b)?;
    let mut at = h.data;
    let mut out = Vec::new();
    loop {
        let usize_ = be32(b, at)? as usize;
        at += 4;
        if usize_ == 0 {
            return Ok(out);
        }
        if usize_ > 64 << 20 {
            return Err("lzop block is larger than lzop writes".into());
        }
        let csize = be32(b, at)? as usize;
        at += 4;
        let mut d_sum = None;
        for f in [ADLER_D, CRC_D] {
            if h.flags & f != 0 {
                d_sum = Some((f, be32(b, at)?));
                at += 4;
            }
        }
        let mut c_sum = None;
        if csize < usize_ {
            for f in [ADLER_C, CRC_C] {
                if h.flags & f != 0 {
                    c_sum = Some((f, be32(b, at)?));
                    at += 4;
                }
            }
        }
        let data = b
            .get(at..at.checked_add(csize).ok_or("bad size")?)
            .ok_or("lzop block runs past the end")?;
        at += csize;
        let sum = |f: u32, d: &[u8]| {
            if f == ADLER_D || f == ADLER_C {
                crate::structure::png::adler32(d)
            } else {
                crate::container::crc32(d)
            }
        };
        if let Some((f, s)) = c_sum {
            if sum(f, data) != s {
                return Err("an lzop block's compressed checksum doesn't match".into());
            }
        }
        if out.len() + usize_ > max {
            return Err(format!("unpacks to more than {max} bytes"));
        }
        let block = if csize == usize_ {
            data.to_vec()
        } else {
            let x = decompress(data, usize_)?;
            if x.len() != usize_ {
                return Err("an lzop block unpacks to the wrong size".into());
            }
            x
        };
        if let Some((f, s)) = d_sum {
            if sum(f, &block) != s {
                return Err("an lzop block's checksum doesn't match".into());
            }
        }
        out.extend_from_slice(&block);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn literal_runs_matches_and_the_end_marker() {
        // 22 - 17 = 5 literals, then a match of 4 from 1 back, then the end.
        let b = [22, b'a', b'b', b'c', b'd', b'e', 0x60, 0x00, 0x11, 0, 0];
        assert_eq!(decompress(&b, 100).unwrap(), b"abcdeeeee");
        for cut in 0..b.len() {
            assert!(decompress(&b[..cut], 100).is_err(), "cut at {cut}");
        }
        assert!(decompress(&b, 6).is_err());
    }
}
