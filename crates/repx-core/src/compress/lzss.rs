//! LZSS as Apple packs kernelcaches, iBoot images and IM4P payloads with
//! it: Haruhiko Okumura's 1989 scheme, a 4 KiB ring buffer that starts
//! full of spaces, flag bytes read low bit first, and 12-bit positions with
//! 4-bit lengths.
//!
//! Ported from Ghidra 12.0.3's ghidra.file.formats.lzss (LzssCodec,
//! LzssCompressionHeader, LzssConstants; Apache-2.0, see
//! third_party/ghidra/NOTICE), the decoder only, with its output capped.

pub type Result<T> = std::result::Result<T, String>;

const N: usize = 4096;
const F: usize = 18;
const THRESHOLD: usize = 2;

/// Unpack until the input ends or `size` bytes are out (when given),
/// refusing more than `max`.
pub fn decompress(src: &[u8], size: Option<usize>, max: usize) -> Result<Vec<u8>> {
    let want = size.unwrap_or(usize::MAX);
    if size.is_some_and(|s| s > max) {
        return Err(format!("unpacks to more than {max} bytes"));
    }
    let mut ring = [b' '; N];
    let mut r = N - F;
    let mut out = Vec::with_capacity(size.unwrap_or(src.len() * 2).min(1 << 26));
    let mut flags = 0u32;
    let mut at = 0usize;
    let put = |out: &mut Vec<u8>, ring: &mut [u8; N], c: u8, r: &mut usize| -> Result<()> {
        if out.len() >= max {
            return Err(format!("unpacks to more than {max} bytes"));
        }
        out.push(c);
        ring[*r] = c;
        *r = (*r + 1) & (N - 1);
        Ok(())
    };
    while out.len() < want {
        flags >>= 1;
        if flags & 0x100 == 0 {
            let Some(&c) = src.get(at) else { break };
            at += 1;
            flags = u32::from(c) | 0xff00;
        }
        if flags & 1 != 0 {
            let Some(&c) = src.get(at) else { break };
            at += 1;
            put(&mut out, &mut ring, c, &mut r)?;
        } else {
            let (Some(&i), Some(&j)) = (src.get(at), src.get(at + 1)) else {
                break;
            };
            at += 2;
            let pos = usize::from(i) | (usize::from(j) & 0xf0) << 4;
            let len = (usize::from(j) & 0x0f) + THRESHOLD;
            for k in 0..=len {
                if out.len() >= want {
                    break;
                }
                let c = ring[(pos + k) & (N - 1)];
                put(&mut out, &mut ring, c, &mut r)?;
            }
        }
    }
    if let Some(s) = size {
        if out.len() != s {
            return Err(format!("LZSS data unpacks to {} bytes, not {s}", out.len()));
        }
    }
    Ok(out)
}

/// The `comp`/`lzss` header Apple puts before a packed kernelcache: an
/// Adler-32 of the unpacked bytes, both sizes, then padding to 0x180.
pub struct Header {
    pub checksum: u32,
    pub size: u32,
    pub packed: u32,
}

pub const HEADER: usize = 0x180;

pub fn is_complzss(b: &[u8]) -> bool {
    b.starts_with(b"complzss")
}

pub fn header(b: &[u8]) -> Result<Header> {
    let w = |o: usize| -> Result<u32> {
        Ok(u32::from_be_bytes(
            b.get(o..o + 4)
                .ok_or("LZSS header cut short")?
                .try_into()
                .map_err(|_| "short")?,
        ))
    };
    if !is_complzss(b) {
        return Err("not a comp/lzss header".into());
    }
    Ok(Header {
        checksum: w(8)?,
        size: w(12)?,
        packed: w(16)?,
    })
}

/// A `complzss` file's contents, its Adler-32 checked.
pub fn decompress_comp(b: &[u8], max: usize) -> Result<Vec<u8>> {
    let h = header(b)?;
    let end = HEADER.saturating_add(h.packed as usize).min(b.len());
    let data = b.get(HEADER..end).ok_or("LZSS data cut short")?;
    let out = decompress(data, Some(h.size as usize), max)?;
    if crate::structure::png::adler32(&out) != h.checksum {
        return Err("the unpacked data's Adler-32 doesn't match the header's".into());
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn literals_and_ring_references() {
        // Eight literals, then a reference into the spaces the ring starts with.
        let b = [
            0xff, b'a', b'b', b'c', b'd', b'e', b'f', b'g', b'h', 0x00, 0x00, 0xf0,
        ];
        let out = decompress(&b, None, 100).unwrap();
        assert_eq!(&out[..8], b"abcdefgh");
        assert_eq!(&out[8..], b"   ");
        assert!(decompress(&b, Some(9), 8).is_err());
        assert!(decompress(&b, Some(20), 100).is_err());
    }
}
