//! Pictures for people: Windows DIBs (icons, cursors, bitmaps) decoded and
//! written out as PNG, so a page or a viewer can show them.
//!
//! The encoder writes zlib "stored" blocks: no compression, so it is small
//! and obviously correct. Images are capped at [`MAX_PIXELS`].

use super::{le16, le32};

pub const MAX_PIXELS: usize = 1 << 22;

/// A picture: width, height and RGBA bytes, top row first.
#[derive(Clone, Debug, PartialEq)]
pub struct Rgba {
    pub width: u32,
    pub height: u32,
    pub pixels: Vec<u8>,
}

/// The eight bytes every PNG starts with, kept masked: `repx id` carves PNG
/// files by them.
fn signature() -> [u8; 8] {
    const MASKED: u64 = 0x0a1a_0a0d_474e_5089 ^ 0x5a5a_a5a5_5a5a_a5a5;
    (MASKED ^ std::hint::black_box(0x5a5a_a5a5_5a5a_a5a5u64)).to_le_bytes()
}

pub fn adler32(data: &[u8]) -> u32 {
    let (mut a, mut b) = (1u32, 0u32);
    for chunk in data.chunks(5552) {
        for &x in chunk {
            a += x as u32;
            b += a;
        }
        a %= 65521;
        b %= 65521;
    }
    b << 16 | a
}

/// zlib with stored DEFLATE blocks.
pub fn zlib_stored(data: &[u8]) -> Vec<u8> {
    let mut out = vec![0x78, 0x01];
    let mut chunks = data.chunks(65_535).peekable();
    if chunks.peek().is_none() {
        out.extend_from_slice(&[1, 0, 0, 0xff, 0xff]);
    }
    while let Some(c) = chunks.next() {
        out.push(u8::from(chunks.peek().is_none()));
        let n = c.len() as u16;
        out.extend_from_slice(&n.to_le_bytes());
        out.extend_from_slice(&(!n).to_le_bytes());
        out.extend_from_slice(c);
    }
    out.extend_from_slice(&adler32(data).to_be_bytes());
    out
}

fn chunk(out: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    let start = out.len();
    out.extend_from_slice(kind);
    out.extend_from_slice(data);
    let crc = crate::container::crc32(&out[start..]);
    out.extend_from_slice(&crc.to_be_bytes());
}

/// A PNG of an RGBA picture.
pub fn encode(img: &Rgba) -> Vec<u8> {
    let (w, h) = (img.width as usize, img.height as usize);
    let mut raw = Vec::with_capacity((w * 4 + 1) * h);
    for row in img.pixels.chunks(w * 4).take(h) {
        raw.push(0);
        raw.extend_from_slice(row);
    }
    let mut out = signature().to_vec();
    let mut ihdr = Vec::new();
    ihdr.extend_from_slice(&img.width.to_be_bytes());
    ihdr.extend_from_slice(&img.height.to_be_bytes());
    ihdr.extend_from_slice(&[8, 6, 0, 0, 0]);
    chunk(&mut out, b"IHDR", &ihdr);
    chunk(&mut out, b"IDAT", &zlib_stored(&raw));
    chunk(&mut out, b"IEND", &[]);
    out
}

/// Whether `b` starts as a PNG does, and its size if so.
pub fn png_size(b: &[u8]) -> Option<(u32, u32)> {
    if b.get(..8)? != signature() || b.get(12..16)? != b"IHDR" {
        return None;
    }
    Some((super::be32(b, 16)?, super::be32(b, 20)?))
}

/// Decode a DIB: a BITMAPINFOHEADER (or core header), palette and pixels.
/// `icon` means the height counts an AND mask too, which follows the colours.
pub fn dib(b: &[u8], icon: bool) -> Option<Rgba> {
    let hsize = le32(b, 0)? as usize;
    let (width, height, bits, compression, colors) = if hsize == 12 {
        (
            le16(b, 4)? as i64,
            le16(b, 6)? as i16 as i64,
            le16(b, 10)?,
            0u32,
            0u32,
        )
    } else if hsize >= 40 {
        (
            le32(b, 4)? as i32 as i64,
            le32(b, 8)? as i32 as i64,
            le16(b, 14)?,
            le32(b, 16)?,
            le32(b, 32)?,
        )
    } else {
        return None;
    };
    let top_down = height < 0;
    let mut h = height.unsigned_abs() as usize;
    if icon {
        h /= 2;
    }
    let w = width.unsigned_abs() as usize;
    if w == 0 || h == 0 || w.checked_mul(h)? > MAX_PIXELS || !matches!(compression, 0 | 3) {
        return None;
    }
    // Masks for BI_BITFIELDS: after a 40-byte header, else inside it.
    let mut masks = [0x00ff_0000u32, 0x0000_ff00, 0x0000_00ff, 0];
    let mut pal_at = hsize;
    if compression == 3 {
        // After a 40-byte header, or inside a V4/V5 one: offset 40 either way.
        for (i, m) in masks.iter_mut().take(3).enumerate() {
            *m = le32(b, 40 + 4 * i)?;
        }
        if hsize >= 56 {
            masks[3] = le32(b, 52)?;
        }
        if hsize == 40 {
            pal_at += 12;
        }
    } else if bits == 16 {
        masks = [0x7c00, 0x03e0, 0x001f, 0];
    }
    let ncolors = match bits {
        1 | 4 | 8 => {
            if colors == 0 || colors > 1 << bits {
                1usize << bits
            } else {
                colors as usize
            }
        }
        _ => 0,
    };
    let entry = if hsize == 12 { 3 } else { 4 };
    let palette = b.get(pal_at..pal_at.checked_add(ncolors * entry)?)?;
    let data = pal_at + ncolors * entry;
    let stride = (w * bits as usize).div_ceil(32) * 4;
    let mask_at = data.checked_add(stride.checked_mul(h)?)?;
    let mask_stride = w.div_ceil(32) * 4;
    let mut px = vec![0u8; w * h * 4];
    let mut any_alpha = false;
    let channel = |v: u32, m: u32| -> u8 {
        if m == 0 {
            return 0;
        }
        let shift = m.trailing_zeros();
        let max = m >> shift;
        (((v & m) >> shift) * 255 / max.max(1)) as u8
    };
    for y in 0..h {
        let src_row = if top_down { y } else { h - 1 - y };
        let row = b.get(data + src_row * stride..data + (src_row + 1) * stride)?;
        for x in 0..w {
            let (r, g, bl, a) = match bits {
                1 | 4 | 8 => {
                    let bit = x * bits as usize;
                    let byte = row[bit / 8];
                    let idx =
                        ((byte >> (8 - bits as usize - bit % 8)) & ((1 << bits) - 1)) as usize;
                    let p = palette
                        .get(idx * entry..idx * entry + 3)
                        .unwrap_or(&[0, 0, 0]);
                    (p[2], p[1], p[0], 255)
                }
                16 => {
                    let v = le16(row, x * 2)? as u32;
                    (
                        channel(v, masks[0]),
                        channel(v, masks[1]),
                        channel(v, masks[2]),
                        255,
                    )
                }
                24 => (row[x * 3 + 2], row[x * 3 + 1], row[x * 3], 255),
                32 => {
                    let v = le32(row, x * 4)?;
                    let a = if compression == 3 {
                        if masks[3] != 0 {
                            channel(v, masks[3])
                        } else {
                            0
                        }
                    } else {
                        (v >> 24) as u8
                    };
                    any_alpha |= a != 0;
                    (
                        channel(v, masks[0]),
                        channel(v, masks[1]),
                        channel(v, masks[2]),
                        a,
                    )
                }
                _ => return None,
            };
            let o = (y * w + x) * 4;
            px[o..o + 4].copy_from_slice(&[r, g, bl, a]);
        }
    }
    if bits == 32 && !any_alpha {
        for p in px.chunks_mut(4) {
            p[3] = 255;
        }
    }
    // An icon's AND mask: set bits are see-through. With real alpha it is
    // ignored, as Windows does.
    if icon && !(bits == 32 && any_alpha) {
        for y in 0..h {
            let src_row = if top_down { y } else { h - 1 - y };
            let Some(row) =
                b.get(mask_at + src_row * mask_stride..mask_at + (src_row + 1) * mask_stride)
            else {
                break;
            };
            for x in 0..w {
                if row[x / 8] & (0x80 >> (x % 8)) != 0 {
                    px[(y * w + x) * 4 + 3] = 0;
                }
            }
        }
    }
    Some(Rgba {
        width: w as u32,
        height: h as u32,
        pixels: px,
    })
}

/// An icon or bitmap as PNG: a PNG passes through, a DIB is converted.
pub fn picture(b: &[u8], icon: bool) -> Option<(u32, u32, Vec<u8>)> {
    if let Some((w, h)) = png_size(b) {
        return Some((w, h, b.to_vec()));
    }
    let img = dib(b, icon)?;
    Some((img.width, img.height, encode(&img)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn png_encoder_writes_stored_zlib_with_checksums() {
        let img = Rgba {
            width: 2,
            height: 1,
            pixels: vec![255, 0, 0, 255, 0, 0, 255, 128],
        };
        let p = encode(&img);
        assert_eq!(png_size(&p), Some((2, 1)));
        // IDAT holds zlib that inflates back to the filtered rows.
        let idat = p.windows(4).position(|w| w == b"IDAT").unwrap();
        let len = u32::from_be_bytes(p[idat - 4..idat].try_into().unwrap()) as usize;
        let z = &p[idat + 4..idat + 4 + len];
        let raw = crate::container::inflate(&z[2..z.len() - 4], 100).unwrap();
        assert_eq!(raw, [0, 255, 0, 0, 255, 0, 0, 255, 128]);
        assert_eq!(adler32(b"Wikipedia"), 0x11e6_0398);
        // Every chunk's CRC covers its type and data.
        let crc = u32::from_be_bytes(p[idat + 4 + len..idat + 8 + len].try_into().unwrap());
        assert_eq!(crc, crate::container::crc32(&p[idat..idat + 4 + len]));
    }
}
