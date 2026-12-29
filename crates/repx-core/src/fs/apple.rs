//! Apple firmware containers: Image4 payloads (IM4P, alone or inside an
//! IMG4), img3 files with their tags, S5L8900 "8900" files (decrypted with
//! the 0x837 key when they are encrypted), and iBoot images (`iBootIm`),
//! whose LZSS-packed pixels become a PNG.
//!
//! Ported from Ghidra 12.0.3's ghidra.file.formats.ios.img4 (Img4FileSystem),
//! ghidra.file.formats.ios.img3 (Img3, Img3FileSystem, Img3Constants and the
//! tag classes), ghidra.file.formats.ios.apple8900 (Apple8900Header,
//! Apple8900FileSystem, Apple8900Decryptor, Apple8900Constants) and
//! ghidra.file.formats.ios.ibootim (iBootImHeader, iBootImFileSystem,
//! iBootImConstants) with ghidra.file.image.GImage for the pixel layouts;
//! Apache-2.0, see third_party/ghidra/NOTICE. Ghidra reads DER through
//! BouncyCastle and decrypts through javax.crypto; here they are repX's own
//! (structure::der, and AES-128 written from FIPS 197).

use crate::compress::lzss;
use crate::container::Member;
use crate::structure::der::{self, Tlv};
use crate::structure::{le16, le32, printable, Node};

// ---- Image4 ----

/// The IM4P sequence, inside an IMG4 or alone.
fn im4p(b: &[u8]) -> Option<Tlv<'_>> {
    let top = der::parse(b)?;
    if top.tag != 0x30 {
        return None;
    }
    let first = top.kid(0)?;
    if first.tag != 0x16 {
        return None;
    }
    match first.body {
        b"IM4P" => Some(top),
        b"IMG4" => top.kid(1).filter(|p| {
            p.tag == 0x30 && p.kid(0).is_some_and(|t| t.tag == 0x16 && t.body == b"IM4P")
        }),
        _ => None,
    }
}

pub fn is_img4(b: &[u8]) -> bool {
    b.first() == Some(&0x30) && im4p(b).is_some()
}

/// Where a TLV's body starts in the file.
fn body_at(t: &Tlv) -> usize {
    t.at + t.len - t.body.len()
}

pub fn img4_members(b: &[u8]) -> Result<Vec<Member>, String> {
    let p = im4p(b).ok_or("not an Image4 payload")?;
    let data = p
        .kids()
        .into_iter()
        .find(|k| k.tag == 0x04)
        .ok_or("the IM4P has no payload")?;
    Ok(vec![Member::plain(
        "im4p_data".into(),
        body_at(&data),
        data.body.len(),
    )])
}

pub fn img4_structure(b: &[u8]) -> Node {
    let Some(p) = im4p(b) else {
        return Node::problem("Image4", "no IM4P sequence");
    };
    let kids = p.kids();
    let s = |i: usize| {
        kids.get(i)
            .map(|k| printable(&k.string()))
            .unwrap_or_default()
    };
    let img4 = der::parse(b)
        .and_then(|t| t.kid(0))
        .is_some_and(|t| t.body == b"IMG4");
    let mut root = Node::field(
        "Image4",
        if img4 {
            "IMG4 with a payload"
        } else {
            "payload (IM4P)"
        },
    )
    .at(p.at, p.len);
    root.add("Type", s(1));
    root.add("Description", s(2));
    for (i, k) in kids.iter().enumerate().skip(3) {
        match (k.tag, i) {
            (0x04, 3) => {
                let what = if lzss::is_complzss(k.body) {
                    "LZSS (complzss)"
                } else if k.body.starts_with(b"bvx") {
                    "LZFSE"
                } else {
                    crate::structure::kind(k.body).unwrap_or("data")
                };
                root.push(
                    Node::field("Payload", format!("{} bytes, {what}", k.body.len()))
                        .at(body_at(k), k.body.len()),
                );
            }
            (0x04, _) => {
                root.push(
                    Node::field("Key bags", format!("{} bytes", k.body.len()))
                        .at(body_at(k), k.body.len()),
                );
            }
            (0x30, _) => {
                let ints: Vec<String> = k.kids().iter().map(|x| x.integer_hex()).collect();
                let v = if ints.len() == 2 && ints[0] == "01" {
                    format!(
                        "LZFSE, {} bytes unpacked",
                        u64::from_str_radix(&ints[1], 16).unwrap_or(0)
                    )
                } else {
                    format!("{} values", ints.len())
                };
                root.push(Node::field("Compression", v).at(k.at, k.len));
            }
            _ => root.push(Node::field(
                format!("Element {i}"),
                format!("tag 0x{:02x}, {} bytes", k.tag, k.body.len()),
            )),
        }
    }
    root
}

// ---- img3 ----

pub fn is_img3(b: &[u8]) -> bool {
    b.starts_with(b"3gmI")
}

/// A four-character code stored little-endian, as img3 stores them.
fn fourcc(v: u32) -> String {
    printable(&String::from_utf8_lossy(&v.to_be_bytes()))
}

/// Each tag: its code, where it starts, its total length and its data.
fn img3_tags(b: &[u8]) -> Vec<(String, usize, usize, usize, usize)> {
    let size = le32(b, 4).unwrap_or(0) as usize;
    let end = size.min(b.len());
    let mut out = Vec::new();
    let mut at = 20;
    while at + 12 <= end && out.len() < 4096 {
        let magic = le32(b, at).unwrap_or(0);
        let total = le32(b, at + 4).unwrap_or(0) as usize;
        let data = le32(b, at + 8).unwrap_or(0) as usize;
        if total < 12 {
            break;
        }
        out.push((fourcc(magic), at, total, at + 12, data));
        at = match at.checked_add(total) {
            Some(n) => n,
            None => break,
        };
    }
    out
}

pub fn img3_members(b: &[u8]) -> Vec<Member> {
    let tags: Vec<_> = img3_tags(b).into_iter().filter(|t| t.0 == "DATA").collect();
    let multi = tags.len() > 1;
    tags.iter()
        .enumerate()
        .map(|(i, t)| {
            let name = if multi {
                format!("DATA{i}")
            } else {
                "DATA".into()
            };
            Member::plain(name, t.3, t.4)
        })
        .collect()
}

pub fn img3_structure(b: &[u8]) -> Node {
    let g = |o| le32(b, o).unwrap_or(0);
    let mut root = Node::field("img3", fourcc(g(16))).at(0, g(4));
    root.add_at("Size", g(4).to_string(), 4, 4);
    root.add_at("Size without signature", g(8).to_string(), 8, 4);
    root.add_at("Signature check area", g(12).to_string(), 12, 4);
    root.add_at("Identifier", fourcc(g(16)), 16, 4);
    let mut tags = Node::new("Tags");
    for (name, at, total, data, n) in img3_tags(b) {
        let d = b.get(data..data.saturating_add(n)).unwrap_or(&[]);
        let value = match name.as_str() {
            "TYPE" => fourcc(le32(d, 0).unwrap_or(0)),
            "VERS" => {
                let n = le32(d, 0).unwrap_or(0) as usize;
                printable(&String::from_utf8_lossy(d.get(4..4 + n).unwrap_or(&[])))
            }
            "SEPO" | "BORD" | "CHIP" | "PROD" | "SDOM" | "ECID" => {
                format!("0x{:x}", le32(d, 0).unwrap_or(0))
            }
            "KBAG" => {
                let kind = match le32(d, 0).unwrap_or(0) {
                    1 => "production",
                    2 => "development",
                    _ => "unknown",
                };
                let bits = match le32(d, 4).unwrap_or(0) {
                    0x80 => 128,
                    0xc0 => 192,
                    0x100 => 256,
                    _ => 0,
                };
                format!("{kind} key, AES-{bits}: the DATA is encrypted")
            }
            _ => format!("{n} bytes"),
        };
        let mut t = Node::field(name, value).at(at, total);
        if data.saturating_add(n) > b.len() || n + 12 > total {
            t.warn("Data", "runs past the tag or the file");
        }
        tags.push(t);
    }
    root.push(tags);
    root
}

// ---- 8900 ----

pub fn is_8900(b: &[u8]) -> bool {
    b.starts_with(b"8900") && b.get(4..7) == Some(b"1.0")
}

const HEAD_8900: usize = 0x800;
/// The S5L8900's 0x837 key, as Ghidra's Apple8900Constants has it.
const KEY_837: [u8; 16] = [
    0x18, 0x84, 0x58, 0xa6, 0xd1, 0x50, 0x34, 0xdf, 0xe3, 0x86, 0xf2, 0x3b, 0x61, 0xd4, 0x37, 0x74,
];

pub fn apple8900_members(b: &[u8]) -> Vec<Member> {
    let size = le32(b, 12).unwrap_or(0) as usize;
    let mut m = Member::plain("DATA".into(), HEAD_8900, size);
    if b.get(7) == Some(&3) {
        m = super::handled("DATA".into(), size as u64, 0);
    }
    vec![m]
}

/// An encrypted 8900 file's data: AES-128-CBC, the 0x837 key, a zero IV.
pub fn apple8900_decrypt(b: &[u8]) -> Result<Vec<u8>, String> {
    let size = le32(b, 12).unwrap_or(0) as usize;
    let padded = size.div_ceil(16) * 16;
    let d = b
        .get(HEAD_8900..HEAD_8900.checked_add(padded).ok_or("bad size")?)
        .ok_or("the 8900 data runs past the end of the file")?;
    let mut out = aes128_cbc_decrypt(&KEY_837, &[0; 16], d);
    out.truncate(size);
    Ok(out)
}

pub fn apple8900_structure(b: &[u8]) -> Node {
    let g = |o| le32(b, o).unwrap_or(0);
    let format = b.get(7).copied().unwrap_or(0);
    let mut root = Node::field(
        "Apple 8900",
        match format {
            3 => "encrypted with the 0x837 key",
            4 => "plain",
            _ => "unknown format",
        },
    )
    .at(0, HEAD_8900);
    root.add_at(
        "Version",
        printable(&String::from_utf8_lossy(&b[4..7])),
        4,
        3,
    );
    root.add_at("Format", format.to_string(), 7, 1);
    root.add_at("Data size", g(12).to_string(), 12, 4);
    root.add_at("Footer signature at", format!("0x{:x}", g(16)), 16, 4);
    root.add_at("Footer certificate at", format!("0x{:x}", g(20)), 20, 4);
    root.add_at("Footer certificate size", g(24).to_string(), 24, 4);
    root
}

// ---- iBoot images ----

pub fn is_ibootim(b: &[u8]) -> bool {
    b.starts_with(b"iBootIm\0")
}

const HEAD_IBOOTIM: usize = 0x40;

struct IBootIm {
    compression: u32,
    format: u32,
    width: usize,
    height: usize,
}

fn ibootim_header(b: &[u8]) -> Result<IBootIm, String> {
    if !is_ibootim(b) || b.len() < HEAD_IBOOTIM {
        return Err("not an iBoot image".into());
    }
    Ok(IBootIm {
        compression: le32(b, 12).unwrap_or(0),
        format: le32(b, 16).unwrap_or(0),
        width: usize::from(le16(b, 20).unwrap_or(0)),
        height: usize::from(le16(b, 22).unwrap_or(0)),
    })
}

const ARGB: u32 = 0x6172_6762;
const GREY: u32 = 0x6772_6579;

/// The picture as RGBA: ARGB images store blue, green, red, alpha; grey
/// ones an inverted alpha, then grey (GImage's layouts).
fn ibootim_pixels(b: &[u8]) -> Result<crate::structure::png::Rgba, String> {
    let h = ibootim_header(b)?;
    if h.compression != 0x6c7a_7373 && h.compression != 0x7373_7a6c {
        return Err("only LZSS-packed iBoot images are read".into());
    }
    let per = match h.format {
        ARGB => 4,
        GREY => 2,
        _ => return Err("an iBoot image format repX doesn't know".into()),
    };
    let n = h.width * h.height;
    if n == 0 || n > crate::structure::png::MAX_PIXELS {
        return Err("an iBoot image with an impossible size".into());
    }
    let raw = lzss::decompress(&b[HEAD_IBOOTIM..], None, n * per)?;
    let mut px = Vec::with_capacity(n * 4);
    for i in 0..n {
        let p = |k: usize| raw.get(i * per + k).copied().unwrap_or(0);
        if per == 4 {
            px.extend_from_slice(&[p(2), p(1), p(0), p(3)]);
        } else {
            px.extend_from_slice(&[p(1), p(1), p(1), !p(0)]);
        }
    }
    Ok(crate::structure::png::Rgba {
        width: h.width as u32,
        height: h.height as u32,
        pixels: px,
    })
}

pub fn ibootim_members(b: &[u8]) -> Result<Vec<Member>, String> {
    let h = ibootim_header(b)?;
    let name = format!("{}_image.png", fourcc(h.format));
    let png = crate::structure::png::encode(&ibootim_pixels(b)?);
    Ok(vec![super::handled(name, png.len() as u64, 0)])
}

pub fn ibootim_extract(b: &[u8]) -> Result<Vec<u8>, String> {
    Ok(crate::structure::png::encode(&ibootim_pixels(b)?))
}

pub fn ibootim_structure(b: &[u8]) -> Node {
    let h = match ibootim_header(b) {
        Ok(h) => h,
        Err(e) => return Node::problem("iBoot image", e),
    };
    let mut root =
        Node::field("iBoot image", format!("{} × {}", h.width, h.height)).at(0, HEAD_IBOOTIM);
    root.add_at(
        "Compression",
        printable(&String::from_utf8_lossy(&b[12..16])),
        12,
        4,
    );
    root.add_at("Format", fourcc(h.format), 16, 4);
    root.add_at("Width", h.width.to_string(), 20, 2);
    root.add_at("Height", h.height.to_string(), 22, 2);
    match ibootim_pixels(b) {
        Ok(p) => {
            let mut n = Node::field("Picture", format!("{} × {} pixels", p.width, p.height));
            n.png = Some(crate::structure::png::encode(&p));
            root.push(n);
        }
        Err(e) => root.warn("Picture", e),
    }
    root
}

// ---- AES-128, decryption only (FIPS 197) ----

fn sbox() -> ([u8; 256], [u8; 256]) {
    let (mut s, mut inv) = ([0u8; 256], [0u8; 256]);
    let (mut p, mut q) = (1u8, 1u8);
    loop {
        // p runs through the multiplicative group by 3, q by its inverse.
        p = p ^ (p << 1) ^ if p & 0x80 != 0 { 0x1b } else { 0 };
        q ^= q << 1;
        q ^= q << 2;
        q ^= q << 4;
        if q & 0x80 != 0 {
            q ^= 0x09;
        }
        let x =
            q ^ q.rotate_left(1) ^ q.rotate_left(2) ^ q.rotate_left(3) ^ q.rotate_left(4) ^ 0x63;
        s[p as usize] = x;
        inv[x as usize] = p;
        if p == 1 {
            break;
        }
    }
    s[0] = 0x63;
    inv[0x63] = 0;
    (s, inv)
}

fn xtime(x: u8) -> u8 {
    x << 1 ^ if x & 0x80 != 0 { 0x1b } else { 0 }
}

fn mul(mut a: u8, mut b: u8) -> u8 {
    let mut r = 0;
    while b != 0 {
        if b & 1 != 0 {
            r ^= a;
        }
        a = xtime(a);
        b >>= 1;
    }
    r
}

fn expand(key: &[u8; 16], s: &[u8; 256]) -> [[u8; 16]; 11] {
    let mut w = [[0u8; 4]; 44];
    for i in 0..4 {
        w[i].copy_from_slice(&key[4 * i..4 * i + 4]);
    }
    let mut rcon = 1u8;
    for i in 4..44 {
        let mut t = w[i - 1];
        if i % 4 == 0 {
            t = [
                s[t[1] as usize] ^ rcon,
                s[t[2] as usize],
                s[t[3] as usize],
                s[t[0] as usize],
            ];
            rcon = xtime(rcon);
        }
        for k in 0..4 {
            w[i][k] = w[i - 4][k] ^ t[k];
        }
    }
    let mut out = [[0u8; 16]; 11];
    for (r, o) in out.iter_mut().enumerate() {
        for c in 0..4 {
            o[4 * c..4 * c + 4].copy_from_slice(&w[4 * r + c]);
        }
    }
    out
}

fn decrypt_block(rk: &[[u8; 16]; 11], inv: &[u8; 256], b: &mut [u8; 16]) {
    let add = |b: &mut [u8; 16], k: &[u8; 16]| b.iter_mut().zip(k).for_each(|(x, y)| *x ^= y);
    add(b, &rk[10]);
    for round in (0..10).rev() {
        // Inverse shift rows, then inverse substitution.
        let t = *b;
        for c in 0..4 {
            for r in 0..4 {
                b[4 * ((c + r) % 4) + r] = t[4 * c + r];
            }
        }
        b.iter_mut().for_each(|x| *x = inv[*x as usize]);
        add(b, &rk[round]);
        if round > 0 {
            for c in 0..4 {
                let col = [b[4 * c], b[4 * c + 1], b[4 * c + 2], b[4 * c + 3]];
                for r in 0..4 {
                    b[4 * c + r] = mul(col[r], 14)
                        ^ mul(col[(r + 1) % 4], 11)
                        ^ mul(col[(r + 2) % 4], 13)
                        ^ mul(col[(r + 3) % 4], 9);
                }
            }
        }
    }
}

/// AES-128 in CBC mode, decrypting whole 16-byte blocks; a partial last
/// block is left out.
pub fn aes128_cbc_decrypt(key: &[u8; 16], iv: &[u8; 16], data: &[u8]) -> Vec<u8> {
    let (s, inv) = sbox();
    let rk = expand(key, &s);
    let mut prev = *iv;
    let mut out = Vec::with_capacity(data.len());
    for c in data.chunks_exact(16) {
        let mut b: [u8; 16] = c.try_into().unwrap_or([0; 16]);
        decrypt_block(&rk, &inv, &mut b);
        for (x, p) in b.iter_mut().zip(&prev) {
            *x ^= p;
        }
        out.extend_from_slice(&b);
        prev.copy_from_slice(c);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aes128_matches_fips_197() {
        // FIPS 197, appendix C.1.
        let key: [u8; 16] = core::array::from_fn(|i| i as u8);
        let ct = [
            0x69, 0xc4, 0xe0, 0xd8, 0x6a, 0x7b, 0x04, 0x30, 0xd8, 0xcd, 0xb7, 0x80, 0x70, 0xb4,
            0xc5, 0x5a,
        ];
        let pt: Vec<u8> = (0..16).map(|i| (i * 0x11) as u8).collect();
        assert_eq!(aes128_cbc_decrypt(&key, &[0; 16], &ct), pt);
        let (s, _) = sbox();
        assert_eq!((s[0], s[1], s[0x53]), (0x63, 0x7c, 0xed));
    }
}
