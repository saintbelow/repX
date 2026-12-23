//! CaRT, the Compressed and ARC4 Transport format malware is shared in:
//! a header with the ARC4 key, encrypted JSON metadata, the file zlib-packed
//! then ARC4-encrypted, and a footer whose metadata holds its hashes.
//!
//! Ported from Ghidra 12.0.3's ghidra.file.formats.cart (CartV1Header,
//! CartV1Footer, CartV1File, CartV1Decryptor, CartV1StreamDecompressor,
//! CartV1PayloadExtractor, CartV1Constants; Apache-2.0, see
//! third_party/ghidra/NOTICE). Files packed with the default key open, and
//! their MD5, SHA-1 and SHA-256 and length are checked; a file packed with a
//! private key (its header's key is zeros) is listed as encrypted, since
//! repX has no way to be given the key.

use crate::container::{Member, MAX_OUTPUT};
use crate::structure::{le16, le64, Node};
use crate::Json;

const HEADER: usize = 38;
const FOOTER: usize = 28;

pub fn is_cart(b: &[u8]) -> bool {
    b.starts_with(b"CART") && le16(b, 4) == Some(1) && b.len() >= HEADER + FOOTER
}

/// ARC4: a fresh keystream XORed over `d`.
fn arc4(key: &[u8], d: &[u8]) -> Vec<u8> {
    let mut s: [u8; 256] = core::array::from_fn(|i| i as u8);
    let mut j = 0u8;
    for i in 0..256 {
        j = j.wrapping_add(s[i]).wrapping_add(key[i % key.len()]);
        s.swap(i, j as usize);
    }
    let (mut i, mut j) = (0u8, 0u8);
    d.iter()
        .map(|&c| {
            i = i.wrapping_add(1);
            j = j.wrapping_add(s[i as usize]);
            s.swap(i as usize, j as usize);
            c ^ s[s[i as usize].wrapping_add(s[j as usize]) as usize]
        })
        .collect()
}

struct Cart<'a> {
    key: &'a [u8],
    header: Option<Json>,
    footer: Option<Json>,
    payload: (usize, usize),
}

fn open(b: &[u8]) -> Result<Cart<'_>, String> {
    if !is_cart(b) {
        return Err("not a CaRT file".into());
    }
    let key = &b[14..30];
    let hlen = usize::try_from(le64(b, 30).unwrap_or(0)).map_err(|_| "bad header")?;
    let f = b.len() - FOOTER;
    if &b[f..f + 4] != b"TRAC" {
        return Err("the CaRT footer is missing".into());
    }
    let fpos = usize::try_from(le64(b, f + 12).unwrap_or(0)).map_err(|_| "bad footer")?;
    let flen = usize::try_from(le64(b, f + 20).unwrap_or(0)).map_err(|_| "bad footer")?;
    let start = HEADER
        .checked_add(hlen)
        .filter(|&s| s <= f)
        .ok_or("the header metadata runs past the footer")?;
    let end = if flen > 0 { fpos } else { f };
    if end < start || end > f || fpos.checked_add(flen).map_or(true, |e| e > f) {
        return Err("the footer metadata is out of place".into());
    }
    let private = key.iter().all(|&c| c == 0);
    let json = |at: usize, n: usize| -> Option<Json> {
        if n == 0 || private {
            return None;
        }
        let text = arc4(key, b.get(at..at + n)?);
        Json::parse(std::str::from_utf8(&text).ok()?).ok()
    };
    Ok(Cart {
        key,
        header: json(HEADER, hlen),
        footer: if flen > 0 { json(fpos, flen) } else { None },
        payload: (start, end),
    })
}

pub fn members(b: &[u8]) -> Result<Vec<Member>, String> {
    let c = open(b)?;
    let name = c
        .header
        .as_ref()
        .and_then(|h| h.get("name"))
        .and_then(Json::as_str)
        .and_then(|n| n.rsplit(['/', '\\']).next())
        .filter(|n| super::safe_name(n.as_bytes()).is_some())
        .unwrap_or("data")
        .to_string();
    let size = c
        .footer
        .as_ref()
        .and_then(|f| f.get("length"))
        .and_then(|l| {
            l.as_u64()
                .or_else(|| l.as_str().and_then(|s| s.parse().ok()))
        });
    let mut m = super::handled(name, size.unwrap_or(0), 0);
    m.encrypted = c.key.iter().all(|&k| k == 0);
    Ok(vec![m])
}

pub fn extract(b: &[u8]) -> Result<Vec<u8>, String> {
    let c = open(b)?;
    let data = arc4(c.key, &b[c.payload.0..c.payload.1]);
    let out = super::zlib(&data, MAX_OUTPUT)?;
    if let Some(f) = &c.footer {
        for (k, have) in [
            ("md5", crate::hash::md5(&out)),
            ("sha1", crate::hash::sha1(&out)),
            ("sha256", crate::hash::sha256(&out)),
        ] {
            if let Some(want) = f.get(k).and_then(Json::as_str) {
                if !want.eq_ignore_ascii_case(&have) {
                    return Err(format!(
                        "the file is damaged: its {k} doesn't match the footer's"
                    ));
                }
            }
        }
    }
    Ok(out)
}

fn meta(name: &str, j: &Json) -> Node {
    let mut n = Node::new(name);
    if let Json::Object(fields) = j {
        for (k, v) in fields.iter().take(crate::structure::MAX_ITEMS) {
            let text = match v {
                Json::Str(s) => s.clone(),
                v => v.to_string(),
            };
            n.add(k.clone(), crate::structure::printable(&text));
        }
    }
    n
}

pub fn structure(b: &[u8]) -> Node {
    let mut root = Node::field("CaRT", "version 1");
    let key = &b[14..30];
    let default = [3u8, 1, 4, 1, 5, 9, 2, 6].repeat(2);
    root.add_at(
        "Key",
        if key == default.as_slice() {
            "the default key"
        } else if key.iter().all(|&k| k == 0) {
            "a private key, not in the file"
        } else {
            "a key of the file's own"
        },
        14,
        16,
    );
    match open(b) {
        Ok(c) => {
            if let Some(h) = &c.header {
                root.push(meta("Header metadata", h));
            }
            root.push(
                Node::field(
                    "Payload",
                    format!("{} bytes, zlib then ARC4", c.payload.1 - c.payload.0),
                )
                .at(c.payload.0, c.payload.1 - c.payload.0),
            );
            if let Some(f) = &c.footer {
                root.push(meta("Footer metadata", f));
            }
        }
        Err(e) => root.warn("CaRT", e),
    }
    root
}

#[cfg(test)]
mod tests {
    #[test]
    fn arc4_matches_the_published_vectors() {
        // From RFC 6229's predecessor test vectors ("Key", "Plaintext").
        assert_eq!(
            super::arc4(b"Key", b"Plaintext"),
            [0xbb, 0xf3, 0x16, 0xe8, 0xd9, 0x40, 0xaf, 0x0a, 0xd3]
        );
    }
}
