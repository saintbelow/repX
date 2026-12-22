//! Searching a program's bytes: patterns with wildcards, text and numbers.
//!
//! Only bytes the file stores are searched; zero-filled memory such as `.bss`
//! has nothing to find.

use crate::image::Image;

/// A byte pattern: `48 8b ?? 05`, `488b??05`, or `4? 8b` with a nibble left
/// open.
#[derive(Clone, Debug, PartialEq)]
pub struct Pattern {
    /// `(value, mask)` per byte: a byte `b` matches when `b & mask == value`.
    bytes: Vec<(u8, u8)>,
}

impl Pattern {
    pub fn parse(s: &str) -> Result<Pattern, String> {
        let digits: Vec<char> = s.chars().filter(|c| !c.is_whitespace()).collect();
        if digits.is_empty() {
            return Err("the pattern is empty".into());
        }
        if digits.len() % 2 != 0 {
            return Err("each byte needs two hex digits, or ?? for any".into());
        }
        let nibble = |c: char| -> Result<(u8, u8), String> {
            match c {
                '?' => Ok((0, 0)),
                c => c
                    .to_digit(16)
                    .map(|d| (d as u8, 0xf))
                    .ok_or_else(|| format!("{c:?} isn't a hex digit or ?")),
            }
        };
        let mut bytes = Vec::with_capacity(digits.len() / 2);
        for pair in digits.chunks(2) {
            let (hi, hm) = nibble(pair[0])?;
            let (lo, lm) = nibble(pair[1])?;
            bytes.push((hi << 4 | lo, hm << 4 | lm));
        }
        if bytes.iter().all(|b| b.1 == 0) {
            return Err("the pattern matches anything".into());
        }
        Ok(Pattern { bytes })
    }

    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// Whether the pattern matches at the start of `data`.
    pub fn at(&self, data: &[u8]) -> bool {
        data.len() >= self.bytes.len() && self.bytes.iter().zip(data).all(|((v, m), b)| b & m == *v)
    }

    /// Every match in `data`, as offsets.
    pub fn find(&self, data: &[u8], limit: usize) -> Vec<usize> {
        let mut out = Vec::new();
        if self.bytes.len() > data.len() {
            return out;
        }
        // Scan for the first fully known byte, then check the rest.
        let anchor = self.bytes.iter().position(|b| b.1 == 0xff);
        let last = data.len() - self.bytes.len();
        let mut i = 0;
        while i <= last && out.len() < limit {
            if let Some(k) = anchor {
                let want = self.bytes[k].0;
                match data[i + k..=last + k].iter().position(|&b| b == want) {
                    Some(p) => i += p,
                    None => break,
                }
            }
            if self.at(&data[i..]) {
                out.push(i);
            }
            i += 1;
        }
        out
    }
}

/// Where a pattern occurs in the stored bytes of a program, by address.
pub fn bytes(image: &Image, p: &Pattern, limit: usize) -> Vec<u64> {
    let mut out = Vec::new();
    for g in &image.regions {
        let data = image.data.get(g.off..g.off + g.len).unwrap_or(&[]);
        for off in p.find(data, limit - out.len()) {
            out.push(g.va + off as u64);
        }
        if out.len() >= limit {
            break;
        }
    }
    out
}

/// Text in ASCII or UTF-16LE, ignoring case if asked: `(address, wide)`.
pub fn text(image: &Image, needle: &str, ignore_case: bool, limit: usize) -> Vec<(u64, bool)> {
    if needle.is_empty() {
        return vec![];
    }
    let fold = |b: u8| {
        if ignore_case {
            b.to_ascii_lowercase()
        } else {
            b
        }
    };
    let narrow: Vec<u8> = needle.bytes().map(fold).collect();
    let wide: Vec<u16> = needle.encode_utf16().collect();
    let mut out = Vec::new();
    for g in &image.regions {
        let data = image.data.get(g.off..g.off + g.len).unwrap_or(&[]);
        if data.len() >= narrow.len() {
            for i in 0..=data.len() - narrow.len() {
                if out.len() >= limit {
                    return out;
                }
                if data[i..i + narrow.len()]
                    .iter()
                    .zip(&narrow)
                    .all(|(a, b)| fold(*a) == *b)
                {
                    out.push((g.va + i as u64, false));
                }
            }
        }
        let span = wide.len() * 2;
        if data.len() >= span && wide.len() > 1 {
            for i in 0..=data.len() - span {
                if out.len() >= limit {
                    return out;
                }
                let hit = wide.iter().enumerate().all(|(k, &w)| {
                    let c = u16::from_le_bytes([data[i + 2 * k], data[i + 2 * k + 1]]);
                    if ignore_case && c < 0x80 && w < 0x80 {
                        fold(c as u8) == fold(w as u8)
                    } else {
                        c == w
                    }
                });
                if hit {
                    out.push((g.va + i as u64, true));
                }
            }
        }
    }
    out
}

/// A number stored as 2, 4 or 8 little-endian bytes: `(address, width)`.
/// Widths that can't hold it are skipped.
pub fn value(image: &Image, v: u64, limit: usize) -> Vec<(u64, u8)> {
    let mut out = Vec::new();
    for width in [8u8, 4, 2] {
        if width < 8 && v >> (width as u32 * 8) != 0 {
            continue;
        }
        let bytes = v.to_le_bytes();
        let p = Pattern {
            bytes: bytes[..width as usize].iter().map(|&b| (b, 0xff)).collect(),
        };
        for a in self::bytes(image, &p, limit.saturating_sub(out.len())) {
            if !out.iter().any(|&(x, _)| x == a) {
                out.push((a, width));
            }
        }
    }
    out.sort_unstable();
    out.truncate(limit);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn patterns() {
        let p = Pattern::parse("48 8b ?? 05").unwrap();
        let data = [0x90, 0x48, 0x8b, 0x77, 0x05, 0x48, 0x8b, 0x00, 0x05, 0x48];
        assert_eq!(p.find(&data, 10), [1, 5]);
        assert_eq!(p.find(&data, 1), [1]);
        let n = Pattern::parse("4?8B").unwrap();
        assert_eq!(n.find(&[0x41, 0x8b, 0x48, 0x8b, 0x58, 0x8b], 10), [0, 2]);
        assert_eq!(
            Pattern::parse("?? 8b")
                .unwrap()
                .find(&[1, 0x8b, 2, 0x8b], 10),
            [0, 2]
        );
        for bad in ["", "4", "zz", "?? ??", "48 8"] {
            assert!(Pattern::parse(bad).is_err(), "{bad}");
        }
        assert!(Pattern::parse("ff").unwrap().find(&[], 5).is_empty());
    }

    #[test]
    fn text_values_and_regions() {
        let mut data = b"xxHello world\0".to_vec();
        data.extend("WIDE".encode_utf16().flat_map(u16::to_le_bytes));
        data.extend(0x1234_5678u32.to_le_bytes());
        let im = Image::raw(&data, crate::Arch::X86_64, 0x1000);
        assert_eq!(text(&im, "hello", true, 10), [(0x1002, false)]);
        assert!(text(&im, "hello", false, 10).is_empty());
        assert_eq!(text(&im, "wide", true, 10), [(0x100e, true)]);
        assert_eq!(value(&im, 0x1234_5678, 10), [(0x1016, 4)]);
        let p = Pattern::parse("57 ?? 49").unwrap();
        assert_eq!(bytes(&im, &p, 10), [0x100e]);
    }
}
