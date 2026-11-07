//! Printable-string extraction — the classic first move in triage.
//!
//! Finds runs of printable bytes of at least a minimum length, in both ASCII
//! and UTF-16LE (common in PE binaries and Windows resources). Each hit records
//! its file offset so it can be cross-referenced with sections later.

/// One recovered string with the file offset it starts at.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct FoundString {
    pub offset: usize,
    pub text: String,
    /// `"ascii"` or `"utf16le"`.
    pub encoding: &'static str,
}

#[inline]
fn is_printable(byte: u8) -> bool {
    // Space through '~', plus tab. Excludes other control bytes.
    byte == b'\t' || (0x20..=0x7e).contains(&byte)
}

/// Extract ASCII and UTF-16LE strings of length >= `min_len` (in characters).
///
/// `min_len` is clamped to at least 1. Results are returned in file order.
pub fn extract(data: &[u8], min_len: usize) -> Vec<FoundString> {
    let min_len = min_len.max(1);
    let mut out = Vec::new();
    extract_ascii(data, min_len, &mut out);
    extract_utf16le(data, min_len, &mut out);
    out.sort_by_key(|s| s.offset);
    out
}

fn extract_ascii(data: &[u8], min_len: usize, out: &mut Vec<FoundString>) {
    let mut start = 0usize;
    let mut run = 0usize;
    for (i, &byte) in data.iter().enumerate() {
        if is_printable(byte) {
            if run == 0 {
                start = i;
            }
            run += 1;
        } else {
            if run >= min_len {
                out.push(FoundString {
                    offset: start,
                    text: String::from_utf8_lossy(&data[start..i]).into_owned(),
                    encoding: "ascii",
                });
            }
            run = 0;
        }
    }
    if run >= min_len {
        out.push(FoundString {
            offset: start,
            text: String::from_utf8_lossy(&data[start..]).into_owned(),
            encoding: "ascii",
        });
    }
}

/// UTF-16LE: printable ASCII char followed by a 0x00 high byte, repeated.
fn extract_utf16le(data: &[u8], min_len: usize, out: &mut Vec<FoundString>) {
    let mut i = 0usize;
    while i + 1 < data.len() {
        if is_printable(data[i]) && data[i + 1] == 0 {
            let start = i;
            let mut s = String::new();
            while i + 1 < data.len() && is_printable(data[i]) && data[i + 1] == 0 {
                s.push(data[i] as char);
                i += 2;
            }
            if s.len() >= min_len {
                out.push(FoundString {
                    offset: start,
                    text: s,
                    encoding: "utf16le",
                });
            }
        } else {
            i += 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_ascii_runs_over_threshold() {
        let data = b"\x00\x01hello\x00ab\x00world!!\xff";
        let got = extract(data, 4);
        let texts: Vec<&str> = got
            .iter()
            .filter(|s| s.encoding == "ascii")
            .map(|s| s.text.as_str())
            .collect();
        assert!(texts.contains(&"hello"));
        assert!(texts.contains(&"world!!"));
        assert!(!texts.contains(&"ab")); // below min_len
    }

    #[test]
    fn records_offsets() {
        let data = b"\x00\x00\x00ABCD";
        let got = extract(data, 4);
        assert_eq!(got[0].offset, 3);
        assert_eq!(got[0].text, "ABCD");
    }

    #[test]
    fn finds_utf16le() {
        // "Hi" in UTF-16LE: 48 00 69 00 ...
        let data = b"\x48\x00\x69\x00\x50\x00\x43\x00\x00\x00";
        let got = extract(data, 3);
        assert!(got
            .iter()
            .any(|s| s.encoding == "utf16le" && s.text == "HiPC"));
    }

    #[test]
    fn empty_and_min_clamped() {
        assert!(extract(b"", 4).is_empty());
        // min_len 0 is clamped to 1, so single chars qualify but NULs don't.
        assert!(!extract(b"a\x00b", 0).is_empty());
    }
}
