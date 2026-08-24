//! Byte-level statistics used for triage: Shannon entropy and a magic dump.
//!
//! High entropy (near 8.0 bits/byte) is a classic signal for packed, encrypted,
//! or compressed regions — a cheap first hint before disassembly.

/// Shannon entropy of `data` in bits per byte, in `[0.0, 8.0]`.
///
/// Returns `0.0` for empty input.
pub fn shannon(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let len = data.len() as f64;
    let mut h = 0.0f64;
    for &c in counts.iter() {
        if c == 0 {
            continue;
        }
        let p = c as f64 / len;
        h -= p * p.log2();
    }
    h
}

/// A coarse human label for an entropy value.
pub fn entropy_label(h: f64) -> &'static str {
    match h {
        x if x >= 7.5 => "very high (packed/encrypted/compressed?)",
        x if x >= 6.5 => "high",
        x if x >= 4.5 => "moderate (typical code/data)",
        x if x > 0.0 => "low (text/tables/padding?)",
        _ => "none",
    }
}

/// Format the first `n` bytes of `data` as spaced hex, e.g. `7f 45 4c 46`.
pub fn magic_hex(data: &[u8], n: usize) -> String {
    let take = data.len().min(n);
    let mut s = String::with_capacity(take * 3);
    for (i, b) in data[..take].iter().enumerate() {
        if i > 0 {
            s.push(' ');
        }
        s.push_str(&format!("{b:02x}"));
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_is_zero() {
        assert_eq!(shannon(&[]), 0.0);
    }

    #[test]
    fn single_symbol_is_zero() {
        assert_eq!(shannon(&[0x41; 1000]), 0.0);
    }

    #[test]
    fn uniform_256_is_eight_bits() {
        let data: Vec<u8> = (0..=255u8).collect();
        let h = shannon(&data);
        assert!((h - 8.0).abs() < 1e-9, "entropy was {h}");
    }

    #[test]
    fn two_symbols_is_one_bit() {
        let mut data = vec![0u8; 500];
        data.extend(std::iter::repeat_n(1u8, 500));
        let h = shannon(&data);
        assert!((h - 1.0).abs() < 1e-9, "entropy was {h}");
    }

    #[test]
    fn magic_hex_formats() {
        assert_eq!(magic_hex(&[0x7f, 0x45, 0x4c, 0x46], 4), "7f 45 4c 46");
        assert_eq!(magic_hex(&[0xff], 8), "ff");
        assert_eq!(magic_hex(&[], 8), "");
    }
}
