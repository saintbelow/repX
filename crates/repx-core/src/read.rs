//! Bounded, endianness-aware primitive reads over a raw byte slice.
//!
//! Every accessor returns `Option` and never panics or reads out of range, so
//! the structural parsers can walk untrusted input safely. Offsets are `usize`;
//! callers that start from on-disk `u32`/`u64` fields convert with the checked
//! helpers here so a malicious giant offset becomes `None`, not a panic.

use crate::arch::Endianness;

/// Read one byte at `off`.
#[inline]
pub fn u8_at(b: &[u8], off: usize) -> Option<u8> {
    b.get(off).copied()
}

/// Read a `u16` at `off` in the given endianness.
#[inline]
pub fn u16_at(b: &[u8], off: usize, end: Endianness) -> Option<u16> {
    let s = b.get(off..off.checked_add(2)?)?;
    let a = [s[0], s[1]];
    Some(match end {
        Endianness::Big => u16::from_be_bytes(a),
        _ => u16::from_le_bytes(a),
    })
}

/// Read a `u32` at `off` in the given endianness.
#[inline]
pub fn u32_at(b: &[u8], off: usize, end: Endianness) -> Option<u32> {
    let s = b.get(off..off.checked_add(4)?)?;
    let a = [s[0], s[1], s[2], s[3]];
    Some(match end {
        Endianness::Big => u32::from_be_bytes(a),
        _ => u32::from_le_bytes(a),
    })
}

/// Read a `u64` at `off` in the given endianness.
#[inline]
pub fn u64_at(b: &[u8], off: usize, end: Endianness) -> Option<u64> {
    let s = b.get(off..off.checked_add(8)?)?;
    let a = [s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]];
    Some(match end {
        Endianness::Big => u64::from_be_bytes(a),
        _ => u64::from_le_bytes(a),
    })
}

/// Convert an on-disk offset/size field to `usize`, rejecting values that would
/// not fit the host `usize` (keeps 64-bit fields from wrapping on 32-bit hosts).
#[inline]
pub fn to_usize(v: u64) -> Option<usize> {
    usize::try_from(v).ok()
}

/// Read a NUL-terminated string starting at `off`, decoded lossily as UTF-8.
///
/// Stops at the first NUL or the end of the buffer. Returns `None` only if
/// `off` is past the end. Used for ELF string tables and Mach-O names.
pub fn cstr_at(b: &[u8], off: usize) -> Option<String> {
    let rest = b.get(off..)?;
    let end = rest.iter().position(|&c| c == 0).unwrap_or(rest.len());
    Some(String::from_utf8_lossy(&rest[..end]).into_owned())
}

/// Read a fixed-width, NUL-padded name field (e.g. Mach-O 16-byte segment/
/// section names), trimming trailing NULs. Returns `None` if out of range.
pub fn fixed_name(b: &[u8], off: usize, width: usize) -> Option<String> {
    let s = b.get(off..off.checked_add(width)?)?;
    let end = s.iter().position(|&c| c == 0).unwrap_or(s.len());
    Some(String::from_utf8_lossy(&s[..end]).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::arch::Endianness::{Big, Little};

    #[test]
    fn endian_reads() {
        let b = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];
        assert_eq!(u16_at(&b, 0, Little), Some(0x0201));
        assert_eq!(u16_at(&b, 0, Big), Some(0x0102));
        assert_eq!(u32_at(&b, 0, Little), Some(0x04030201));
        assert_eq!(u32_at(&b, 0, Big), Some(0x01020304));
        assert_eq!(u64_at(&b, 0, Little), Some(0x0807060504030201));
        assert_eq!(u64_at(&b, 0, Big), Some(0x0102030405060708));
    }

    #[test]
    fn out_of_range_is_none() {
        let b = [0u8; 3];
        assert_eq!(u32_at(&b, 0, Little), None);
        assert_eq!(u64_at(&b, 0, Little), None);
        assert_eq!(u16_at(&b, 2, Little), None);
        // No panic on absurd offset near usize::MAX.
        assert_eq!(u16_at(&b, usize::MAX, Little), None);
    }

    #[test]
    fn strings() {
        let b = b"hello\0world\0";
        assert_eq!(cstr_at(b, 0).as_deref(), Some("hello"));
        assert_eq!(cstr_at(b, 6).as_deref(), Some("world"));
        assert_eq!(cstr_at(b, 99), None);
        // Unterminated tail reads to end of buffer.
        assert_eq!(cstr_at(b"abc", 0).as_deref(), Some("abc"));
    }

    #[test]
    fn fixed_names() {
        assert_eq!(
            fixed_name(b"__TEXT\0\0\0\0", 0, 10).as_deref(),
            Some("__TEXT")
        );
        assert_eq!(fixed_name(b"abc", 0, 8), None);
    }
}
