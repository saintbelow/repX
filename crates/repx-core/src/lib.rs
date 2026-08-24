//! repX core analysis library.
//!
//! Modules:
//! - [`arch`]   — architecture / endianness / word-size vocabulary.
//! - [`format`] — container & architecture detection from magic numbers.
//! - [`entropy`]— Shannon entropy and byte statistics for triage.
//! - [`ir`]     — the control-flow graph scaffold (`Cfg`, `to_dot`).
//!
//! The [`triage`] convenience function ties format detection, entropy, and the
//! asm-backed content hash together into a single report used by the CLI.

pub mod arch;
pub mod entropy;
pub mod format;
pub mod ir;

pub use arch::{Arch, Endianness, WordSize};
pub use format::{detect, Detection, Format, ZipKind};

/// A one-shot triage report over a byte buffer.
#[derive(Clone, Debug)]
pub struct Triage {
    pub size: usize,
    pub detection: Detection,
    pub entropy: f64,
    pub entropy_label: &'static str,
    pub magic: String,
    /// Content fingerprint from the repx-asm FNV-1a-64 primitive.
    pub content_hash: u64,
    /// Which hash backend produced `content_hash` (asm vs reference).
    pub hash_backend: &'static str,
}

/// Run full first-pass triage on a byte buffer.
pub fn triage(bytes: &[u8]) -> Triage {
    Triage {
        size: bytes.len(),
        detection: format::detect(bytes),
        entropy: entropy::shannon(bytes),
        entropy_label: entropy::entropy_label(entropy::shannon(bytes)),
        magic: entropy::magic_hex(bytes, 16),
        content_hash: repx_asm::fnv1a64(bytes),
        hash_backend: repx_asm::active_backend(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn triage_elf_stub() {
        let mut b = vec![0u8; 64];
        b[..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
        b[4] = 2;
        b[5] = 1;
        b[0x12] = 0xb7;
        let t = triage(&b);
        assert_eq!(t.detection.format, Format::Elf);
        assert_eq!(t.detection.arch, Arch::AArch64);
        assert_eq!(t.size, 64);
        assert!(t.magic.starts_with("7f 45 4c 46"));
        // asm hash must agree with the portable reference.
        assert_eq!(t.content_hash, repx_asm::reference::fnv1a64(&b));
    }
}
