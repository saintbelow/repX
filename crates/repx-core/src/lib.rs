//! repX core analysis library.
//!
//! Modules:
//! - [`arch`]    — architecture / endianness / word-size vocabulary.
//! - [`disasm`]  — native instruction decoding.
//! - [`format`]  — container & architecture detection from magic numbers.
//! - [`entropy`] — Shannon entropy and byte statistics for triage.
//! - [`read`]    — bounded, endian-aware primitive reads over raw bytes.
//! - [`parse`]   — structural parsing into one normalized [`parse::Program`].
//! - [`strings`] — printable-string extraction (ASCII + UTF-16LE).
//! - [`search`]  — byte patterns with wildcards, text and numbers.
//! - [`container`] — files inside files: ar, ZIP/APK/JAR, gzip, tar, xz, 7z,
//!   bzip2, Zstandard and the dyld shared cache.
//! - [`compress`] — the decompressors those need: LZMA, LZMA2, bzip2, Zstandard.
//! - [`fs`]      — file systems and images from Ghidra's FileFormats: cpio,
//!   ISO 9660, SquashFS, ext2/3/4, xar, Apple firmware, device trees,
//!   property lists, Android sparse and boot images.
//! - [`structure`] — every header and table of a file, as a tree with offsets.
//! - [`image`]   — one virtual address space over any executable format.
//! - [`analysis`] — functions, control flow, and cross-references.
//! - [`lift`]    — machine code as expressions, independent of the CPU.
//! - [`decompile`] — pseudo-C.
//! - [`emulate`] — run code without running the program, forwards and back.
//! - [`types`]   — C types from declarations, laid out per target.
//! - [`json`]    — a tiny dependency-free JSON serializer for `--json` output.
//! - [`hash`]    — MD5, SHA-1 and SHA-256, for naming files as other tools do.
//! - [`ir`]      — the control-flow graph scaffold (`Cfg`, `to_dot`).
//!
//! The [`triage`] convenience function ties format detection, entropy, and the
//! asm-backed content hash together into a single report used by the CLI.
//! [`inspect`] goes one level deeper, adding the structural [`parse::Program`].

pub mod analysis;
pub mod arch;
pub mod compress;
pub mod consts;
pub mod container;
pub mod conv;
pub mod decompile;
pub mod demangle;
pub mod diff;
pub mod disasm;
pub mod dwarf;
pub mod eh;
pub mod emulate;
pub mod entropy;
pub mod format;
pub mod fs;
pub mod graph;
pub mod hash;
pub mod ident;
pub mod image;
pub mod ir;
pub mod json;
pub mod lift;
pub mod obfus;
pub mod panics;
pub mod parse;
pub mod pcode;
pub mod pdb;
pub mod pemu;
pub mod pool;
pub mod read;
pub mod regex;
pub mod rtti;
pub mod search;
pub mod sigs;
pub mod sleigh;
pub mod spec;
pub mod strings;
pub mod structure;
pub mod types;
pub mod wasm;
pub mod xml;

pub use arch::{Arch, Endianness, WordSize};
pub use format::{detect, Detection, Format, ZipKind};
pub use json::Json;
pub use parse::Program;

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
    let entropy = entropy::shannon(bytes);
    Triage {
        size: bytes.len(),
        detection: format::detect(bytes),
        entropy,
        entropy_label: entropy::entropy_label(entropy),
        magic: entropy::magic_hex(bytes, 16),
        content_hash: repx_asm::fnv1a64(bytes),
        hash_backend: repx_asm::active_backend(),
    }
}

/// Triage plus structural parsing: the deep report.
///
/// `program` is `None` for formats repX does not structurally parse yet
/// (archives, bytecode containers, unknown) — triage fields are still present.
#[derive(Clone, Debug)]
pub struct Inspection {
    pub triage: Triage,
    pub program: Option<Program>,
}

/// Run triage and, when the format supports it, structural parsing.
pub fn inspect(bytes: &[u8]) -> Inspection {
    Inspection {
        triage: triage(bytes),
        program: parse::parse(bytes),
    }
}

impl Triage {
    /// Serialize the triage report as a JSON value.
    pub fn to_json(&self) -> Json {
        let d = &self.detection;
        Json::Object(vec![
            ("size".into(), Json::U64(self.size as u64)),
            ("format".into(), Json::str(d.format.to_string())),
            ("arch".into(), Json::str(d.arch.to_string())),
            ("endianness".into(), Json::str(d.endianness.to_string())),
            ("word_size".into(), Json::str(d.word_size.to_string())),
            (
                "slices".into(),
                Json::Array(d.slices.iter().map(|a| Json::str(a.to_string())).collect()),
            ),
            ("entropy".into(), Json::F64(self.entropy)),
            ("entropy_label".into(), Json::str(self.entropy_label)),
            ("magic".into(), Json::str(self.magic.clone())),
            (
                "content_hash".into(),
                Json::str(format!("0x{:016x}", self.content_hash)),
            ),
            ("hash_backend".into(), Json::str(self.hash_backend)),
            (
                "notes".into(),
                Json::Array(d.notes.iter().map(|n| Json::str(n.clone())).collect()),
            ),
        ])
    }
}

impl Inspection {
    /// Serialize the full inspection (triage + program) as a JSON value.
    pub fn to_json(&self) -> Json {
        let mut fields = vec![("triage".into(), self.triage.to_json())];
        fields.push((
            "program".into(),
            match &self.program {
                Some(p) => program_to_json(p),
                None => Json::Null,
            },
        ));
        Json::Object(fields)
    }
}

/// Addresses are emitted as `0x…` hex strings: JSON numbers above 2^53 lose
/// precision in JavaScript, and high (e.g. kernel-space) addresses exceed that.
fn hex(v: u64) -> Json {
    Json::str(format!("0x{v:x}"))
}

fn program_to_json(p: &Program) -> Json {
    use parse::{Section, Segment, Symbol};
    let seg = |s: &Segment| {
        Json::Object(vec![
            ("name".into(), Json::str(s.name.clone())),
            ("vaddr".into(), hex(s.vaddr)),
            ("vsize".into(), Json::U64(s.vsize)),
            ("file_off".into(), Json::U64(s.file_off)),
            ("file_size".into(), Json::U64(s.file_size)),
            ("perms".into(), Json::str(s.perms.to_string())),
        ])
    };
    let sect = |s: &Section| {
        Json::Object(vec![
            ("name".into(), Json::str(s.name.clone())),
            ("addr".into(), hex(s.addr)),
            ("offset".into(), Json::U64(s.offset)),
            ("size".into(), Json::U64(s.size)),
            ("kind".into(), Json::str(s.kind.clone())),
            ("perms".into(), Json::str(s.perms.to_string())),
        ])
    };
    let sym = |s: &Symbol| {
        Json::Object(vec![
            ("name".into(), Json::str(s.name.clone())),
            ("value".into(), hex(s.value)),
            ("size".into(), Json::U64(s.size)),
            ("kind".into(), Json::str(s.kind.to_string())),
            ("global".into(), Json::Bool(s.global)),
            ("defined".into(), Json::Bool(s.defined)),
            // Library an import binds to (Mach-O two-level namespace), if known.
            (
                "from".into(),
                match parse::import_library(p, s) {
                    Some(l) => Json::str(l),
                    None => Json::Null,
                },
            ),
        ])
    };
    Json::Object(vec![
        // The parsed image's own layout: for a fat binary this is the chosen
        // slice, while `triage` describes the container.
        ("arch".into(), Json::str(p.arch.to_string())),
        ("word_size".into(), Json::str(p.word_size.to_string())),
        ("endianness".into(), Json::str(p.endianness.to_string())),
        (
            "entry".into(),
            match p.entry {
                Some(e) => hex(e),
                None => Json::Null,
            },
        ),
        (
            "image_base".into(),
            p.image_base.map(hex).unwrap_or(Json::Null),
        ),
        (
            "function_count".into(),
            Json::U64(p.function_count() as u64),
        ),
        ("import_count".into(), Json::U64(p.import_count() as u64)),
        ("has_wx_segment".into(), Json::Bool(p.has_wx_segment())),
        (
            "segments".into(),
            Json::Array(p.segments.iter().map(seg).collect()),
        ),
        (
            "sections".into(),
            Json::Array(p.sections.iter().map(sect).collect()),
        ),
        (
            "symbols".into(),
            Json::Array(p.symbols.iter().map(sym).collect()),
        ),
        (
            "libraries".into(),
            Json::Array(p.libraries.iter().map(|l| Json::str(l.clone())).collect()),
        ),
        (
            "notes".into(),
            Json::Array(p.notes.iter().map(|n| Json::str(n.clone())).collect()),
        ),
    ])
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

    #[test]
    fn inspect_json_roundtrips_shape() {
        let mut b = vec![0u8; 64];
        b[..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
        b[4] = 2;
        b[5] = 1;
        b[0x12] = 0x3e;
        let ins = inspect(&b);
        let s = ins.to_json().to_string();
        assert!(s.contains("\"format\":\"ELF\""));
        assert!(s.contains("\"triage\""));
        assert!(s.contains("\"program\""));
    }

    #[test]
    fn program_json_carries_slice_layout() {
        if let Ok(b) = std::fs::read("/bin/ls") {
            if detect(&b).format == Format::MachOFat {
                let s = inspect(&b).to_json().to_string();
                // Container arch is unknown; the parsed slice's is not.
                assert!(s.contains("\"arch\":\"unknown(0x0)\""), "{s}");
                let prog = &s[s.find("\"program\"").unwrap()..];
                assert!(
                    !prog.starts_with("\"program\":{\"arch\":\"unknown"),
                    "{prog}"
                );
                assert!(prog.contains("\"word_size\":\"64-bit\""), "{prog}");
            }
        }
    }
}
