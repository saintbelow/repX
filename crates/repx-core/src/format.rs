//! Container-format and architecture detection from documented magic numbers.
//!
//! Everything here works on the raw byte buffer with no external crates. It
//! reads only headers (and, for archives, a bounded substring scan), so it is
//! cheap and safe to run as first-pass triage on an untrusted file. Full
//! section/segment parsing is intentionally left for later stages.

use crate::arch::{Arch, Endianness, WordSize};
use core::fmt;

/// The container/executable format of a file.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Format {
    Elf,
    Pe,
    /// Windows object file or import stub.
    Coff,
    MachO,
    MachOFat,
    Wasm,
    JavaClass,
    Dex,
    /// ZIP family; `ZipKind` narrows APK/JAR/plain when we can tell.
    Zip(ZipKind),
    /// Unix `ar` archive (static libs `.a`, Debian `.deb`).
    Ar,
    Unknown,
}

/// Best-effort narrowing of a ZIP container.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ZipKind {
    Apk,
    Jar,
    Plain,
}

impl fmt::Display for Format {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Format::Elf => "ELF",
            Format::Pe => "PE/COFF (Windows)",
            Format::Coff => "COFF object (Windows)",
            Format::MachO => "Mach-O",
            Format::MachOFat => "Mach-O universal (fat)",
            Format::Wasm => "WebAssembly",
            Format::JavaClass => "Java class",
            Format::Dex => "Android DEX",
            Format::Zip(ZipKind::Apk) => "ZIP (Android APK)",
            Format::Zip(ZipKind::Jar) => "ZIP (Java JAR)",
            Format::Zip(ZipKind::Plain) => "ZIP archive",
            Format::Ar => "ar archive (.a/.deb)",
            Format::Unknown => "unknown",
        };
        f.write_str(s)
    }
}

/// Result of first-pass triage.
#[derive(Clone, Debug)]
pub struct Detection {
    pub format: Format,
    pub arch: Arch,
    pub endianness: Endianness,
    pub word_size: WordSize,
    /// Per-slice architectures for multi-arch containers (Mach-O fat); empty
    /// for single-architecture files.
    pub slices: Vec<Arch>,
    /// Free-form notes: heuristics used, caveats, disambiguation reasons.
    pub notes: Vec<String>,
}

impl Detection {
    fn unknown() -> Self {
        Detection {
            format: Format::Unknown,
            arch: Arch::Unknown(0),
            endianness: Endianness::Unknown,
            word_size: WordSize::Unknown,
            slices: Vec::new(),
            notes: Vec::new(),
        }
    }
}

/// Read a u16 at `off` with the given endianness, or `None` if out of range.
fn u16_at(b: &[u8], off: usize, end: Endianness) -> Option<u16> {
    let s = b.get(off..off + 2)?;
    Some(match end {
        Endianness::Big => u16::from_be_bytes([s[0], s[1]]),
        _ => u16::from_le_bytes([s[0], s[1]]),
    })
}

/// Read a little-endian u32 at `off`, or `None` if out of range.
fn u32_le(b: &[u8], off: usize) -> Option<u32> {
    let s = b.get(off..off + 4)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

/// Read a big-endian u32 at `off`, or `None` if out of range.
fn u32_be(b: &[u8], off: usize) -> Option<u32> {
    let s = b.get(off..off + 4)?;
    Some(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

/// Detect the format and architecture of a byte buffer.
///
/// Never panics and never allocates beyond the small `notes` strings.
pub fn detect(bytes: &[u8]) -> Detection {
    if bytes.len() < 4 {
        let mut d = Detection::unknown();
        d.notes.push("file too small to classify".into());
        return d;
    }

    if bytes.starts_with(&[0x7f, b'E', b'L', b'F']) {
        return detect_elf(bytes);
    }
    if bytes.starts_with(b"MZ") {
        return detect_pe(bytes);
    }
    if let Some(d) = detect_macho(bytes) {
        return d;
    }
    if bytes.starts_with(&[0x00, 0x61, 0x73, 0x6d]) {
        let mut d = Detection::unknown();
        d.format = Format::Wasm;
        d.arch = Arch::Wasm;
        d.endianness = Endianness::Little;
        d.word_size = WordSize::Bits32;
        if let Some(v) = u32_le(bytes, 4) {
            d.notes.push(format!("wasm binary version {v}"));
        }
        return d;
    }
    if bytes.starts_with(&[b'd', b'e', b'x', 0x0a]) {
        let mut d = Detection::unknown();
        d.format = Format::Dex;
        d.arch = Arch::Unknown(0);
        d.endianness = Endianness::Little;
        d.notes
            .push("Dalvik/ART bytecode (runs on Android VM)".into());
        return d;
    }
    if bytes.starts_with(&[b'P', b'K', 0x03, 0x04]) {
        let mut d = Detection::unknown();
        d.format = Format::Zip(classify_zip(bytes));
        d.notes
            .push("ZIP container; list it with `repx members`".into());
        return d;
    }
    if bytes.starts_with(b"!<arch>\n") {
        let mut d = Detection::unknown();
        d.format = Format::Ar;
        d.notes
            .push("static library or package; list it with `repx members`".into());
        return d;
    }
    // Java class shares 0xCAFEBABE with Mach-O fat; detect_macho already
    // disambiguated, so a bare CAFEBABE here is a class file.
    if bytes.starts_with(&[0xca, 0xfe, 0xba, 0xbe]) {
        let mut d = Detection::unknown();
        d.format = Format::JavaClass;
        d.endianness = Endianness::Big;
        if let (Some(minor), Some(major)) = (
            u16_at(bytes, 4, Endianness::Big),
            u16_at(bytes, 6, Endianness::Big),
        ) {
            d.notes
                .push(format!("class file version {major}.{minor} (JVM bytecode)"));
        }
        return d;
    }

    let mut d = Detection::unknown();
    if let Some(arch) = crate::parse::coff::machine(bytes) {
        d.format = Format::Coff;
        d.arch = arch;
        d.endianness = Endianness::Little;
        d.word_size = if matches!(arch, Arch::X86 | Arch::Arm | Arch::Thumb) {
            WordSize::Bits32
        } else {
            WordSize::Bits64
        };
        return d;
    }
    d.notes.push("no known container magic matched".into());
    d
}

fn detect_elf(b: &[u8]) -> Detection {
    let mut d = Detection::unknown();
    d.format = Format::Elf;
    d.word_size = match b.get(4) {
        Some(1) => WordSize::Bits32,
        Some(2) => WordSize::Bits64,
        _ => WordSize::Unknown,
    };
    d.endianness = match b.get(5) {
        Some(1) => Endianness::Little,
        Some(2) => Endianness::Big,
        _ => Endianness::Unknown,
    };
    // e_machine is a u16 at offset 0x12, in the file's endianness.
    let machine = u16_at(b, 0x12, d.endianness).unwrap_or(0);
    d.arch = match machine {
        0x03 => Arch::X86,
        0x3e => Arch::X86_64,
        0x28 => Arch::Arm,
        0xb7 => Arch::AArch64,
        0x08 => match d.word_size {
            WordSize::Bits64 => Arch::Mips64,
            _ => Arch::Mips,
        },
        0xf3 => match d.word_size {
            WordSize::Bits64 => Arch::RiscV64,
            _ => Arch::RiscV32,
        },
        0x14 => Arch::PowerPc,
        0x15 => Arch::PowerPc64,
        0x02 | 0x12 => Arch::Sparc,
        0x2b => Arch::Sparc64,
        0x16 => Arch::S390,
        0x04 => Arch::M68k,
        0x2a => Arch::SuperH,
        0x53 => Arch::Avr,
        0x5e => Arch::Xtensa,
        0x69 => Arch::Msp430,
        0xa4 => Arch::Hexagon,
        0xa5 => Arch::Mcs51,
        0xdc => Arch::Z80,
        0xf7 => Arch::Bpf,
        0x102 => match d.word_size {
            WordSize::Bits64 => Arch::LoongArch64,
            _ => Arch::LoongArch32,
        },
        // CPUs decoded from Ghidra's specifications by language id.
        0x0f => Arch::sleigh("pa-risc:BE:32:default"),
        0x2c => Arch::sleigh("tricore:LE:32:default"),
        0x35 => Arch::sleigh("HC-12:BE:16:default"),
        0x47 => Arch::sleigh("HC08:BE:16:default"),
        0x48 => Arch::sleigh("HC05:BE:16:default"),
        0x57 | 0x9080 => Arch::sleigh("V850:LE:32:default"),
        0x75 => Arch::sleigh("M16C/60:LE:16:default"),
        0x76 => Arch::sleigh("dsPIC30F:LE:24:default"),
        0x78 => Arch::sleigh("M16C/80:LE:16:default"),
        0xa7 => Arch::sleigh(if d.endianness == Endianness::Big {
            "NDS32:BE:32:default"
        } else {
            "NDS32:LE:32:default"
        }),
        0xb1 => Arch::sleigh("CR16C:LE:16:default"),
        0xb9 => Arch::sleigh("avr32:BE:32:default"),
        other => Arch::Unknown(other as u32),
    };
    // One machine number covers both byte orders.
    d.arch = d.arch.with_endianness(d.endianness);
    d
}

fn detect_pe(b: &[u8]) -> Detection {
    let mut d = Detection::unknown();
    d.format = Format::Pe;
    d.endianness = Endianness::Little; // PE is always little-endian
                                       // e_lfanew (u32 LE) at 0x3c points to the "PE\0\0" signature.
    let pe_off = match u32_le(b, 0x3c) {
        Some(v) => v as usize,
        None => {
            d.notes.push("truncated DOS header".into());
            return d;
        }
    };
    if b.get(pe_off..pe_off + 4) != Some(&[b'P', b'E', 0, 0]) {
        d.notes
            .push("MZ header without PE signature (DOS/16-bit stub?)".into());
        return d;
    }
    // COFF machine is a u16 LE at pe_off+4.
    let machine = u16_at(b, pe_off + 4, Endianness::Little).unwrap_or(0);
    d.arch = match machine {
        0x014c => Arch::X86,
        0x8664 => Arch::X86_64,
        0xaa64 => Arch::AArch64,
        0x01c0 => Arch::Arm,
        // Thumb and ARMNT: 32-bit Windows on ARM is Thumb-2 only.
        0x01c2 | 0x01c4 => Arch::Thumb,
        0x0166 | 0x0366 | 0x0466 => Arch::MipsEl,
        0x01a6 => Arch::SuperHLe,
        0x01f0 | 0x01f1 => Arch::PowerPcLe,
        0x5032 => Arch::RiscV32,
        0x5064 => Arch::RiscV64,
        0x6232 => Arch::LoongArch32,
        0x6264 => Arch::LoongArch64,
        other => Arch::Unknown(other as u32),
    };
    d.word_size = match d.arch {
        Arch::X86_64 | Arch::AArch64 => WordSize::Bits64,
        Arch::X86 | Arch::Arm | Arch::Thumb | Arch::MipsEl => WordSize::Bits32,
        Arch::RiscV64 | Arch::LoongArch64 => WordSize::Bits64,
        Arch::SuperHLe | Arch::PowerPcLe | Arch::RiscV32 | Arch::LoongArch32 => WordSize::Bits32,
        _ => WordSize::Unknown,
    };
    d
}

fn detect_macho(b: &[u8]) -> Option<Detection> {
    let magic = u32_be(b, 0)?; // read raw big-endian view of first 4 bytes
                               // Fat/universal binaries: 0xcafebabe / 0xcafebabf (big-endian on disk).
                               // These collide with Java class (0xCAFEBABE); disambiguate on the next
                               // field: fat headers store a small nfat_arch count, class files store a
                               // version whose major byte is >= 45.
    if magic == 0xcafebabe || magic == 0xcafebabf {
        let nfat = u32_be(b, 4)?;
        if nfat < 0x20 {
            let mut d = Detection::unknown();
            d.format = Format::MachOFat;
            d.endianness = Endianness::Big; // fat header fields are big-endian
            d.notes.push(format!("{nfat} sub-architecture slice(s)"));
            // Walk the fat_arch table (all fields big-endian). fat_arch is 20
            // bytes; the _64 variant (magic 0xcafebabf) is 32 bytes with u64
            // offset/size. cputype is the first field of each entry.
            let (entry_size, table_start) = if magic == 0xcafebabf {
                (32usize, 8usize)
            } else {
                (20usize, 8usize)
            };
            for i in 0..nfat as usize {
                let off = table_start + i * entry_size;
                match u32_be(b, off) {
                    Some(cputype) => d.slices.push(macho_arch(cputype)),
                    None => {
                        d.notes.push("slice table truncated".into());
                        break;
                    }
                }
            }
            if !d.slices.is_empty() {
                let names: Vec<String> = d.slices.iter().map(|a| a.to_string()).collect();
                d.notes.push(format!("slices: {}", names.join(", ")));
            }
            return Some(d);
        }
        return None; // hand back to caller -> treated as Java class
    }

    let (end, is64) = match magic {
        0xfeedface => (Endianness::Big, false),
        0xfeedfacf => (Endianness::Big, true),
        0xcefaedfe => (Endianness::Little, false),
        0xcffaedfe => (Endianness::Little, true),
        _ => return None,
    };
    let mut d = Detection::unknown();
    d.format = Format::MachO;
    d.endianness = end;
    d.word_size = if is64 {
        WordSize::Bits64
    } else {
        WordSize::Bits32
    };
    // cputype is a u32 at offset 4 in the header's endianness.
    let cputype = match end {
        Endianness::Little => u32_le(b, 4),
        _ => u32_be(b, 4),
    }
    .unwrap_or(0);
    d.arch = macho_arch(cputype);
    Some(d)
}

/// Map a Mach-O `cputype` value to an [`Arch`].
fn macho_arch(cputype: u32) -> Arch {
    const CPU_ARCH_ABI64: u32 = 0x0100_0000;
    match cputype {
        7 => Arch::X86,
        c if c == 7 | CPU_ARCH_ABI64 => Arch::X86_64,
        12 => Arch::Arm,
        c if c == 12 | CPU_ARCH_ABI64 => Arch::AArch64,
        other => Arch::Unknown(other),
    }
}

/// Bounded substring scan to guess whether a ZIP is an APK, JAR, or plain zip.
fn classify_zip(b: &[u8]) -> ZipKind {
    // Only scan the first chunk; local file headers for these markers usually
    // appear early, and we want to stay cheap on large archives.
    let window = &b[..b.len().min(64 * 1024)];
    if contains(window, b"AndroidManifest.xml") || contains(window, b"classes.dex") {
        ZipKind::Apk
    } else if contains(window, b"META-INF/MANIFEST.MF") {
        ZipKind::Jar
    } else {
        ZipKind::Plain
    }
}

/// Naive substring search (small needles, bounded haystack).
fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || haystack.len() < needle.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn elf_x86_64_le_64() {
        // Minimal ELF ident + e_type + e_machine=0x3e.
        let mut b = vec![0u8; 64];
        b[..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
        b[4] = 2; // 64-bit
        b[5] = 1; // little
        b[0x12] = 0x3e; // x86-64 (LE u16)
        let d = detect(&b);
        assert_eq!(d.format, Format::Elf);
        assert_eq!(d.arch, Arch::X86_64);
        assert_eq!(d.endianness, Endianness::Little);
        assert_eq!(d.word_size, WordSize::Bits64);
    }

    #[test]
    fn elf_aarch64() {
        let mut b = vec![0u8; 64];
        b[..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
        b[4] = 2;
        b[5] = 1;
        b[0x12] = 0xb7;
        assert_eq!(detect(&b).arch, Arch::AArch64);
    }

    #[test]
    fn pe_x86_64() {
        let mut b = vec![0u8; 0x100];
        b[..2].copy_from_slice(b"MZ");
        let pe_off = 0x80u32;
        b[0x3c..0x40].copy_from_slice(&pe_off.to_le_bytes());
        b[0x80..0x84].copy_from_slice(&[b'P', b'E', 0, 0]);
        b[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes());
        let d = detect(&b);
        assert_eq!(d.format, Format::Pe);
        assert_eq!(d.arch, Arch::X86_64);
    }

    #[test]
    fn macho_arm64_le() {
        // On disk an arm64 Mach-O begins with 0xFEEDFACF stored little-endian
        // (bytes CF FA ED FE), which reads as 0xCFFAEDFE big-endian.
        let mut b = vec![0u8; 32];
        b[..4].copy_from_slice(&0xfeedfacfu32.to_le_bytes()); // -> CF FA ED FE
        b[4..8].copy_from_slice(&(12u32 | 0x0100_0000).to_le_bytes()); // arm64 cputype
        let d = detect(&b);
        assert_eq!(d.format, Format::MachO);
        assert_eq!(d.arch, Arch::AArch64);
        assert_eq!(d.endianness, Endianness::Little);
        assert_eq!(d.word_size, WordSize::Bits64);
    }

    #[test]
    fn fat_vs_java_class_disambiguation() {
        // Fat: nfat_arch = 2 -> Mach-O universal.
        let mut fat = vec![0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 2];
        fat.extend_from_slice(&[0u8; 8]);
        assert_eq!(detect(&fat).format, Format::MachOFat);

        // Java class: version 0.52 (major 52 = Java 8) -> class file.
        let cls = vec![0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 52];
        assert_eq!(detect(&cls).format, Format::JavaClass);
    }

    #[test]
    fn fat_slice_table_parsed() {
        // fat_header: magic=0xcafebabe, nfat=2 (big-endian).
        let mut b = vec![0xca, 0xfe, 0xba, 0xbe, 0x00, 0x00, 0x00, 0x02];
        // fat_arch[0]: cputype=arm64 (0x0100000c), rest zeroed (20 bytes).
        b.extend_from_slice(&0x0100_000cu32.to_be_bytes());
        b.extend_from_slice(&[0u8; 16]);
        // fat_arch[1]: cputype=x86_64 (0x01000007).
        b.extend_from_slice(&0x0100_0007u32.to_be_bytes());
        b.extend_from_slice(&[0u8; 16]);
        let d = detect(&b);
        assert_eq!(d.format, Format::MachOFat);
        assert_eq!(d.slices, vec![Arch::AArch64, Arch::X86_64]);
    }

    #[test]
    fn wasm_and_dex_and_ar() {
        assert_eq!(
            detect(&[0x00, 0x61, 0x73, 0x6d, 1, 0, 0, 0]).format,
            Format::Wasm
        );
        assert_eq!(detect(b"dex\n035\0").format, Format::Dex);
        assert_eq!(detect(b"!<arch>\n....").format, Format::Ar);
    }

    #[test]
    fn tiny_and_garbage() {
        assert_eq!(detect(&[1, 2]).format, Format::Unknown);
        assert_eq!(
            detect(&[0xde, 0xad, 0xbe, 0xef, 0, 0]).format,
            Format::Unknown
        );
    }
}
