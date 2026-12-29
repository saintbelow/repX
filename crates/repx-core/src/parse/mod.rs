//! Structural parsing: one normalized program model across container formats.
//!
//! [`format`](crate::format) answers *what* a file is from its magic bytes.
//! This module answers *what is inside it*: entry point, loadable segments,
//! sections, symbols, and dynamic library dependencies — normalized into a
//! single [`Program`] so the CLI, the `--json` output, and the assistant all
//! speak one vocabulary regardless of ELF vs. Mach-O vs. PE.
//!
//! Every parser is header/table driven and bounds-checked (see [`crate::read`]).
//! It reads structure only; it never executes the target. Malformed or hostile
//! input yields a partial [`Program`] with explanatory `notes`, never a panic.

use crate::arch::{Arch, Endianness, WordSize};
use crate::format::{self, Format};
use core::fmt;

pub mod coff;
pub mod elf;
pub mod macho;
pub mod pe;

/// Read/write/execute permissions of a segment or section.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Perms {
    pub r: bool,
    pub w: bool,
    pub x: bool,
}

impl Perms {
    pub fn rwx(r: bool, w: bool, x: bool) -> Self {
        Perms { r, w, x }
    }
}

impl fmt::Display for Perms {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}{}{}",
            if self.r { 'r' } else { '-' },
            if self.w { 'w' } else { '-' },
            if self.x { 'x' } else { '-' },
        )
    }
}

/// A loadable segment (ELF program header / Mach-O segment / PE is section-only).
#[derive(Clone, Debug)]
pub struct Segment {
    pub name: String,
    pub vaddr: u64,
    pub vsize: u64,
    pub file_off: u64,
    pub file_size: u64,
    pub perms: Perms,
}

/// A named section within the image.
#[derive(Clone, Debug)]
pub struct Section {
    pub name: String,
    pub addr: u64,
    pub offset: u64,
    pub size: u64,
    /// Format-specific type string (e.g. ELF `PROGBITS`, Mach-O `__text`).
    pub kind: String,
    pub perms: Perms,
}

/// Classification of a symbol-table entry.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SymKind {
    Function,
    Object,
    Section,
    File,
    Other,
}

impl fmt::Display for SymKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            SymKind::Function => "func",
            SymKind::Object => "object",
            SymKind::Section => "section",
            SymKind::File => "file",
            SymKind::Other => "other",
        })
    }
}

/// One symbol-table entry, normalized across formats.
#[derive(Clone, Debug)]
pub struct Symbol {
    pub name: String,
    pub value: u64,
    pub size: u64,
    pub kind: SymKind,
    /// Externally visible (global/exported) vs. local.
    pub global: bool,
    /// Has a concrete definition in this image (vs. an undefined import).
    pub defined: bool,
    /// Mach-O two-level namespace: for an import, the 1-based index into
    /// [`Program::libraries`] of the library it binds to (0 = this image,
    /// 0xfe = dynamic lookup, 0xff = main executable). `None` elsewhere —
    /// ELF and PE resolve by name/search order instead.
    pub lib_ordinal: Option<u8>,
}

/// A parsed program image: the normalized result of structural parsing.
#[derive(Clone, Debug)]
pub struct Program {
    pub format: Format,
    pub arch: Arch,
    pub endianness: Endianness,
    pub word_size: WordSize,
    /// Virtual entry-point address, when the format records one.
    pub entry: Option<u64>,
    /// Preferred load address, when the format defines one (PE `ImageBase`).
    /// PE section addresses are RVAs relative to it.
    pub image_base: Option<u64>,
    /// Code-signature blob as (whole-file offset, size), when present
    /// (Mach-O `LC_CODE_SIGNATURE`). Its certificates and URLs are signing
    /// metadata, not program content.
    pub code_signature: Option<(u64, u64)>,
    pub segments: Vec<Segment>,
    pub sections: Vec<Section>,
    pub symbols: Vec<Symbol>,
    /// Dynamic library dependencies (ELF `DT_NEEDED`, Mach-O `LC_LOAD_DYLIB`,
    /// PE import DLLs).
    pub libraries: Vec<String>,
    /// File offset the image starts at (non-zero for a fat Mach-O slice).
    pub file_base: u64,
    /// Function starts the format itself records: Mach-O
    /// `LC_FUNCTION_STARTS`, ELF `.eh_frame_hdr`, PE `.pdata` and TLS
    /// callbacks. Virtual addresses; survives symbol stripping.
    pub starts: Vec<u64>,
    /// Import slots and stubs: virtual address -> imported name (GOT, IAT,
    /// Mach-O symbol pointers and stubs).
    pub slots: Vec<(u64, String)>,
    /// Which of [`libraries`](Self::libraries) fills an import slot, by the
    /// slot's address, where the format says (PE).
    pub slot_library: Vec<(u64, u32)>,
    /// Words the loader adjusts when the image doesn't load at its preferred
    /// address (PE base relocations): each holds an address.
    pub pointers: Vec<u64>,
    /// Thread-local storage callbacks (PE), which the loader calls before the
    /// entry point.
    pub callbacks: Vec<u64>,
    /// Heuristics used, caveats, and reasons a field is missing.
    pub notes: Vec<String>,
}

impl Program {
    /// Seed an empty program from a [`format::Detection`].
    pub(crate) fn from_detection(d: &format::Detection) -> Self {
        Program {
            format: d.format,
            arch: d.arch,
            endianness: d.endianness,
            word_size: d.word_size,
            entry: None,
            image_base: None,
            code_signature: None,
            segments: Vec::new(),
            sections: Vec::new(),
            symbols: Vec::new(),
            libraries: Vec::new(),
            file_base: 0,
            starts: Vec::new(),
            slots: Vec::new(),
            slot_library: Vec::new(),
            pointers: Vec::new(),
            callbacks: Vec::new(),
            notes: Vec::new(),
        }
    }

    /// Count of symbols that are defined functions — a quick "how much code did
    /// we recover names for" signal.
    pub fn function_count(&self) -> usize {
        self.symbols
            .iter()
            .filter(|s| s.kind == SymKind::Function && s.defined)
            .count()
    }

    /// Count of undefined (imported) symbols.
    pub fn import_count(&self) -> usize {
        self.symbols.iter().filter(|s| !s.defined).count()
    }

    /// True if any loadable segment is simultaneously writable and executable —
    /// a classic self-modifying / packer / shellcode-stub smell worth flagging.
    pub fn has_wx_segment(&self) -> bool {
        self.segments.iter().any(|s| s.perms.w && s.perms.x)
    }
}

/// The library an import is bound to, when the format records it (Mach-O
/// two-level namespace ordinals 1..=n). `None` for definitions, flat-namespace
/// or dynamic-lookup imports, and formats that bind by name.
pub fn import_library<'a>(p: &'a Program, s: &Symbol) -> Option<&'a str> {
    match s.lib_ordinal? {
        0 | 0xfe | 0xff => None,
        n => p.libraries.get(n as usize - 1).map(String::as_str),
    }
}

/// Parse a byte buffer into a normalized [`Program`], or `None` for formats we
/// do not structurally parse yet (archives, bytecode containers, unknown).
///
/// For a Mach-O universal (fat) binary this parses the slice matching the host
/// architecture (else the first); callers wanting a specific slice use
/// [`macho::parse_fat_slice`].
pub fn parse(bytes: &[u8]) -> Option<Program> {
    let det = format::detect(bytes);
    match det.format {
        Format::Elf => elf::parse(bytes, &det),
        Format::MachO => macho::parse_thin(bytes, 0),
        Format::MachOFat => macho::parse_fat_preferred(bytes),
        Format::Pe => pe::parse(bytes, &det),
        Format::Coff => coff::parse(bytes, &det),
        Format::Wasm => crate::wasm::to_program(bytes),
        _ => None,
    }
}
