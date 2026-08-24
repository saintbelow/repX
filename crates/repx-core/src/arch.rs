//! Architecture, endianness, and word-size vocabulary shared across repX.

use core::fmt;

/// CPU architecture of a binary (as best we can determine from its headers).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Arch {
    X86,
    X86_64,
    Arm,
    AArch64,
    Mips,
    Mips64,
    RiscV32,
    RiscV64,
    PowerPc,
    PowerPc64,
    Sparc,
    S390,
    Wasm,
    /// Recognized container, unrecognized machine value (kept for reporting).
    Unknown(u32),
}

impl fmt::Display for Arch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Arch::X86 => "x86",
            Arch::X86_64 => "x86-64",
            Arch::Arm => "arm",
            Arch::AArch64 => "aarch64",
            Arch::Mips => "mips",
            Arch::Mips64 => "mips64",
            Arch::RiscV32 => "riscv32",
            Arch::RiscV64 => "riscv64",
            Arch::PowerPc => "ppc",
            Arch::PowerPc64 => "ppc64",
            Arch::Sparc => "sparc",
            Arch::S390 => "s390",
            Arch::Wasm => "wasm",
            Arch::Unknown(v) => return write!(f, "unknown(0x{v:x})"),
        };
        f.write_str(s)
    }
}

/// Byte order of a binary's fields.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Endianness {
    Little,
    Big,
    /// Not applicable (e.g. format is endian-agnostic) or undetermined.
    Unknown,
}

impl fmt::Display for Endianness {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Endianness::Little => "little",
            Endianness::Big => "big",
            Endianness::Unknown => "unknown",
        })
    }
}

/// Native pointer width implied by the binary.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum WordSize {
    Bits32,
    Bits64,
    Unknown,
}

impl fmt::Display for WordSize {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            WordSize::Bits32 => "32-bit",
            WordSize::Bits64 => "64-bit",
            WordSize::Unknown => "unknown",
        })
    }
}
