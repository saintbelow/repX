//! Architecture, endianness, and word-size vocabulary shared across repX.

use core::fmt;

/// CPU architecture of a binary (as best we can determine from its headers).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Arch {
    X86,
    X86_64,
    /// 32-bit ARM in ARM mode, little-endian.
    Arm,
    ArmBe,
    /// 32-bit ARM in Thumb (Thumb-2) mode.
    Thumb,
    ThumbBe,
    AArch64,
    /// MIPS32, big-endian; `MipsEl` is little-endian.
    Mips,
    MipsEl,
    Mips64,
    Mips64El,
    RiscV32,
    RiscV64,
    /// 32-bit PowerPC, big-endian.
    PowerPc,
    PowerPcLe,
    PowerPc64,
    PowerPc64Le,
    /// SPARC V8 code (32-bit addresses).
    Sparc,
    /// SPARC V9.
    Sparc64,
    S390,
    Wasm,
    /// Atmel AVR (8-bit).
    Avr,
    /// TI MSP430 and MSP430X.
    Msp430,
    Hexagon,
    Xtensa,
    XtensaBe,
    /// SuperH SH-4, big-endian; `SuperHLe` is little-endian.
    SuperH,
    SuperHLe,
    /// Motorola 68000 family (68040 instruction set).
    M68k,
    /// Intel 8051.
    Mcs51,
    Z80,
    /// MOS 6502.
    Mos6502,
    /// eBPF, little-endian; `BpfBe` is big-endian.
    Bpf,
    BpfBe,
    LoongArch32,
    LoongArch64,
    /// Any other embedded SLEIGH language, by index into
    /// [`crate::sleigh::languages`] (selected with `--arch` and a Ghidra id).
    Sleigh(u16),
    /// Recognized container, unrecognized machine value (kept for reporting).
    Unknown(u32),
}

impl fmt::Display for Arch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Arch::X86 => "x86",
            Arch::X86_64 => "x86-64",
            Arch::Arm => "arm",
            Arch::ArmBe => "armbe",
            Arch::Thumb => "thumb",
            Arch::ThumbBe => "thumbbe",
            Arch::AArch64 => "aarch64",
            Arch::Mips => "mips",
            Arch::MipsEl => "mipsel",
            Arch::Mips64 => "mips64",
            Arch::Mips64El => "mips64el",
            Arch::RiscV32 => "riscv32",
            Arch::RiscV64 => "riscv64",
            Arch::PowerPc => "ppc",
            Arch::PowerPcLe => "ppcle",
            Arch::PowerPc64 => "ppc64",
            Arch::PowerPc64Le => "ppc64le",
            Arch::Sparc => "sparc",
            Arch::Sparc64 => "sparc64",
            Arch::S390 => "s390",
            Arch::Wasm => "wasm",
            Arch::Avr => "avr",
            Arch::Msp430 => "msp430",
            Arch::Hexagon => "hexagon",
            Arch::Xtensa => "xtensa",
            Arch::XtensaBe => "xtensabe",
            Arch::SuperH => "sh4",
            Arch::SuperHLe => "sh4le",
            Arch::M68k => "m68k",
            Arch::Mcs51 => "8051",
            Arch::Z80 => "z80",
            Arch::Mos6502 => "6502",
            Arch::Bpf => "bpf",
            Arch::BpfBe => "bpfbe",
            Arch::LoongArch32 => "loongarch32",
            Arch::LoongArch64 => "loongarch64",
            Arch::Sleigh(i) => {
                return f.write_str(
                    crate::sleigh::languages()
                        .get(*i as usize)
                        .map_or("sleigh", |l| l.id),
                )
            }
            Arch::Unknown(v) => return write!(f, "unknown(0x{v:x})"),
        };
        f.write_str(s)
    }
}

/// The repX name, Ghidra language id and description of every CPU with a
/// named [`Arch`]; others are reached through [`Arch::Sleigh`].
pub const SLEIGH_ARCHES: &[(Arch, &str)] = &[
    (Arch::Arm, "ARM:LE:32:v8"),
    (Arch::ArmBe, "ARM:BE:32:v8"),
    (Arch::Thumb, "ARM:LE:32:v8T"),
    (Arch::ThumbBe, "ARM:BE:32:v8T"),
    (Arch::Mips, "MIPS:BE:32:default"),
    (Arch::MipsEl, "MIPS:LE:32:default"),
    (Arch::Mips64, "MIPS:BE:64:default"),
    (Arch::Mips64El, "MIPS:LE:64:default"),
    (Arch::RiscV32, "RISCV:LE:32:default"),
    (Arch::RiscV64, "RISCV:LE:64:default"),
    (Arch::PowerPc, "PowerPC:BE:32:default"),
    (Arch::PowerPcLe, "PowerPC:LE:32:default"),
    (Arch::PowerPc64, "PowerPC:BE:64:A2ALT"),
    (Arch::PowerPc64Le, "PowerPC:LE:64:A2ALT"),
    (Arch::Sparc, "sparc:BE:32:default"),
    (Arch::Sparc64, "sparc:BE:64:default"),
    (Arch::Avr, "avr8:LE:16:extended"),
    (Arch::Msp430, "TI_MSP430X:LE:32:default"),
    (Arch::Hexagon, "Hexagon:LE:32:default"),
    (Arch::Xtensa, "Xtensa:LE:32:default"),
    (Arch::XtensaBe, "Xtensa:BE:32:default"),
    (Arch::SuperH, "SuperH4:BE:32:default"),
    (Arch::SuperHLe, "SuperH4:LE:32:default"),
    (Arch::M68k, "68000:BE:32:default"),
    (Arch::Mcs51, "8051:BE:16:default"),
    (Arch::Z80, "z80:LE:16:default"),
    (Arch::Mos6502, "6502:LE:16:default"),
    (Arch::Bpf, "eBPF:LE:64:default"),
    (Arch::BpfBe, "eBPF:BE:64:default"),
    (Arch::LoongArch32, "Loongarch:LE:32:ilp32d"),
    (Arch::LoongArch64, "Loongarch:LE:64:lp64d"),
];

impl Arch {
    /// The embedded SLEIGH language with this Ghidra id, as an [`Arch`]
    /// (`Unknown` when it isn't embedded).
    pub fn sleigh(id: &str) -> Arch {
        crate::sleigh::languages()
            .iter()
            .position(|l| l.id == id)
            .map_or(Arch::Unknown(0), |i| Arch::Sleigh(i as u16))
    }

    /// The Ghidra SLEIGH language whose p-code describes this CPU: the
    /// decoding language, or for the CPUs repX decodes by hand, Ghidra's
    /// (x86, AArch64).
    pub fn pcode_id(self) -> Option<&'static str> {
        match self {
            Arch::X86 => Some("x86:LE:32:default"),
            Arch::X86_64 => Some("x86:LE:64:default"),
            Arch::AArch64 => Some("AARCH64:LE:64:v8A"),
            _ => self.sleigh_id(),
        }
    }

    /// The Ghidra SLEIGH language that decodes this CPU, if any.
    pub fn sleigh_id(self) -> Option<&'static str> {
        if let Arch::Sleigh(i) = self {
            return crate::sleigh::languages().get(i as usize).map(|l| l.id);
        }
        SLEIGH_ARCHES
            .iter()
            .find(|(a, _)| *a == self)
            .map(|(_, id)| *id)
    }

    /// Parse a `--arch` name: repX's own (`mipsel`, `thumb`, `sh4`, ...), a
    /// common alias, or any embedded Ghidra language id
    /// (`z180:LE:16:default`).
    pub fn from_name(name: &str) -> Option<Arch> {
        let n = name.to_ascii_lowercase();
        let a = match n.as_str() {
            "x64" | "x86-64" | "x86_64" | "amd64" => Arch::X86_64,
            "x86" | "i386" | "ia32" => Arch::X86,
            "arm64" | "aarch64" => Arch::AArch64,
            "arm" | "armle" | "arm32" => Arch::Arm,
            "armbe" | "armeb" => Arch::ArmBe,
            "thumb" | "thumb2" => Arch::Thumb,
            "thumbbe" | "thumbeb" => Arch::ThumbBe,
            "mips" | "mipsbe" | "mips32" => Arch::Mips,
            "mipsel" | "mipsle" => Arch::MipsEl,
            "mips64" | "mips64be" => Arch::Mips64,
            "mips64el" | "mips64le" => Arch::Mips64El,
            "riscv32" | "rv32" => Arch::RiscV32,
            "riscv64" | "rv64" | "riscv" => Arch::RiscV64,
            "ppc" | "powerpc" | "ppc32" => Arch::PowerPc,
            "ppcle" | "powerpcle" => Arch::PowerPcLe,
            "ppc64" | "powerpc64" => Arch::PowerPc64,
            "ppc64le" | "powerpc64le" => Arch::PowerPc64Le,
            "sparc" | "sparc32" => Arch::Sparc,
            "sparc64" | "sparcv9" => Arch::Sparc64,
            "avr" => Arch::Avr,
            "msp430" | "msp430x" => Arch::Msp430,
            "hexagon" => Arch::Hexagon,
            "xtensa" => Arch::Xtensa,
            "xtensabe" | "xtensaeb" => Arch::XtensaBe,
            "sh4" | "sh" | "superh" => Arch::SuperH,
            "sh4le" | "shle" => Arch::SuperHLe,
            "m68k" | "68k" | "68000" => Arch::M68k,
            "8051" | "mcs51" | "i8051" => Arch::Mcs51,
            "z80" => Arch::Z80,
            "6502" | "mos6502" => Arch::Mos6502,
            "bpf" | "ebpf" | "bpfel" => Arch::Bpf,
            "bpfbe" | "bpfeb" => Arch::BpfBe,
            "loongarch32" | "la32" => Arch::LoongArch32,
            "loongarch64" | "la64" | "loongarch" => Arch::LoongArch64,
            _ => {
                let i = crate::sleigh::languages()
                    .iter()
                    .position(|l| l.id.eq_ignore_ascii_case(name))?;
                // A named variant wins over its Ghidra id.
                return Some(
                    SLEIGH_ARCHES
                        .iter()
                        .find(|(_, id)| id.eq_ignore_ascii_case(name))
                        .map_or(Arch::Sleigh(i as u16), |(a, _)| *a),
                );
            }
        };
        Some(a)
    }

    /// Byte order of instructions and data.
    pub fn endianness(self) -> Endianness {
        match self {
            Arch::ArmBe
            | Arch::ThumbBe
            | Arch::Mips
            | Arch::Mips64
            | Arch::PowerPc
            | Arch::PowerPc64
            | Arch::Sparc
            | Arch::Sparc64
            | Arch::S390
            | Arch::XtensaBe
            | Arch::SuperH
            | Arch::M68k
            | Arch::Mcs51
            | Arch::BpfBe => Endianness::Big,
            Arch::Sleigh(i) => match crate::sleigh::languages().get(i as usize) {
                Some(l) if l.big => Endianness::Big,
                Some(_) => Endianness::Little,
                None => Endianness::Unknown,
            },
            Arch::Unknown(_) => Endianness::Unknown,
            _ => Endianness::Little,
        }
    }

    /// Pointer width; 16-bit CPUs count as 32 here.
    pub fn word_size(self) -> WordSize {
        match self {
            Arch::X86_64
            | Arch::AArch64
            | Arch::Mips64
            | Arch::Mips64El
            | Arch::RiscV64
            | Arch::PowerPc64
            | Arch::PowerPc64Le
            | Arch::Sparc64
            | Arch::S390
            | Arch::Bpf
            | Arch::BpfBe
            | Arch::LoongArch64 => WordSize::Bits64,
            Arch::Sleigh(i) => match crate::sleigh::languages().get(i as usize) {
                Some(l) if l.bits > 32 => WordSize::Bits64,
                _ => WordSize::Bits32,
            },
            Arch::Unknown(_) | Arch::Wasm => WordSize::Unknown,
            _ => WordSize::Bits32,
        }
    }

    /// The same CPU with the other byte order, where one exists.
    pub fn with_endianness(self, e: Endianness) -> Arch {
        let big = e == Endianness::Big;
        match self {
            Arch::Arm | Arch::ArmBe => {
                if big {
                    Arch::ArmBe
                } else {
                    Arch::Arm
                }
            }
            Arch::Thumb | Arch::ThumbBe => {
                if big {
                    Arch::ThumbBe
                } else {
                    Arch::Thumb
                }
            }
            Arch::Mips | Arch::MipsEl => {
                if big {
                    Arch::Mips
                } else {
                    Arch::MipsEl
                }
            }
            Arch::Mips64 | Arch::Mips64El => {
                if big {
                    Arch::Mips64
                } else {
                    Arch::Mips64El
                }
            }
            Arch::PowerPc | Arch::PowerPcLe => {
                if big {
                    Arch::PowerPc
                } else {
                    Arch::PowerPcLe
                }
            }
            Arch::PowerPc64 | Arch::PowerPc64Le => {
                if big {
                    Arch::PowerPc64
                } else {
                    Arch::PowerPc64Le
                }
            }
            Arch::Xtensa | Arch::XtensaBe => {
                if big {
                    Arch::XtensaBe
                } else {
                    Arch::Xtensa
                }
            }
            Arch::SuperH | Arch::SuperHLe => {
                if big {
                    Arch::SuperH
                } else {
                    Arch::SuperHLe
                }
            }
            Arch::Bpf | Arch::BpfBe => {
                if big {
                    Arch::BpfBe
                } else {
                    Arch::Bpf
                }
            }
            a => a,
        }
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
