//! Native instruction decoding.
//!
//! [`x86`] decodes 16/32/64-bit x86 and [`a64`] decodes AArch64; every other
//! CPU decodes through [`crate::sleigh`] from Ghidra's specifications. All produce
//! the same structured [`Insn`] every other pass reads: a mnemonic, typed operands, and how control
//! leaves the instruction. Text is only a rendering of that structure
//! (`Display`, in LLVM's syntax), so analyses never parse strings.
//!
//! Decoders take untrusted bytes: anything undefined or truncated is `None`,
//! never a panic and never a guess.

use crate::arch::Arch;
use std::borrow::Cow;
use std::fmt;

pub mod a64;
pub mod x86;

/// How control leaves an instruction.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub enum Flow {
    /// Falls through to the next instruction.
    Next,
    /// Unconditional jump; `target` is `None` when it is indirect.
    Jump,
    /// Conditional jump: `target`, or fall through.
    Branch,
    /// Call; returns to the next instruction unless the callee never returns.
    Call,
    Return,
    /// Traps or halts (`ud2`, `hlt`, `int3`).
    Stop,
}

/// Register file a [`Reg`] belongs to.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub enum RegClass {
    /// x86 8-bit: `al cl dl bl spl bpl sil dil r8b…`.
    Gp8,
    /// x86 legacy high bytes: `ah ch dh bh`.
    Gp8High,
    Gp16,
    Gp32,
    Gp64,
    Ip32,
    Ip64,
    Segment,
    Control,
    Debug,
    X87,
    Mmx,
    Xmm,
    Ymm,
    Zmm,
    Mask,
    /// AArch64 `w0..w30`; 31 is `wzr`, 32 is `wsp`.
    W,
    /// AArch64 `x0..x30`; 31 is `xzr`, 32 is `sp`.
    X,
    /// AArch64 scalar FP/SIMD views of `v0..v31`.
    FpB,
    FpH,
    FpS,
    FpD,
    FpQ,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub struct Reg {
    pub class: RegClass,
    pub num: u8,
}

impl Reg {
    pub const fn new(class: RegClass, num: u8) -> Reg {
        Reg { class, num }
    }

    /// Width in bytes.
    pub fn size(self) -> u8 {
        match self.class {
            RegClass::Gp8 | RegClass::Gp8High | RegClass::FpB => 1,
            RegClass::Gp16 | RegClass::Segment | RegClass::FpH => 2,
            RegClass::Gp32 | RegClass::Ip32 | RegClass::W | RegClass::FpS => 4,
            RegClass::X87 => 10,
            RegClass::Xmm | RegClass::FpQ => 16,
            RegClass::Ymm => 32,
            RegClass::Zmm => 64,
            _ => 8,
        }
    }
}

impl fmt::Display for Reg {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        const LEGACY: [&str; 8] = ["ax", "cx", "dx", "bx", "sp", "bp", "si", "di"];
        let n = self.num as usize;
        match self.class {
            RegClass::Gp8 => match n {
                0..=3 => write!(f, "{}l", &LEGACY[n][..1]),
                4..=7 => write!(f, "{}l", LEGACY[n]),
                _ => write!(f, "r{n}b"),
            },
            RegClass::Gp8High => write!(f, "{}h", &LEGACY[n & 3][..1]),
            RegClass::Gp16 if n < 8 => f.write_str(LEGACY[n]),
            RegClass::Gp16 => write!(f, "r{n}w"),
            RegClass::Gp32 if n < 8 => write!(f, "e{}", LEGACY[n]),
            RegClass::Gp32 => write!(f, "r{n}d"),
            RegClass::Gp64 if n < 8 => write!(f, "r{}", LEGACY[n]),
            RegClass::Gp64 => write!(f, "r{n}"),
            RegClass::Ip32 => f.write_str("eip"),
            RegClass::Ip64 => f.write_str("rip"),
            RegClass::Segment => f.write_str(["es", "cs", "ss", "ds", "fs", "gs", "?", "?"][n & 7]),
            RegClass::Control => write!(f, "cr{n}"),
            RegClass::Debug => write!(f, "dr{n}"),
            RegClass::X87 if n == 0 => f.write_str("st"),
            RegClass::X87 => write!(f, "st({n})"),
            RegClass::Mmx => write!(f, "mm{n}"),
            RegClass::Xmm => write!(f, "xmm{n}"),
            RegClass::Ymm => write!(f, "ymm{n}"),
            RegClass::Zmm => write!(f, "zmm{n}"),
            RegClass::Mask => write!(f, "k{n}"),
            RegClass::W if n == 31 => f.write_str("wzr"),
            RegClass::W if n == 32 => f.write_str("wsp"),
            RegClass::W => write!(f, "w{n}"),
            RegClass::X if n == 31 => f.write_str("xzr"),
            RegClass::X if n == 32 => f.write_str("sp"),
            RegClass::X => write!(f, "x{n}"),
            RegClass::FpB => write!(f, "b{n}"),
            RegClass::FpH => write!(f, "h{n}"),
            RegClass::FpS => write!(f, "s{n}"),
            RegClass::FpD => write!(f, "d{n}"),
            RegClass::FpQ => write!(f, "q{n}"),
        }
    }
}

/// AArch64 base-register writeback.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Mode {
    Offset,
    /// `[x0, #8]!`
    Pre,
    /// `[x0], #8`
    Post,
}

/// A memory operand: `seg:[base + scale*index + disp]`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Mem {
    pub base: Option<Reg>,
    pub index: Option<(Reg, u8)>,
    pub disp: i64,
    pub segment: Option<Reg>,
    /// Access width in bytes; 0 when the instruction has none (`lea`).
    pub size: u8,
    /// The address, when it is a constant (absolute or rip-relative).
    pub addr: Option<u64>,
    /// AVX-512 broadcast count (`{1to16}`), 0 for none.
    pub broadcast: u8,
    /// AArch64 index extension and shift (`sxtw #2`, `lsl #3`).
    pub ext: Option<(&'static str, Option<u8>)>,
    pub mode: Mode,
}

#[derive(Clone, PartialEq, Debug)]
pub enum Operand {
    Reg(Reg),
    Mem(Mem),
    Imm(i64),
    /// A direct code address.
    Target(u64),
    /// `segment:offset` of a far transfer.
    Far(u16, u32),
    /// A constant data address (`adr`, `adrp`, literal loads).
    Addr(u64),
    /// `lsl #3`, `sxtw`: modifies the operand before it.
    Shift(&'static str, Option<u8>),
    /// Vector register with arrangement and optional lane: `v0.4s`, `v0.s[1]`.
    Vec(u8, &'static str, Option<u8>),
    /// `count` consecutive vector registers, optionally one lane of each.
    List(u8, u8, &'static str, Option<u8>),
    Float(f64),
    /// A bit mask: never read as negative.
    Bits(u64),
    /// A plain decimal immediate (bit positions, shift counts).
    Dec(i64),
    /// Condition codes, system registers, barrier kinds.
    Name(Cow<'static, str>),
}

/// Assembly dialect an [`Insn`] prints in.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Syntax {
    Intel,
    Arm,
    /// Ghidra's SLEIGH display: the operand pieces are printed one after
    /// another, separators included, exactly as the specification says.
    Sleigh,
}

fn signed_hex(f: &mut fmt::Formatter<'_>, v: i64) -> fmt::Result {
    if v < 0 {
        write!(f, "-0x{:x}", v.unsigned_abs())
    } else {
        write!(f, "0x{v:x}")
    }
}

impl fmt::Display for Mem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if matches!(
            self.base,
            Some(Reg {
                class: RegClass::X,
                ..
            })
        ) {
            return self.fmt_arm(f);
        }
        f.write_str(match self.size {
            1 => "byte ptr ",
            2 => "word ptr ",
            4 => "dword ptr ",
            6 => "fword ptr ",
            8 => "qword ptr ",
            10 => "tbyte ptr ",
            16 => "xmmword ptr ",
            32 => "ymmword ptr ",
            64 => "zmmword ptr ",
            _ => "",
        })?;
        if let Some(s) = self.segment {
            write!(f, "{s}:")?;
        }
        f.write_str("[")?;
        let mut any = false;
        if let Some(b) = self.base {
            write!(f, "{b}")?;
            any = true;
        }
        if let Some((r, scale)) = self.index {
            if any {
                f.write_str(" + ")?;
            }
            if scale > 1 {
                write!(f, "{scale}*")?;
            }
            write!(f, "{r}")?;
            any = true;
        }
        if !any {
            match self.addr {
                Some(a) if self.disp >= 0 => write!(f, "0x{a:x}")?,
                _ => signed_hex(f, self.disp)?,
            }
        } else if self.disp != 0 {
            let sign = if self.disp < 0 { '-' } else { '+' };
            write!(f, " {sign} 0x{:x}", self.disp.unsigned_abs())?;
        }
        f.write_str("]")?;
        if self.broadcast != 0 {
            write!(f, "{{1to{}}}", self.broadcast)?;
        }
        Ok(())
    }
}

impl Mem {
    fn fmt_arm(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(b) = self.base {
            write!(f, "[{b}")?;
        }
        if self.mode == Mode::Post {
            f.write_str("]")?;
        }
        if let Some((r, _)) = self.index {
            write!(f, ", {r}")?;
            if let Some((name, amount)) = self.ext {
                write!(f, ", {}", Operand::Shift(name, amount))?;
            }
        } else if self.disp != 0 || self.mode != Mode::Offset {
            f.write_str(", #")?;
            signed_hex(f, self.disp)?;
        }
        f.write_str(match self.mode {
            Mode::Offset => "]",
            Mode::Pre => "]!",
            Mode::Post => "",
        })
    }
}

impl fmt::Display for Operand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Operand::Reg(r) => r.fmt(f),
            Operand::Mem(m) => m.fmt(f),
            Operand::Imm(v) => signed_hex(f, *v),
            Operand::Target(t) => write!(f, "0x{t:x}"),
            Operand::Far(s, o) => write!(f, "0x{s:x}:0x{o:x}"),
            Operand::Addr(a) => write!(f, "0x{a:x}"),
            Operand::Shift(n, None) => f.write_str(n),
            Operand::Shift(n, Some(a)) => write!(f, "{n} #{a}"),
            Operand::Vec(n, t, None) => write!(f, "v{n}.{t}"),
            Operand::Vec(n, t, Some(l)) => write!(f, "v{n}.{t}[{l}]"),
            Operand::List(first, count, t, lane) => {
                f.write_str("{ ")?;
                for i in 0..*count {
                    let sep = if i == 0 { "" } else { ", " };
                    write!(f, "{sep}v{}.{t}", (first + i) & 31)?;
                }
                f.write_str(" }")?;
                lane.map_or(Ok(()), |l| write!(f, "[{l}]"))
            }
            Operand::Float(v) => write!(f, "#{v:.8}"),
            Operand::Bits(v) => write!(f, "#0x{v:x}"),
            Operand::Dec(v) => write!(f, "#{v}"),
            Operand::Name(n) => f.write_str(n),
        }
    }
}

/// One decoded instruction.
#[derive(Clone, PartialEq, Debug)]
pub struct Insn {
    pub addr: u64,
    pub len: u8,
    /// `lock`, `rep`, `repne`, … or empty.
    pub prefix: &'static str,
    pub mnemonic: Cow<'static, str>,
    pub ops: Vec<Operand>,
    /// AVX-512 write mask (`{k1}`) and zeroing (`{z}`).
    pub mask: Option<(u8, bool)>,
    pub syntax: Syntax,
    pub flow: Flow,
    /// Where a direct jump, branch or call goes.
    pub target: Option<u64>,
    /// Instructions in the delay slot (MIPS, SPARC, SuperH): they run
    /// before control leaves.
    pub delay: u8,
}

impl Insn {
    /// Address of the following instruction.
    pub fn next(&self) -> u64 {
        self.addr.wrapping_add(self.len as u64)
    }

    /// The constant data address this instruction refers to, if any.
    pub fn data_ref(&self) -> Option<u64> {
        self.ops.iter().find_map(|o| match o {
            Operand::Mem(m) if m.segment.map_or(true, |s| s.num < 4) => m.addr,
            Operand::Addr(a) => Some(*a),
            _ => None,
        })
    }
}

impl fmt::Display for Insn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if !self.prefix.is_empty() {
            write!(f, "{} ", self.prefix)?;
        }
        f.write_str(&self.mnemonic)?;
        if self.syntax == Syntax::Sleigh {
            if !self.ops.is_empty() {
                f.write_str(" ")?;
            }
            return self.ops.iter().try_for_each(|o| write!(f, "{o}"));
        }
        for (i, o) in self.ops.iter().enumerate() {
            f.write_str(if i == 0 { " " } else { ", " })?;
            if self.syntax == Syntax::Arm && matches!(o, Operand::Imm(_)) {
                f.write_str("#")?;
            }
            write!(f, "{o}")?;
            if let (0, Some((k, z))) = (i, self.mask) {
                write!(f, " {{k{k}}}{}", if z { " {z}" } else { "" })?;
            }
        }
        Ok(())
    }
}

/// Decode one instruction at `addr` from the start of `bytes`.
///
/// `None` means undefined, truncated, or an architecture without a decoder.
pub fn decode(arch: Arch, bytes: &[u8], addr: u64) -> Option<Insn> {
    match arch {
        Arch::X86_64 => x86::decode(bytes, addr, 64),
        Arch::X86 => x86::decode(bytes, addr, 32),
        Arch::AArch64 => a64::decode(u32::from_le_bytes(*bytes.first_chunk()?), addr),
        _ => crate::sleigh::Language::of(arch)?.decode(bytes, addr),
    }
}

/// Whether [`decode`] supports `arch`.
pub fn supported(arch: Arch) -> bool {
    matches!(arch, Arch::X86 | Arch::X86_64 | Arch::AArch64)
        || crate::sleigh::Language::of(arch).is_some()
}

/// Whether `arch` has repX's own lifter, which the decompiler and emulator
/// need. Other CPUs disassemble and analyze, but don't lift yet.
pub fn lifts(arch: Arch) -> bool {
    matches!(arch, Arch::X86 | Arch::X86_64 | Arch::AArch64)
}
