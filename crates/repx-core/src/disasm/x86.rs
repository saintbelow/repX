//! x86 / x86-64 decoder.
//!
//! Opcode maps are written the way Intel's manual lays them out: one line per
//! opcode, `mnemonic operand,operand`, with `|` separating the forms chosen by
//! the mandatory prefix (none | 66 | F3 | F2) and `#` naming a ModRM group.
//!
//! Operand codes: the first letter says where the operand lives (`E` ModRM
//! r/m, `G` ModRM reg, `V`/`W`/`H`/`U` vector reg / r/m / VEX.vvvv / r/m
//! register-only, `P`/`Q`/`N` MMX, `K*` mask registers, `B` VEX.vvvv GPR, `Z`
//! opcode low bits, `I` immediate, `J` relative, `O` absolute offset, `M`
//! memory-only), the second its width. `H` operands only exist under VEX.

use super::{Flow, Insn, Mem, Operand, Reg, RegClass};
use std::borrow::Cow;

const CC: [&str; 16] = [
    "o", "no", "b", "ae", "e", "ne", "be", "a", "s", "ns", "p", "np", "l", "ge", "le", "g",
];

#[derive(Clone, Copy, Default)]
struct Vex {
    /// 0 = 128-bit, 1 = 256-bit, 2 = 512-bit.
    len: u8,
    /// Second source; 5 bits under EVEX.
    vvvv: u8,
    evex: bool,
    mask: u8,
    zero: bool,
    bcast: bool,
}

#[derive(Clone, Copy)]
enum Rm {
    Reg(u8),
    Mem(Mem),
}

struct Dec<'a> {
    b: &'a [u8],
    pos: usize,
    bits: u8,
    addr: u64,
    op66: bool,
    ad67: bool,
    rep: u8,
    seg: Option<u8>,
    has_rex: bool,
    w: bool,
    /// ModRM.reg extension (bit 1 is EVEX.R').
    r: u8,
    x: u8,
    bb: u8,
    /// Opcode map: 0 one-byte, 1 `0F`, 2 `0F38`, 3 `0F3A`.
    map: u8,
    vex: Option<Vex>,
    op: u8,
    modrm: Option<u8>,
    rm: Option<Rm>,
    seg_used: bool,
}

impl Dec<'_> {
    fn u8(&mut self) -> Option<u8> {
        let v = *self.b.get(self.pos)?;
        self.pos += 1;
        Some(v)
    }

    fn le(&mut self, n: usize) -> Option<u64> {
        let s = self.b.get(self.pos..self.pos + n)?;
        self.pos += n;
        Some(s.iter().rev().fold(0u64, |a, &b| a << 8 | b as u64))
    }

    /// Little-endian, sign-extended.
    fn les(&mut self, n: usize) -> Option<i64> {
        let v = self.le(n)?;
        let sh = 64 - 8 * n as u32;
        Some(((v << sh) as i64) >> sh)
    }

    fn modrm(&mut self) -> Option<u8> {
        if self.modrm.is_none() {
            self.modrm = Some(self.u8()?);
        }
        self.modrm
    }

    /// Operand size in bytes for `v`-type operands.
    fn osz(&self) -> u8 {
        if self.w {
            8
        } else if self.op66 != (self.bits == 16) {
            2
        } else {
            4
        }
    }

    fn vl(&self) -> u8 {
        16 << self.vex.map_or(0, |v| v.len)
    }

    fn asz(&self) -> u8 {
        match (self.bits, self.ad67) {
            (64, false) => 8,
            (64, true) | (32, false) | (16, true) => 4,
            _ => 2,
        }
    }

    fn gpr(&self, n: u8, size: u8) -> Reg {
        match size {
            1 if !self.has_rex && self.vex.is_none() && (4..8).contains(&n) => {
                Reg::new(RegClass::Gp8High, n - 4)
            }
            1 => Reg::new(RegClass::Gp8, n),
            2 => Reg::new(RegClass::Gp16, n),
            4 => Reg::new(RegClass::Gp32, n),
            _ => Reg::new(RegClass::Gp64, n),
        }
    }

    fn vec(n: u8, size: u8) -> Operand {
        Operand::Reg(Reg::new(
            match size {
                64 => RegClass::Zmm,
                32 => RegClass::Ymm,
                _ => RegClass::Xmm,
            },
            n,
        ))
    }

    /// ModRM.reg with REX.R (and EVEX.R').
    fn reg(&mut self) -> Option<u8> {
        Some(self.modrm()? >> 3 & 7 | self.r << 3)
    }

    fn is_reg_form(&mut self) -> Option<bool> {
        Some(self.modrm()? >= 0xc0)
    }

    /// The ModRM r/m operand. `size` is the memory access width, which also
    /// scales EVEX's compressed displacement.
    fn rm(&mut self, size: u8) -> Option<Rm> {
        if let Some(rm) = self.rm {
            return Some(rm);
        }
        let m = self.modrm()?;
        let (md, low) = (m >> 6, m & 7);
        let out = if md == 3 {
            let hi = if self.vex.is_some_and(|v| v.evex) {
                self.x << 4
            } else {
                0
            };
            Rm::Reg(low | self.bb << 3 | hi)
        } else {
            let asz = self.asz();
            let class = match asz {
                8 => RegClass::Gp64,
                4 => RegClass::Gp32,
                _ => RegClass::Gp16,
            };
            let mut mem = Mem {
                base: None,
                index: None,
                disp: 0,
                segment: self.seg.map(|n| Reg::new(RegClass::Segment, n)),
                size,
                addr: None,
                broadcast: 0,
                ext: None,
                mode: super::Mode::Offset,
            };
            self.seg_used = true;
            let mut disp = [0usize, 1, if asz == 2 { 2 } else { 4 }][md as usize];
            let mut rip = false;
            if asz == 2 {
                let r = |n| Some(Reg::new(RegClass::Gp16, n));
                let (b, i) = [
                    (r(3), r(6)),
                    (r(3), r(7)),
                    (r(5), r(6)),
                    (r(5), r(7)),
                    (r(6), None),
                    (r(7), None),
                    (r(5), None),
                    (r(3), None),
                ][low as usize];
                mem.base = b;
                mem.index = i.map(|i| (i, 1));
                if md == 0 && low == 6 {
                    mem.base = None;
                    disp = 2;
                }
            } else if low == 4 {
                let s = self.u8()?;
                let mut idx = s >> 3 & 7 | self.x << 3;
                // VSIB (gathers) indexes with a vector register.
                let vsib = self.vsib();
                if let Some(v) = vsib {
                    if self.vex.is_some_and(|v| v.evex) {
                        idx |= self.vex?.vvvv & 0x10;
                    }
                    mem.index = Some((Reg::new(v, idx), 1 << (s >> 6)));
                } else if idx != 4 {
                    mem.index = Some((Reg::new(class, idx), 1 << (s >> 6)));
                }
                if s & 7 == 5 && md == 0 {
                    disp = 4;
                } else {
                    mem.base = Some(Reg::new(class, s & 7 | self.bb << 3));
                }
            } else if low == 5 && md == 0 {
                disp = 4;
                if self.bits == 64 {
                    rip = true;
                    mem.base = Some(Reg::new(
                        if asz == 8 {
                            RegClass::Ip64
                        } else {
                            RegClass::Ip32
                        },
                        0,
                    ));
                }
            } else {
                mem.base = Some(Reg::new(class, low | self.bb << 3));
            }
            if disp > 0 {
                mem.disp = self.les(disp)?;
            }
            if let Some(v) = self.vex.filter(|v| v.evex) {
                let mut n = size.max(1) as i64;
                if v.bcast {
                    let el = if self.w { 8 } else { 4 };
                    mem.broadcast = size / el;
                    mem.size = el;
                    n = el as i64;
                }
                if disp == 1 {
                    mem.disp *= n;
                }
            }
            if !rip && mem.base.is_none() && mem.index.is_none() {
                let mask = if asz == 8 {
                    u64::MAX
                } else {
                    (1u64 << (asz as u32 * 8)) - 1
                };
                mem.addr = Some(mem.disp as u64 & mask);
            }
            Rm::Mem(mem)
        };
        self.rm = Some(out);
        self.rm
    }

    fn vsib(&self) -> Option<RegClass> {
        self.vex?;
        if !(0x90..=0x93).contains(&self.op) || self.map != 2 {
            return None;
        }
        // 90/92: dword indices; 91/93: qword. Index width follows VL except
        // when dword indices drive qword elements (half) or the reverse.
        let vl = self.vl();
        let idx = if self.op & 1 == 0 && self.w {
            (vl / 2).max(16)
        } else {
            vl
        };
        Some(match idx {
            64 => RegClass::Zmm,
            32 => RegClass::Ymm,
            _ => RegClass::Xmm,
        })
    }

    fn imm(&mut self, size: u8, osz: u8) -> Option<Operand> {
        let v = self.les(size as usize)?;
        // Printed at operand width: a 32-bit immediate in a 32-bit
        // instruction is not sign-extended, one in a 64-bit instruction is.
        Some(Operand::Imm(match osz {
            2 if size == 2 => v & 0xffff,
            4 if size == 4 => v & 0xffff_ffff,
            _ => v,
        }))
    }

    fn operand(&mut self, code: &str) -> Option<Operand> {
        let osz = self.osz();
        let yz = if self.w { 8 } else { 4 };
        let c = code.as_bytes();
        let (kind, ty) = (c[0], *c.get(1).unwrap_or(&0));
        let vl = self.vl();
        // Width implied by the type letter.
        let width = match ty {
            b'b' => 1,
            b'w' => 2,
            b'd' => 4,
            b'q' => 8,
            b'v' => osz,
            b'z' => osz.min(4),
            b'y' => yz,
            b'a' => {
                if self.bits == 64 {
                    8
                } else {
                    self.bits / 8
                }
            }
            b's' => {
                if self.bits == 64 && osz != 2 {
                    8
                } else {
                    osz
                }
            }
            b't' => 10,
            b'f' => 6,
            b'o' => 16,
            b'x' => vl,
            b'h' => vl / 2,
            b'e' => vl / 4,
            b'g' => vl / 8,
            _ => 0,
        };
        Some(match kind {
            b'E' | b'R' => match self.rm(width)? {
                Rm::Reg(n) => Operand::Reg(self.gpr(n & 15, width)),
                Rm::Mem(_) if kind == b'R' => return None,
                Rm::Mem(m) => Operand::Mem(m),
            },
            // Register form is 32-bit (or 64), memory form is the type.
            b'X' => match self.rm(width)? {
                Rm::Reg(n) => Operand::Reg(self.gpr(n & 15, 4)),
                Rm::Mem(m) => Operand::Mem(m),
            },
            b'M' => match self.rm(width)? {
                Rm::Reg(_) => return None,
                Rm::Mem(m) => Operand::Mem(m),
            },
            b'G' => {
                let n = self.reg()?;
                Operand::Reg(self.gpr(n & 15, width))
            }
            b'B' => Operand::Reg(self.gpr(self.vex?.vvvv & 15, width)),
            b'Z' => {
                let n = self.op & 7 | self.bb << 3;
                Operand::Reg(self.gpr(n, width))
            }
            b'V' => {
                let n = self.reg()?;
                Self::vec(n, width)
            }
            b'H' => Self::vec(self.vex?.vvvv, width),
            b'W' | b'U' => match self.rm(width)? {
                Rm::Reg(n) => Self::vec(n, width),
                Rm::Mem(_) if kind == b'U' => return None,
                Rm::Mem(m) => Operand::Mem(m),
            },
            b'L' => Self::vec(
                self.u8()? >> 4 & if self.bits == 64 { 15 } else { 7 },
                width,
            ),
            b'P' => Operand::Reg(Reg::new(RegClass::Mmx, self.modrm()? >> 3 & 7)),
            b'Q' | b'N' => match self.rm(width)? {
                Rm::Reg(n) => Operand::Reg(Reg::new(RegClass::Mmx, n & 7)),
                Rm::Mem(_) if kind == b'N' => return None,
                Rm::Mem(m) => Operand::Mem(m),
            },
            b'K' => Operand::Reg(Reg::new(
                RegClass::Mask,
                match ty {
                    b'g' => self.reg()? & 7,
                    b'h' => self.vex?.vvvv & 7,
                    _ => match self.rm([1, 2, 4, 8][(c[2] - b'0') as usize])? {
                        Rm::Reg(n) => n & 7,
                        Rm::Mem(m) => return Some(Operand::Mem(m)),
                    },
                },
            )),
            b'I' => match ty {
                b'b' => Operand::Imm(self.u8()? as i64),
                b's' => {
                    let v = self.les(1)?;
                    Operand::Imm(v)
                }
                b'w' => Operand::Imm(self.le(2)? as i64),
                // `push imm32` sign-extends to the stack width.
                b'p' => self.imm(
                    osz.min(4),
                    if self.bits == 64 && osz != 2 { 8 } else { osz },
                )?,
                b'v' if osz == 8 => Operand::Imm(self.les(8)?),
                _ => self.imm(osz.min(4), osz)?,
            },
            b'J' => {
                let n = if ty == b'b' {
                    1
                } else if self.bits != 64 && osz == 2 {
                    2
                } else {
                    4
                };
                let rel = self.les(n)?;
                let t = self
                    .addr
                    .wrapping_add(self.pos as u64)
                    .wrapping_add(rel as u64);
                Operand::Target(match self.bits {
                    64 => t,
                    _ if osz == 2 => t & 0xffff,
                    _ => t & 0xffff_ffff,
                })
            }
            b'O' => {
                let a = self.le(self.asz() as usize)?;
                self.seg_used = true;
                Operand::Mem(Mem {
                    base: None,
                    index: None,
                    disp: a as i64,
                    segment: self.seg.map(|n| Reg::new(RegClass::Segment, n)),
                    size: width,
                    addr: Some(a),
                    broadcast: 0,
                    ext: None,
                    mode: super::Mode::Offset,
                })
            }
            b'S' => {
                let n = self.modrm()? >> 3 & 7;
                if n > 5 {
                    return None;
                }
                Operand::Reg(Reg::new(RegClass::Segment, n))
            }
            b'C' => Operand::Reg(Reg::new(RegClass::Control, self.reg()?)),
            b'D' => Operand::Reg(Reg::new(RegClass::Debug, self.reg()?)),
            b'F' => {
                let off = self.le(osz.min(4) as usize)? as u32;
                Operand::Far(self.le(2)? as u16, off)
            }
            b'1' => Operand::Imm(1),
            // Fixed registers, lowercase: `al`, `cl`, `dx`, `rA` (by size).
            b'a' => Operand::Reg(Reg::new(RegClass::Gp8, 0)),
            b'c' => Operand::Reg(Reg::new(RegClass::Gp8, 1)),
            b'd' => Operand::Reg(Reg::new(RegClass::Gp16, 2)),
            b'r' => Operand::Reg(self.gpr(0, if ty == b'z' { osz.min(4) } else { osz })),
            b's' => Operand::Reg(Reg::new(RegClass::Segment, ty - b'0')),
            // String operands: `y` is es:[rdi], `x` is ds:[rsi].
            b'y' | b'x' => {
                let class = match self.asz() {
                    8 => RegClass::Gp64,
                    4 => RegClass::Gp32,
                    _ => RegClass::Gp16,
                };
                let (reg, seg) = if kind == b'y' {
                    (7, Some(0))
                } else {
                    self.seg_used = true;
                    (6, self.seg)
                };
                Operand::Mem(Mem {
                    base: Some(Reg::new(class, reg)),
                    index: None,
                    disp: 0,
                    segment: seg.map(|n| Reg::new(RegClass::Segment, n)),
                    size: width,
                    addr: None,
                    broadcast: 0,
                    ext: None,
                    mode: super::Mode::Offset,
                })
            }
            _ => return None,
        })
    }
}

/// ModRM groups: one entry per ModRM.reg. An entry with a space carries its
/// own operands; otherwise the opcode line's operands apply.
fn group(name: &str, reg: u8, mem: bool, rm: u8, pfx: usize) -> &'static str {
    let t: [&'static str; 8] = match name {
        "1" => ["add", "or", "adc", "sbb", "and", "sub", "xor", "cmp"],
        "2" => ["rol", "ror", "rcl", "rcr", "shl", "shr", "shl", "sar"],
        "3b" => [
            "test Eb,Is",
            "test Eb,Is",
            "not",
            "neg",
            "mul",
            "imul",
            "div",
            "idiv",
        ],
        "3v" => [
            "test Ev,Iz",
            "test Ev,Iz",
            "not",
            "neg",
            "mul",
            "imul",
            "div",
            "idiv",
        ],
        "4" => ["inc", "dec", "", "", "", "", "", ""],
        "5" => [
            "inc Ev",
            "dec Ev",
            "call Ea",
            if mem { "call Mf" } else { "" },
            "jmp Ea",
            if mem { "jmp Mf" } else { "" },
            "push Es",
            "",
        ],
        "6" => [
            "sldt Xw", "str Xw", "lldt Ew", "ltr Ew", "verr Ew", "verw Ew", "", "",
        ],
        "7" if mem => [
            "sgdt M",
            "sidt M",
            "lgdt M",
            "lidt M",
            "smsw Mw",
            "",
            "lmsw Mw",
            "invlpg Mb",
        ],
        "7" => {
            return match (reg, rm) {
                (0, 1) => "vmcall",
                (0, 2) => "vmlaunch",
                (0, 3) => "vmresume",
                (0, 4) => "vmxoff",
                (1, 0) => "monitor",
                (1, 1) => "mwait",
                (1, 2) => "clac",
                (1, 3) => "stac",
                (1, 7) => "encls",
                (2, 0) => "xgetbv",
                (2, 1) => "xsetbv",
                (2, 4) => "vmfunc",
                (2, 5) => "xend",
                (2, 6) => "xtest",
                (2, 7) => "enclu",
                (4, _) => "smsw Ev",
                (6, _) => "lmsw Ew",
                (7, 0) => "swapgs",
                (7, 1) => "rdtscp",
                (7, 2) => "monitorx",
                (7, 3) => "mwaitx",
                (7, 4) => "clzero",
                _ => "",
            }
        }
        "8" => ["", "", "", "", "bt", "bts", "btr", "btc"],
        "9" if mem => [
            "",
            "cmpxchg8b Mq",
            "",
            "xrstors M",
            "xsavec M",
            "xsaves M",
            "vmptrld Mq",
            "vmptrst Mq",
        ],
        "9" => [
            "",
            "",
            "",
            "",
            "",
            "",
            "rdrand Ev",
            if pfx == 2 { "rdpid Ea" } else { "rdseed Ev" },
        ],
        "11b" => [
            "mov",
            "",
            "",
            "",
            "",
            "",
            "",
            if !mem && rm == 0 { "xabort Ib" } else { "" },
        ],
        "11v" => [
            "mov",
            "",
            "",
            "",
            "",
            "",
            "",
            if !mem && rm == 0 { "xbegin Jz" } else { "" },
        ],
        "12" if !mem => ["", "", "psrlw", "", "psraw", "", "psllw", ""],
        "13" if !mem => ["", "", "psrld", "", "psrad", "", "pslld", ""],
        "14" if !mem => [
            "",
            "",
            "psrlq",
            if pfx == 1 { "psrldq" } else { "" },
            "",
            "",
            "psllq",
            if pfx == 1 { "pslldq" } else { "" },
        ],
        "15" if mem => match pfx {
            0 => [
                "fxsave M",
                "fxrstor M",
                "ldmxcsr Md",
                "stmxcsr Md",
                "xsave M",
                "xrstor M",
                "xsaveopt M",
                "clflush Mb",
            ],
            1 => ["", "", "", "", "", "", "clwb Mb", "clflushopt Mb"],
            _ => [""; 8],
        },
        "15" => match pfx {
            0 => ["", "", "", "", "", "lfence", "mfence", "sfence"],
            2 => [
                "rdfsbase Ey",
                "rdgsbase Ey",
                "wrfsbase Ey",
                "wrgsbase Ey",
                "",
                "incsspq Ey",
                "",
                "",
            ],
            _ => [""; 8],
        },
        "16" if mem => [
            "prefetchnta",
            "prefetcht0",
            "prefetcht1",
            "prefetcht2",
            "nop Ev",
            "nop Ev",
            "nop Ev",
            "nop Ev",
        ],
        "16" => ["nop Ev"; 8],
        "17" => ["", "blsr", "blsmsk", "blsi", "", "", "", ""],
        "P" if mem => [
            "prefetch",
            "prefetchw",
            "prefetchwt1",
            "prefetch",
            "prefetch",
            "prefetch",
            "prefetch",
            "prefetch",
        ],
        _ => [""; 8],
    };
    t[reg as usize]
}

/// One-byte opcodes.
fn map0(op: u8, bits: u8) -> &'static str {
    let long = bits == 64;
    match op {
        0x27 if !long => "daa",
        0x2f if !long => "das",
        0x37 if !long => "aaa",
        0x3f if !long => "aas",
        0x00..=0x3f => match op & 7 {
            0 => "$ Eb,Gb",
            1 => "$ Ev,Gv",
            2 => "$ Gb,Eb",
            3 => "$ Gv,Ev",
            4 => "$ al,Is",
            5 => "$ rA,Iz",
            6 | 7 if long => "",
            _ => match op {
                0x06 => "push s0",
                0x07 => "pop s0",
                0x0e => "push s1",
                0x16 => "push s2",
                0x17 => "pop s2",
                0x1e => "push s3",
                0x1f => "pop s3",
                _ => "",
            },
        },
        0x40..=0x47 if !long => "inc Zv",
        0x48..=0x4f if !long => "dec Zv",
        0x50..=0x57 => "push Zs",
        0x58..=0x5f => "pop Zs",
        0x60 if !long => "pushal",
        0x61 if !long => "popal",
        0x62 if !long => "bound Gv,Mv",
        0x63 if long => "movsxd Gv,Ed",
        0x63 => "arpl Ew,Gw",
        0x68 => "push Ip",
        0x69 => "imul Gv,Ev,Iz",
        0x6a => "push Is",
        0x6b => "imul Gv,Ev,Is",
        0x6c => "insb yb,dx",
        0x6d => "ins~ yz,dx",
        0x6e => "outsb dx,xb",
        0x6f => "outs~ dx,xz",
        0x70..=0x7f => "j? Jb",
        0x80 => "#1 Eb,Is",
        0x81 => "#1 Ev,Iz",
        0x82 if !long => "#1 Eb,Is",
        0x83 => "#1 Ev,Is",
        0x84 => "test Eb,Gb",
        0x85 => "test Ev,Gv",
        0x86 => "xchg Eb,Gb",
        0x87 => "xchg Ev,Gv",
        0x88 => "mov Eb,Gb",
        0x89 => "mov Ev,Gv",
        0x8a => "mov Gb,Eb",
        0x8b => "mov Gv,Ev",
        0x8c => "mov Xw,Sw",
        0x8d => "lea Gv,M",
        0x8e => "mov Sw,Xw",
        0x8f => "pop Es",
        0x90..=0x97 => "xchg rA,Zv",
        0x98 => "cbw",
        0x99 => "cwd",
        0x9a if !long => "call Fp",
        0x9b => "wait",
        0x9c => "pushf",
        0x9d => "popf",
        0x9e => "sahf",
        0x9f => "lahf",
        0xa0 => "mov al,Ob",
        0xa1 => "mov rA,Ov",
        0xa2 => "mov Ob,al",
        0xa3 => "mov Ov,rA",
        0xa4 => "movsb yb,xb",
        0xa5 => "movs~ yv,xv",
        0xa6 => "cmpsb xb,yb",
        0xa7 => "cmps~ xv,yv",
        0xa8 => "test al,Is",
        0xa9 => "test rA,Iz",
        0xaa => "stosb yb,al",
        0xab => "stos~ yv,rA",
        0xac => "lodsb al,xb",
        0xad => "lods~ rA,xv",
        0xae => "scasb al,yb",
        0xaf => "scas~ rA,yv",
        0xb0..=0xb7 => "mov Zb,Is",
        0xb8..=0xbf => "mov Zv,Iv",
        0xc0 => "#2 Eb,Ib",
        0xc1 => "#2 Ev,Ib",
        0xc2 => "ret Iw",
        0xc3 => "ret",
        0xc4 => "les Gv,Mf",
        0xc5 => "lds Gv,Mf",
        0xc6 => "#11b Eb,Is",
        0xc7 => "#11v Ev,Iz",
        0xc8 => "enter Iw,Is",
        0xc9 => "leave",
        0xca => "retf Iw",
        0xcb => "retf",
        0xcc => "int3",
        0xcd => "int Ib",
        0xce if !long => "into",
        0xcf => "iret",
        0xd0 => "#2 Eb",
        0xd1 => "#2 Ev",
        0xd2 => "#2 Eb,cl",
        0xd3 => "#2 Ev,cl",
        0xd4 if !long => "aam Ib",
        0xd5 if !long => "aad Ib",
        0xd6 if !long => "salc",
        0xd7 => "xlatb",
        0xe0 => "loopne Jb",
        0xe1 => "loope Jb",
        0xe2 => "loop Jb",
        0xe3 => "jcxz Jb",
        0xe4 => "in al,Ib",
        0xe5 => "in rz,Ib",
        0xe6 => "out Ib,al",
        0xe7 => "out Ib,rz",
        0xe8 => "call Jz",
        0xe9 => "jmp Jz",
        0xea if !long => "jmp Fp",
        0xeb => "jmp Jb",
        0xec => "in al,dx",
        0xed => "in rz,dx",
        0xee => "out dx,al",
        0xef => "out dx,rz",
        0xf1 => "int1",
        0xf4 => "hlt",
        0xf5 => "cmc",
        0xf6 => "#3b Eb",
        0xf7 => "#3v Ev",
        0xf8 => "clc",
        0xf9 => "stc",
        0xfa => "cli",
        0xfb => "sti",
        0xfc => "cld",
        0xfd => "std",
        0xfe => "#4 Eb",
        0xff => "#5",
        _ => "",
    }
}

/// `0F xx`.
fn map1(op: u8, long: bool) -> &'static str {
    match op {
        0x00 => "#6",
        0x01 => "#7",
        0x02 => "lar Gv,Ew",
        0x03 => "lsl Gv,Ew",
        0x05 => "syscall",
        0x06 => "clts",
        0x07 => "sysret",
        0x08 => "invd",
        0x09 => "wbinvd",
        0x0b => "ud2",
        0x0d => "#P Mb",
        0x10 => "movups Vx,Wx|movupd Vx,Wx|movss Vo,Ho,Wd|movsd Vo,Ho,Wq",
        0x11 => "movups Wx,Vx|movupd Wx,Vx|movss Wd,Ho,Vo|movsd Wq,Ho,Vo",
        0x12 => "movlps Vo,Ho,Wq|movlpd Vo,Ho,Mq|movsldup Vx,Wx|movddup Vx,WD",
        0x13 => "movlps Mq,Vo|movlpd Mq,Vo||",
        0x14 => "unpcklps Vx,Hx,Wx|unpcklpd Vx,Hx,Wx||",
        0x15 => "unpckhps Vx,Hx,Wx|unpckhpd Vx,Hx,Wx||",
        0x16 => "movhps Vo,Ho,Wq|movhpd Vo,Ho,Mq|movshdup Vx,Wx|",
        0x17 => "movhps Mq,Vo|movhpd Mq,Vo||",
        0x18 => "#16 Mb",
        0x19..=0x1d | 0x1f => "nop Ev",
        0x1e => "nop Ev",
        0x20 => "mov Ra,Cd",
        0x21 => "mov Ra,Dd",
        0x22 => "mov Cd,Ra",
        0x23 => "mov Dd,Ra",
        0x28 => "movaps Vx,Wx|movapd Vx,Wx||",
        0x29 => "movaps Wx,Vx|movapd Wx,Vx||",
        0x2a => "cvtpi2ps Vo,Qq|cvtpi2pd Vo,Qq|cvtsi2ss Vo,Ho,Ey|cvtsi2sd Vo,Ho,Ey",
        0x2b => "movntps Mx,Vx|movntpd Mx,Vx||",
        0x2c => "cvttps2pi Pq,Wq|cvttpd2pi Pq,Wo|cvttss2si Gy,Wd|cvttsd2si Gy,Wq",
        0x2d => "cvtps2pi Pq,Wq|cvtpd2pi Pq,Wo|cvtss2si Gy,Wd|cvtsd2si Gy,Wq",
        0x2e => "ucomiss Vo,Wd|ucomisd Vo,Wq||",
        0x2f => "comiss Vo,Wd|comisd Vo,Wq||",
        0x30 => "wrmsr",
        0x31 => "rdtsc",
        0x32 => "rdmsr",
        0x33 => "rdpmc",
        0x34 => "sysenter",
        0x35 => "sysexit",
        0x37 => "getsec",
        0x40..=0x4f => "cmov? Gv,Ev",
        0x50 => "movmskps Gd,Ux|movmskpd Gd,Ux||",
        0x51 => "sqrtps Vx,Wx|sqrtpd Vx,Wx|sqrtss Vo,Ho,Wd|sqrtsd Vo,Ho,Wq",
        0x52 => "rsqrtps Vx,Wx||rsqrtss Vo,Ho,Wd|",
        0x53 => "rcpps Vx,Wx||rcpss Vo,Ho,Wd|",
        0x54 => "andps Vx,Hx,Wx|andpd Vx,Hx,Wx||",
        0x55 => "andnps Vx,Hx,Wx|andnpd Vx,Hx,Wx||",
        0x56 => "orps Vx,Hx,Wx|orpd Vx,Hx,Wx||",
        0x57 => "xorps Vx,Hx,Wx|xorpd Vx,Hx,Wx||",
        0x58 => "addps Vx,Hx,Wx|addpd Vx,Hx,Wx|addss Vo,Ho,Wd|addsd Vo,Ho,Wq",
        0x59 => "mulps Vx,Hx,Wx|mulpd Vx,Hx,Wx|mulss Vo,Ho,Wd|mulsd Vo,Ho,Wq",
        0x5a => "cvtps2pd Vx,Wh|cvtpd2ps Vh,Wx|cvtss2sd Vo,Ho,Wd|cvtsd2ss Vo,Ho,Wq",
        0x5b => "cvtdq2ps Vx,Wx|cvtps2dq Vx,Wx|cvttps2dq Vx,Wx|",
        0x5c => "subps Vx,Hx,Wx|subpd Vx,Hx,Wx|subss Vo,Ho,Wd|subsd Vo,Ho,Wq",
        0x5d => "minps Vx,Hx,Wx|minpd Vx,Hx,Wx|minss Vo,Ho,Wd|minsd Vo,Ho,Wq",
        0x5e => "divps Vx,Hx,Wx|divpd Vx,Hx,Wx|divss Vo,Ho,Wd|divsd Vo,Ho,Wq",
        0x5f => "maxps Vx,Hx,Wx|maxpd Vx,Hx,Wx|maxss Vo,Ho,Wd|maxsd Vo,Ho,Wq",
        0x60 => "punpcklbw Pq,Qd|punpcklbw Vx,Hx,Wx||",
        0x61 => "punpcklwd Pq,Qd|punpcklwd Vx,Hx,Wx||",
        0x62 => "punpckldq Pq,Qd|punpckldq Vx,Hx,Wx||",
        0x63 => "packsswb Pq,Qq|packsswb Vx,Hx,Wx||",
        0x64 => "pcmpgtb Pq,Qq|pcmpgtb Vx,Hx,Wx||",
        0x65 => "pcmpgtw Pq,Qq|pcmpgtw Vx,Hx,Wx||",
        0x66 => "pcmpgtd Pq,Qq|pcmpgtd Vx,Hx,Wx||",
        0x67 => "packuswb Pq,Qq|packuswb Vx,Hx,Wx||",
        0x68 => "punpckhbw Pq,Qq|punpckhbw Vx,Hx,Wx||",
        0x69 => "punpckhwd Pq,Qq|punpckhwd Vx,Hx,Wx||",
        0x6a => "punpckhdq Pq,Qq|punpckhdq Vx,Hx,Wx||",
        0x6b => "packssdw Pq,Qq|packssdw Vx,Hx,Wx||",
        0x6c => "|punpcklqdq Vx,Hx,Wx||",
        0x6d => "|punpckhqdq Vx,Hx,Wx||",
        0x6e => "mov^ Pq,Ey|mov^ Vo,Ey||",
        0x6f => "movq Pq,Qq|movdqa Vx,Wx|movdqu Vx,Wx|",
        0x70 => "pshufw Pq,Qq,Ib|pshufd Vx,Wx,Ib|pshufhw Vx,Wx,Ib|pshuflw Vx,Wx,Ib",
        0x71 => "#12 Nq,Ib|#12 Hx,Ux,Ib||",
        0x72 => "#13 Nq,Ib|#13 Hx,Ux,Ib||",
        0x73 => "#14 Nq,Ib|#14 Hx,Ux,Ib||",
        0x74 => "pcmpeqb Pq,Qq|pcmpeqb Vx,Hx,Wx||",
        0x75 => "pcmpeqw Pq,Qq|pcmpeqw Vx,Hx,Wx||",
        0x76 => "pcmpeqd Pq,Qq|pcmpeqd Vx,Hx,Wx||",
        0x77 => "emms|||",
        0x78 => "vmread Ea,Ga|||",
        0x79 => "vmwrite Ga,Ea|||",
        0x7c => "|haddpd Vx,Hx,Wx||haddps Vx,Hx,Wx",
        0x7d => "|hsubpd Vx,Hx,Wx||hsubps Vx,Hx,Wx",
        0x7e => "mov^ Ey,Pq|mov^ Ey,Vo|movq Vo,Wq|",
        0x7f => "movq Qq,Pq|movdqa Wx,Vx|movdqu Wx,Vx|",
        0x80..=0x8f => "j? Jz",
        0x90..=0x9f => "set? Eb",
        0xa0 => "push s4",
        0xa1 => "pop s4",
        0xa2 => "cpuid",
        0xa3 => "bt Ev,Gv",
        0xa4 => "shld Ev,Gv,Ib",
        0xa5 => "shld Ev,Gv,cl",
        0xa8 => "push s5",
        0xa9 => "pop s5",
        0xaa => "rsm",
        0xab => "bts Ev,Gv",
        0xac => "shrd Ev,Gv,Ib",
        0xad => "shrd Ev,Gv,cl",
        0xae => "#15",
        0xaf => "imul Gv,Ev",
        0xb0 => "cmpxchg Eb,Gb",
        0xb1 => "cmpxchg Ev,Gv",
        0xb2 => "lss Gv,Mf",
        0xb3 => "btr Ev,Gv",
        0xb4 => "lfs Gv,Mf",
        0xb5 => "lgs Gv,Mf",
        0xb6 => "movzx Gv,Eb",
        0xb7 => "movzx Gv,Ew",
        0xb8 => "||popcnt Gv,Ev|",
        0xb9 => "ud1 Gv,Ev",
        0xba => "#8 Ev,Ib",
        0xbb => "btc Ev,Gv",
        0xbc => "bsf Gv,Ev|bsf Gv,Ev|tzcnt Gv,Ev|bsf Gv,Ev",
        0xbd => "bsr Gv,Ev|bsr Gv,Ev|lzcnt Gv,Ev|bsr Gv,Ev",
        0xbe => "movsx Gv,Eb",
        0xbf => "movsx Gv,Ew",
        0xc0 => "xadd Eb,Gb",
        0xc1 => "xadd Ev,Gv",
        0xc2 => "cmp%ps Vx,Hx,Wx|cmp%pd Vx,Hx,Wx|cmp%ss Vo,Ho,Wd|cmp%sd Vo,Ho,Wq",
        0xc3 => "movnti My,Gy|||",
        0xc4 => "pinsrw Pq,Xw,Ib|pinsrw Vo,Ho,Xw,Ib||",
        0xc5 => "pextrw Gd,Nq,Ib|pextrw Gd,Uo,Ib||",
        0xc6 => "shufps Vx,Hx,Wx,Ib|shufpd Vx,Hx,Wx,Ib||",
        0xc7 => "#9",
        0xc8..=0xcf => "bswap Zv",
        0xd0 => "|addsubpd Vx,Hx,Wx||addsubps Vx,Hx,Wx",
        0xd1 => "psrlw Pq,Qq|psrlw Vx,Hx,Wo||",
        0xd2 => "psrld Pq,Qq|psrld Vx,Hx,Wo||",
        0xd3 => "psrlq Pq,Qq|psrlq Vx,Hx,Wo||",
        0xd4 => "paddq Pq,Qq|paddq Vx,Hx,Wx||",
        0xd5 => "pmullw Pq,Qq|pmullw Vx,Hx,Wx||",
        0xd6 => "|movq Wq,Vo|movq2dq Vo,Nq|movdq2q Pq,Uo",
        0xd7 => "pmovmskb Gd,Nq|pmovmskb Gd,Ux||",
        0xd8 => "psubusb Pq,Qq|psubusb Vx,Hx,Wx||",
        0xd9 => "psubusw Pq,Qq|psubusw Vx,Hx,Wx||",
        0xda => "pminub Pq,Qq|pminub Vx,Hx,Wx||",
        0xdb => "pand Pq,Qq|pand Vx,Hx,Wx||",
        0xdc => "paddusb Pq,Qq|paddusb Vx,Hx,Wx||",
        0xdd => "paddusw Pq,Qq|paddusw Vx,Hx,Wx||",
        0xde => "pmaxub Pq,Qq|pmaxub Vx,Hx,Wx||",
        0xdf => "pandn Pq,Qq|pandn Vx,Hx,Wx||",
        0xe0 => "pavgb Pq,Qq|pavgb Vx,Hx,Wx||",
        0xe1 => "psraw Pq,Qq|psraw Vx,Hx,Wo||",
        0xe2 => "psrad Pq,Qq|psrad Vx,Hx,Wo||",
        0xe3 => "pavgw Pq,Qq|pavgw Vx,Hx,Wx||",
        0xe4 => "pmulhuw Pq,Qq|pmulhuw Vx,Hx,Wx||",
        0xe5 => "pmulhw Pq,Qq|pmulhw Vx,Hx,Wx||",
        0xe6 => "|cvttpd2dq Vh,Wx|cvtdq2pd Vx,Wh|cvtpd2dq Vh,Wx",
        0xe7 => "movntq Mq,Pq|movntdq Mx,Vx||",
        0xe8 => "psubsb Pq,Qq|psubsb Vx,Hx,Wx||",
        0xe9 => "psubsw Pq,Qq|psubsw Vx,Hx,Wx||",
        0xea => "pminsw Pq,Qq|pminsw Vx,Hx,Wx||",
        0xeb => "por Pq,Qq|por Vx,Hx,Wx||",
        0xec => "paddsb Pq,Qq|paddsb Vx,Hx,Wx||",
        0xed => "paddsw Pq,Qq|paddsw Vx,Hx,Wx||",
        0xee => "pmaxsw Pq,Qq|pmaxsw Vx,Hx,Wx||",
        0xef => "pxor Pq,Qq|pxor Vx,Hx,Wx||",
        0xf0 => "|||lddqu Vx,Mx",
        0xf1 => "psllw Pq,Qq|psllw Vx,Hx,Wo||",
        0xf2 => "pslld Pq,Qq|pslld Vx,Hx,Wo||",
        0xf3 => "psllq Pq,Qq|psllq Vx,Hx,Wo||",
        0xf4 => "pmuludq Pq,Qq|pmuludq Vx,Hx,Wx||",
        0xf5 => "pmaddwd Pq,Qq|pmaddwd Vx,Hx,Wx||",
        0xf6 => "psadbw Pq,Qq|psadbw Vx,Hx,Wx||",
        0xf7 => "maskmovq Pq,Nq|maskmovdqu Vo,Uo||",
        0xf8 => "psubb Pq,Qq|psubb Vx,Hx,Wx||",
        0xf9 => "psubw Pq,Qq|psubw Vx,Hx,Wx||",
        0xfa => "psubd Pq,Qq|psubd Vx,Hx,Wx||",
        0xfb => "psubq Pq,Qq|psubq Vx,Hx,Wx||",
        0xfc => "paddb Pq,Qq|paddb Vx,Hx,Wx||",
        0xfd => "paddw Pq,Qq|paddw Vx,Hx,Wx||",
        0xfe => "paddd Pq,Qq|paddd Vx,Hx,Wx||",
        0xff if long => "ud0 Gv,Ev",
        0xff => "ud0 Gv,Ev",
        _ => "",
    }
}

/// `0F 38 xx`. Names starting with `v`, or marked `=`, exist only under VEX.
fn map2(op: u8, vex: bool) -> &'static str {
    match op {
        0x00 => "pshufb Pq,Qq|pshufb Vx,Hx,Wx||",
        0x01 => "phaddw Pq,Qq|phaddw Vx,Hx,Wx||",
        0x02 => "phaddd Pq,Qq|phaddd Vx,Hx,Wx||",
        0x03 => "phaddsw Pq,Qq|phaddsw Vx,Hx,Wx||",
        0x04 => "pmaddubsw Pq,Qq|pmaddubsw Vx,Hx,Wx||",
        0x05 => "phsubw Pq,Qq|phsubw Vx,Hx,Wx||",
        0x06 => "phsubd Pq,Qq|phsubd Vx,Hx,Wx||",
        0x07 => "phsubsw Pq,Qq|phsubsw Vx,Hx,Wx||",
        0x08 => "psignb Pq,Qq|psignb Vx,Hx,Wx||",
        0x09 => "psignw Pq,Qq|psignw Vx,Hx,Wx||",
        0x0a => "psignd Pq,Qq|psignd Vx,Hx,Wx||",
        0x0b => "pmulhrsw Pq,Qq|pmulhrsw Vx,Hx,Wx||",
        0x0c => "|vpermilps Vx,Hx,Wx||",
        0x0d => "|vpermilpd Vx,Hx,Wx||",
        0x0e => "|vtestps Vx,Wx||",
        0x0f => "|vtestpd Vx,Wx||",
        0x10 if !vex => "|pblendvb Vo,Wo,xmm0||",
        0x13 => "|vcvtph2ps Vx,Wh||",
        0x14 if !vex => "|blendvps Vo,Wo,xmm0||",
        0x15 if !vex => "|blendvpd Vo,Wo,xmm0||",
        0x16 => "|vpermps Vx,Hx,Wx||",
        0x17 => "|ptest Vx,Wx||",
        0x18 => "|vbroadcastss Vx,Wd||",
        0x19 => "|vbroadcastsd Vx,Wq||",
        0x1a => "|vbroadcastf128 Vx,Mo||",
        0x1c => "pabsb Pq,Qq|pabsb Vx,Wx||",
        0x1d => "pabsw Pq,Qq|pabsw Vx,Wx||",
        0x1e => "pabsd Pq,Qq|pabsd Vx,Wx||",
        0x20 => "|pmovsxbw Vx,Wh||",
        0x21 => "|pmovsxbd Vx,We||",
        0x22 => "|pmovsxbq Vx,Wg||",
        0x23 => "|pmovsxwd Vx,Wh||",
        0x24 => "|pmovsxwq Vx,We||",
        0x25 => "|pmovsxdq Vx,Wh||",
        0x28 => "|pmuldq Vx,Hx,Wx||",
        0x29 => "|pcmpeqq Vx,Hx,Wx||",
        0x2a => "|movntdqa Vx,Mx||",
        0x2b => "|packusdw Vx,Hx,Wx||",
        0x2c => "|vmaskmovps Vx,Hx,Mx||",
        0x2d => "|vmaskmovpd Vx,Hx,Mx||",
        0x2e => "|vmaskmovps Mx,Hx,Vx||",
        0x2f => "|vmaskmovpd Mx,Hx,Vx||",
        0x30 => "|pmovzxbw Vx,Wh||",
        0x31 => "|pmovzxbd Vx,We||",
        0x32 => "|pmovzxbq Vx,Wg||",
        0x33 => "|pmovzxwd Vx,Wh||",
        0x34 => "|pmovzxwq Vx,We||",
        0x35 => "|pmovzxdq Vx,Wh||",
        0x36 => "|vpermd Vx,Hx,Wx||",
        0x37 => "|pcmpgtq Vx,Hx,Wx||",
        0x38 => "|pminsb Vx,Hx,Wx||",
        0x39 => "|pminsd Vx,Hx,Wx||",
        0x3a => "|pminuw Vx,Hx,Wx||",
        0x3b => "|pminud Vx,Hx,Wx||",
        0x3c => "|pmaxsb Vx,Hx,Wx||",
        0x3d => "|pmaxsd Vx,Hx,Wx||",
        0x3e => "|pmaxuw Vx,Hx,Wx||",
        0x3f => "|pmaxud Vx,Hx,Wx||",
        0x40 => "|pmulld Vx,Hx,Wx||",
        0x41 => "|phminposuw Vo,Wo||",
        0x45 => "|vpsrlv^ Vx,Hx,Wx||",
        0x46 => "|vpsravd Vx,Hx,Wx||",
        0x47 => "|vpsllv^ Vx,Hx,Wx||",
        0x58 => "|vpbroadcastd Vx,Wd||",
        0x59 => "|vpbroadcastq Vx,Wq||",
        0x5a => "|vbroadcasti128 Vx,Mo||",
        0x78 => "|vpbroadcastb Vx,Wb||",
        0x79 => "|vpbroadcastw Vx,Ww||",
        0x8c => "|vpmaskmov^ Vx,Hx,Mx||",
        0x8e => "|vpmaskmov^ Mx,Hx,Vx||",
        0x96 => "|vfmaddsub132p* Vx,Hx,Wx||",
        0x97 => "|vfmsubadd132p* Vx,Hx,Wx||",
        0x98 => "|vfmadd132p* Vx,Hx,Wx||",
        0x99 => "|vfmadd132s* Vo,Ho,Wy||",
        0x9a => "|vfmsub132p* Vx,Hx,Wx||",
        0x9b => "|vfmsub132s* Vo,Ho,Wy||",
        0x9c => "|vfnmadd132p* Vx,Hx,Wx||",
        0x9d => "|vfnmadd132s* Vo,Ho,Wy||",
        0x9e => "|vfnmsub132p* Vx,Hx,Wx||",
        0x9f => "|vfnmsub132s* Vo,Ho,Wy||",
        0xa6 => "|vfmaddsub213p* Vx,Hx,Wx||",
        0xa7 => "|vfmsubadd213p* Vx,Hx,Wx||",
        0xa8 => "|vfmadd213p* Vx,Hx,Wx||",
        0xa9 => "|vfmadd213s* Vo,Ho,Wy||",
        0xaa => "|vfmsub213p* Vx,Hx,Wx||",
        0xab => "|vfmsub213s* Vo,Ho,Wy||",
        0xac => "|vfnmadd213p* Vx,Hx,Wx||",
        0xad => "|vfnmadd213s* Vo,Ho,Wy||",
        0xae => "|vfnmsub213p* Vx,Hx,Wx||",
        0xaf => "|vfnmsub213s* Vo,Ho,Wy||",
        0xb6 => "|vfmaddsub231p* Vx,Hx,Wx||",
        0xb7 => "|vfmsubadd231p* Vx,Hx,Wx||",
        0xb8 => "|vfmadd231p* Vx,Hx,Wx||",
        0xb9 => "|vfmadd231s* Vo,Ho,Wy||",
        0xba => "|vfmsub231p* Vx,Hx,Wx||",
        0xbb => "|vfmsub231s* Vo,Ho,Wy||",
        0xbc => "|vfnmadd231p* Vx,Hx,Wx||",
        0xbd => "|vfnmadd231s* Vo,Ho,Wy||",
        0xbe => "|vfnmsub231p* Vx,Hx,Wx||",
        0xbf => "|vfnmsub231s* Vo,Ho,Wy||",
        0xc8 if !vex => "sha1nexte Vo,Wo|||",
        0xc9 if !vex => "sha1msg1 Vo,Wo|||",
        0xca if !vex => "sha1msg2 Vo,Wo|||",
        0xcb if !vex => "sha256rnds2 Vo,Wo,xmm0|||",
        0xcc if !vex => "sha256msg1 Vo,Wo|||",
        0xcd if !vex => "sha256msg2 Vo,Wo|||",
        0xdb => "|aesimc Vo,Wo||",
        0xdc => "|aesenc Vx,Hx,Wx||",
        0xdd => "|aesenclast Vx,Hx,Wx||",
        0xde => "|aesdec Vx,Hx,Wx||",
        0xdf => "|aesdeclast Vx,Hx,Wx||",
        0xf0 if !vex => "movbe Gv,Mv|movbe Gv,Mv||crc32 Gy,Eb",
        0xf1 if !vex => "movbe Mv,Gv|movbe Mv,Gv||crc32 Gy,Ev",
        0xf2 if vex => "=andn Gy,By,Ey|||",
        0xf3 if vex => "#17 By,Ey|||",
        0xf5 if vex => "=bzhi Gy,Ey,By||=pext Gy,By,Ey|=pdep Gy,By,Ey",
        0xf6 if vex => "|||=mulx Gy,By,Ey",
        0xf6 => "|adcx Gy,Ey|adox Gy,Ey|",
        0xf7 if vex => "=bextr Gy,Ey,By|=shlx Gy,Ey,By|=sarx Gy,Ey,By|=shrx Gy,Ey,By",
        _ => "",
    }
}

/// `0F 3A xx`.
fn map3(op: u8, vex: bool) -> &'static str {
    match op {
        0x00 => "|vpermq Vx,Wx,Ib||",
        0x01 => "|vpermpd Vx,Wx,Ib||",
        0x02 => "|vpblendd Vx,Hx,Wx,Ib||",
        0x04 => "|vpermilps Vx,Wx,Ib||",
        0x05 => "|vpermilpd Vx,Wx,Ib||",
        0x06 => "|vperm2f128 Vx,Hx,Wx,Ib||",
        0x08 => "|roundps Vx,Wx,Ib||",
        0x09 => "|roundpd Vx,Wx,Ib||",
        0x0a => "|roundss Vo,Ho,Wd,Ib||",
        0x0b => "|roundsd Vo,Ho,Wq,Ib||",
        0x0c => "|blendps Vx,Hx,Wx,Ib||",
        0x0d => "|blendpd Vx,Hx,Wx,Ib||",
        0x0e => "|pblendw Vx,Hx,Wx,Ib||",
        0x0f => "palignr Pq,Qq,Ib|palignr Vx,Hx,Wx,Ib||",
        0x14 => "|pextrb Xb,Vo,Ib||",
        0x15 => "|pextrw Xw,Vo,Ib||",
        0x16 => "|pextr^ Ey,Vo,Ib||",
        0x17 => "|extractps Ed,Vo,Ib||",
        0x18 => "|vinsertf128 Vx,Hx,Wo,Ib||",
        0x19 => "|vextractf128 Wo,Vx,Ib||",
        0x1d => "|vcvtps2ph Wh,Vx,Ib||",
        0x20 => "|pinsrb Vo,Ho,Xb,Ib||",
        0x21 => "|insertps Vo,Ho,Wd,Ib||",
        0x22 => "|pinsr^ Vo,Ho,Ey,Ib||",
        0x38 => "|vinserti128 Vx,Hx,Wo,Ib||",
        0x39 => "|vextracti128 Wo,Vx,Ib||",
        0x40 => "|dpps Vx,Hx,Wx,Ib||",
        0x41 => "|dppd Vo,Ho,Wo,Ib||",
        0x42 => "|mpsadbw Vx,Hx,Wx,Ib||",
        0x44 => "|pclmulqdq Vx,Hx,Wx,Ib||",
        0x46 => "|vperm2i128 Vx,Hx,Wx,Ib||",
        0x4a => "|vblendvps Vx,Hx,Wx,Lx||",
        0x4b => "|vblendvpd Vx,Hx,Wx,Lx||",
        0x4c => "|vpblendvb Vx,Hx,Wx,Lx||",
        0x60 => "|pcmpestrm Vo,Wo,Ib||",
        0x61 => "|pcmpestri Vo,Wo,Ib||",
        0x62 => "|pcmpistrm Vo,Wo,Ib||",
        0x63 => "|pcmpistri Vo,Wo,Ib||",
        0xcc if !vex => "sha1rnds4 Vo,Wo,Ib|||",
        0xdf => "|aeskeygenassist Vo,Wo,Ib||",
        0xf0 if vex => "|||=rorx Gy,Ey,Ib",
        _ => "",
    }
}

/// x87, `D8..DF`.
fn x87(op: u8, modrm: u8) -> Option<(&'static str, &'static str)> {
    let reg = (modrm >> 3 & 7) as usize;
    if modrm < 0xc0 {
        const A: [&str; 8] = [
            "fadd", "fmul", "fcom", "fcomp", "fsub", "fsubr", "fdiv", "fdivr",
        ];
        const I: [&str; 8] = [
            "fiadd", "fimul", "ficom", "ficomp", "fisub", "fisubr", "fidiv", "fidivr",
        ];
        return Some(match op {
            0xd8 => (A[reg], "Md"),
            0xdc => (A[reg], "Mq"),
            0xda => (I[reg], "Md"),
            0xde => (I[reg], "Mw"),
            0xd9 => [
                ("fld", "Md"),
                ("", ""),
                ("fst", "Md"),
                ("fstp", "Md"),
                ("fldenv", "M"),
                ("fldcw", "Mw"),
                ("fnstenv", "M"),
                ("fnstcw", "Mw"),
            ][reg],
            0xdb => [
                ("fild", "Md"),
                ("fisttp", "Md"),
                ("fist", "Md"),
                ("fistp", "Md"),
                ("", ""),
                ("fld", "Mt"),
                ("", ""),
                ("fstp", "Mt"),
            ][reg],
            0xdd => [
                ("fld", "Mq"),
                ("fisttp", "Mq"),
                ("fst", "Mq"),
                ("fstp", "Mq"),
                ("frstor", "M"),
                ("", ""),
                ("fnsave", "M"),
                ("fnstsw", "Mw"),
            ][reg],
            _ => [
                ("fild", "Mw"),
                ("fisttp", "Mw"),
                ("fist", "Mw"),
                ("fistp", "Mw"),
                ("fbld", "Mt"),
                ("fild", "Mq"),
                ("fbstp", "Mt"),
                ("fistp", "Mq"),
            ][reg],
        });
    }
    // `0` is st, `i` is st(i).
    Some(match (op, reg) {
        (0xd8, 2) => ("fcom", "i"),
        (0xd8, 3) => ("fcomp", "i"),
        (0xd8, _) => (
            ["fadd", "fmul", "", "", "fsub", "fsubr", "fdiv", "fdivr"][reg],
            "0i",
        ),
        (0xd9, 0) => ("fld", "i"),
        (0xd9, 1) => ("fxch", "i"),
        (0xd9, _) => (
            match modrm {
                0xd0 => "fnop",
                0xe0 => "fchs",
                0xe1 => "fabs",
                0xe4 => "ftst",
                0xe5 => "fxam",
                0xe8 => "fld1",
                0xe9 => "fldl2t",
                0xea => "fldl2e",
                0xeb => "fldpi",
                0xec => "fldlg2",
                0xed => "fldln2",
                0xee => "fldz",
                0xf0 => "f2xm1",
                0xf1 => "fyl2x",
                0xf2 => "fptan",
                0xf3 => "fpatan",
                0xf4 => "fxtract",
                0xf5 => "fprem1",
                0xf6 => "fdecstp",
                0xf7 => "fincstp",
                0xf8 => "fprem",
                0xf9 => "fyl2xp1",
                0xfa => "fsqrt",
                0xfb => "fsincos",
                0xfc => "frndint",
                0xfd => "fscale",
                0xfe => "fsin",
                0xff => "fcos",
                _ => return None,
            },
            "",
        ),
        (0xda, 0..=3) => (["fcmovb", "fcmove", "fcmovbe", "fcmovu"][reg], "0i"),
        (0xda, 5) if modrm == 0xe9 => ("fucompp", ""),
        (0xdb, 0..=3) => (["fcmovnb", "fcmovne", "fcmovnbe", "fcmovnu"][reg], "0i"),
        (0xdb, 4) if modrm == 0xe2 => ("fnclex", ""),
        (0xdb, 4) if modrm == 0xe3 => ("fninit", ""),
        (0xdb, 5) => ("fucomi", "0i"),
        (0xdb, 6) => ("fcomi", "0i"),
        (0xdc, 0 | 1 | 4..=7) => (
            ["fadd", "fmul", "", "", "fsubr", "fsub", "fdivr", "fdiv"][reg],
            "i0",
        ),
        (0xdd, 0) => ("ffree", "i"),
        (0xdd, 2) => ("fst", "i"),
        (0xdd, 3) => ("fstp", "i"),
        (0xdd, 4) => ("fucom", "i"),
        (0xdd, 5) => ("fucomp", "i"),
        (0xde, 3) if modrm == 0xd9 => ("fcompp", ""),
        (0xde, 0 | 1 | 4..=7) => (
            [
                "faddp", "fmulp", "", "", "fsubrp", "fsubp", "fdivrp", "fdivp",
            ][reg],
            "i0",
        ),
        (0xdf, 4) if modrm == 0xe0 => ("fnstsw", "a"),
        (0xdf, 5) => ("fucompi", "0i"),
        (0xdf, 6) => ("fcompi", "0i"),
        _ => return None,
    })
}

const CMP: [&str; 32] = [
    "eq", "lt", "le", "unord", "neq", "nlt", "nle", "ord", "eq_uq", "nge", "ngt", "false",
    "neq_oq", "ge", "gt", "true", "eq_os", "lt_oq", "le_oq", "unord_s", "neq_us", "nlt_uq",
    "nle_uq", "ord_s", "eq_us", "nge_uq", "ngt_uq", "false_os", "neq_os", "ge_oq", "gt_oq",
    "true_us",
];

/// Decode one instruction; `bits` is 16, 32 or 64.
pub fn decode(bytes: &[u8], addr: u64, bits: u8) -> Option<Insn> {
    let b = &bytes[..bytes.len().min(15)];
    let mut d = Dec {
        b,
        pos: 0,
        bits,
        addr,
        op66: false,
        ad67: false,
        rep: 0,
        seg: None,
        has_rex: false,
        w: false,
        r: 0,
        x: 0,
        bb: 0,
        map: 0,
        vex: None,
        op: 0,
        modrm: None,
        rm: None,
        seg_used: false,
    };
    let mut lock = false;
    let long = bits == 64;
    let mut op = loop {
        let c = d.u8()?;
        match c {
            0x66 => d.op66 = true,
            0x67 => d.ad67 = true,
            0xf2 | 0xf3 => d.rep = c,
            0xf0 => lock = true,
            0x26 => d.seg = Some(0),
            0x2e => d.seg = Some(1),
            0x36 => d.seg = Some(2),
            0x3e => d.seg = Some(3),
            0x64 => d.seg = Some(4),
            0x65 => d.seg = Some(5),
            _ => break c,
        }
    };
    // A REX not directly before the opcode is ignored by the CPU; only a
    // repeated REX can get here, since prefixes restart the loop above.
    while long && op & 0xf0 == 0x40 {
        d.has_rex = true;
        (d.w, d.r, d.x, d.bb) = (op & 8 != 0, op >> 2 & 1, op >> 1 & 1, op & 1);
        op = d.u8()?;
    }
    let vex_ok = long || d.b.get(d.pos).is_some_and(|n| n >> 6 == 3);
    match op {
        0xc4 | 0xc5 if vex_ok => {
            if d.has_rex || d.op66 || d.rep != 0 || lock {
                return None;
            }
            let p0 = d.u8()?;
            d.r = !p0 >> 7;
            let p1 = if op == 0xc4 {
                d.x = !p0 >> 6 & 1;
                d.bb = !p0 >> 5 & 1;
                d.map = p0 & 31;
                let p1 = d.u8()?;
                d.w = p1 & 0x80 != 0;
                p1
            } else {
                d.map = 1;
                p0
            };
            if !long {
                (d.r, d.x, d.bb) = (0, 0, 0);
            }
            d.set_pp(p1 & 3);
            d.vex = Some(Vex {
                len: p1 >> 2 & 1,
                vvvv: !p1 >> 3 & if long { 15 } else { 7 },
                ..Vex::default()
            });
            if !(1..=3).contains(&d.map) {
                return None;
            }
            op = d.u8()?;
        }
        0x62 if vex_ok => return None, // EVEX: not decoded yet
        0x0f => {
            op = d.u8()?;
            d.map = 1;
            if op == 0x38 || op == 0x3a {
                d.map = if op == 0x38 { 2 } else { 3 };
                op = d.u8()?;
            }
        }
        _ => {}
    }
    d.op = op;

    // x87 has its own two-dimensional map.
    if d.map == 0 && (0xd8..=0xdf).contains(&op) {
        let m = d.modrm()?;
        let (name, spec) = x87(op, m)?;
        if name.is_empty() {
            return None;
        }
        let ops = match spec.as_bytes() {
            [b'M', ..] => vec![d.operand(spec)?],
            [b'a'] => vec![Operand::Reg(Reg::new(RegClass::Gp16, 0))],
            s => s
                .iter()
                .map(|c| Operand::Reg(Reg::new(RegClass::X87, if *c == b'i' { m & 7 } else { 0 })))
                .collect(),
        };
        return Some(d.finish(Cow::Borrowed(name), ops, lock));
    }

    let is_vex = d.vex.is_some();
    let line = match d.map {
        0 => map0(op, bits),
        1 => map1(op, long),
        2 => map2(op, is_vex),
        _ => map3(op, is_vex),
    };
    // Mandatory prefix selects a column; consumed prefixes aren't printed.
    let pfx = match d.rep {
        0xf3 => 2,
        0xf2 => 3,
        _ => d.op66 as usize,
    };
    let mut entry = line;
    if line.contains('|') {
        entry = line.split('|').nth(pfx)?;
        if pfx >= 2 {
            d.rep = 0;
        }
    }
    let (mut name, mut spec) = entry.split_once(' ').unwrap_or((entry, ""));
    if let Some(g) = name.strip_prefix('#') {
        let m = d.modrm()?;
        let e = group(g, m >> 3 & 7, m < 0xc0, m & 7, pfx);
        match e.split_once(' ') {
            Some((n, s)) => (name, spec) = (n, s),
            None => {
                name = e;
                if matches!(g, "5" | "6" | "7" | "9" | "15") {
                    spec = "";
                }
            }
        }
        if matches!(g, "15" | "9") && pfx >= 2 {
            d.rep = 0;
        }
    }
    if name.is_empty() {
        return None;
    }

    // Special forms the tables can't express.
    match (d.map, op) {
        (0, 0x90) if d.bb == 0 => {
            if d.rep == 0xf3 {
                d.rep = 0;
                return Some(d.finish("pause".into(), vec![], lock));
            }
            return Some(d.finish("nop".into(), vec![], lock));
        }
        (1, 0x1e) if d.rep == 0xf3 => {
            let m = d.modrm()?;
            if m == 0xfa || m == 0xfb {
                d.rep = 0;
                return Some(d.finish(
                    if m == 0xfa { "endbr64" } else { "endbr32" }.into(),
                    vec![],
                    lock,
                ));
            }
        }
        (1, 0x12) if pfx == 0 && d.is_reg_form()? => (name, spec) = ("movhlps", "Vo,Ho,Uo"),
        (1, 0x16) if pfx == 0 && d.is_reg_form()? => (name, spec) = ("movlhps", "Vo,Ho,Uo"),
        (1, 0x77) if is_vex => name = if d.vl() == 32 { "zeroall" } else { "zeroupper" },
        _ => {}
    }

    let mut ops = Vec::with_capacity(4);
    for code in spec.split(',').filter(|c| !c.is_empty()) {
        match code.as_bytes()[0] {
            b'H' if !is_vex => {}
            // `vmovss xmm, [mem]` has no second source.
            b'H' if d.map == 1 && matches!(op, 0x10 | 0x11) && !d.is_reg_form()? => {}
            b'x' if code == "xmm0" => ops.push(Dec::vec(0, 16)),
            _ if code == "WD" => {
                // movddup reads 64 bits at VEX.128 but a full register above.
                let o = d.operand(if d.vl() == 16 { "Wq" } else { "Wx" })?;
                ops.push(o);
            }
            _ => ops.push(d.operand(code)?),
        }
    }

    let z = d.osz();
    let cc = CC[(op & 15) as usize];
    let suffix = match z {
        8 => "q",
        4 => "d",
        _ => "w",
    };
    let mut m: Cow<'static, str> = match name {
        "$" => {
            ["add", "or", "adc", "sbb", "and", "sub", "xor", "cmp"][(op >> 3 & 7) as usize].into()
        }
        "cbw" => match z {
            8 => "cdqe",
            4 => "cwde",
            _ => "cbw",
        }
        .into(),
        "cwd" => match z {
            8 => "cqo",
            4 => "cdq",
            _ => "cwd",
        }
        .into(),
        "pushf" | "popf" => format!(
            "{name}{}",
            if d.op66 {
                ""
            } else if long {
                "q"
            } else {
                "d"
            }
        )
        .into(),
        "iret" => match z {
            8 => "iretq",
            4 => "iretd",
            _ => "iret",
        }
        .into(),
        "retf" if z == 8 => "retfq".into(),
        "sysret" | "sysexit" if z == 8 => format!("{name}q").into(),
        "jcxz" => match d.asz() {
            8 => "jrcxz",
            4 => "jecxz",
            _ => "jcxz",
        }
        .into(),
        "cmpxchg8b" if d.w => "cmpxchg16b".into(),
        "fxsave" | "fxrstor" | "xsave" | "xrstor" | "xsaveopt" | "xsavec" | "xsaves"
        | "xrstors"
            if d.w =>
        {
            format!("{name}64").into()
        }
        "incsspq" if !d.w => "incsspd".into(),
        "mov" if d.map == 0 && (0xa0..=0xa3).contains(&op) && long => "movabs".into(),
        "mov" if d.map == 0 && op & 0xf8 == 0xb8 && d.w => "movabs".into(),
        _ if name.contains('?') => name.replace('?', cc).into(),
        // Port I/O has no 64-bit form.
        _ if name.contains('~') => name
            .replace(
                '~',
                if suffix == "q" && op < 0x70 {
                    "d"
                } else {
                    suffix
                },
            )
            .into(),
        _ if name.contains('^') => name.replace('^', if d.w { "q" } else { "d" }).into(),
        _ if name.contains('*') => name.replace('*', if d.w { "d" } else { "s" }).into(),
        _ if name.contains('%') => {
            let p = d.u8()? as usize;
            match CMP.get(p).filter(|_| p < if is_vex { 32 } else { 8 }) {
                Some(c) => name.replace('%', c).into(),
                None => {
                    ops.push(Operand::Imm(p as u8 as i8 as i64));
                    name.replace('%', "").into()
                }
            }
        }
        _ => name.into(),
    };
    if is_vex && !matches!(m.as_bytes()[0], b'v' | b'=') && !name.starts_with("bls") {
        m = format!("v{m}").into();
    } else if let Some(n) = m.strip_prefix('=') {
        m = n.to_string().into();
    }
    if m == "cmpxchg16b" {
        if let Some(Operand::Mem(x)) = ops.first_mut() {
            x.size = 16;
        }
    }
    Some(d.finish(m, ops, lock))
}

impl Dec<'_> {
    fn set_pp(&mut self, pp: u8) {
        match pp {
            1 => self.op66 = true,
            2 => self.rep = 0xf3,
            3 => self.rep = 0xf2,
            _ => {}
        }
    }

    /// Resolve rip-relative addresses (which need the final length) and
    /// classify control flow.
    fn finish(&self, mnemonic: Cow<'static, str>, mut ops: Vec<Operand>, lock: bool) -> Insn {
        let next = self.addr.wrapping_add(self.pos as u64);
        for o in &mut ops {
            if let Operand::Mem(m) = o {
                if matches!(
                    m.base,
                    Some(Reg {
                        class: RegClass::Ip64 | RegClass::Ip32,
                        ..
                    })
                ) {
                    m.addr = Some(next.wrapping_add(m.disp as u64));
                }
            }
        }
        let target = match ops.first() {
            Some(Operand::Target(t)) => Some(*t),
            _ => None,
        };
        let one = self.map == 0;
        let flow = match &*mnemonic {
            "jmp" => Flow::Jump,
            "call" => Flow::Call,
            "ret" | "retf" | "retfq" | "iret" | "iretd" | "iretq" | "sysret" | "sysretq"
            | "sysexit" | "sysexitq" => Flow::Return,
            "ud2" | "ud1" | "ud0" | "hlt" | "int3" => Flow::Stop,
            m if target.is_some() && (m.starts_with('j') || m.starts_with("loop")) => Flow::Branch,
            _ => Flow::Next,
        };
        let string = one && matches!(self.op, 0x6c..=0x6f | 0xa4..=0xa7 | 0xaa..=0xaf);
        let prefix = match self.rep {
            _ if lock => "lock",
            0xf3 if string && matches!(self.op, 0xa6 | 0xa7 | 0xae | 0xaf) => "repe",
            0xf3 if string || one => "rep",
            0xf2 if string => "repne",
            0xf2 if matches!(flow, Flow::Jump | Flow::Call | Flow::Return | Flow::Branch) => "bnd",
            0xf2 if one => "repne",
            _ if self.seg == Some(3)
                && one
                && self.op == 0xff
                && matches!(flow, Flow::Jump | Flow::Call) =>
            {
                "notrack"
            }
            _ => "",
        };
        Insn {
            addr: self.addr,
            len: self.pos as u8,
            prefix,
            mnemonic,
            ops,
            mask: self.vex.filter(|v| v.mask != 0).map(|v| (v.mask, v.zero)),
            syntax: super::Syntax::Intel,
            flow,
            target,
            delay: 0,
        }
    }
}
