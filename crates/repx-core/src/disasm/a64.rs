//! AArch64 decoder: base integer ISA, FP, Advanced SIMD, LSE atomics, crypto,
//! and pointer authentication. Prints the preferred aliases (`mov`, `cmp`,
//! `cset`, `ubfx`…) an analyst expects. SVE, SME and MTE return `None`.

use super::{Flow, Insn, Mem, Mode, Operand, Reg, RegClass, Syntax};
use std::borrow::Cow;
use Operand::{Addr, Dec, Float, Imm, List, Name, Shift, Target, Vec as V};

const CC: [&str; 16] = [
    "eq", "ne", "hs", "lo", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt", "gt", "le", "al", "nv",
];
const SHIFT: [&str; 4] = ["lsl", "lsr", "asr", "ror"];
const EXTEND: [&str; 8] = [
    "uxtb", "uxth", "uxtw", "uxtx", "sxtb", "sxth", "sxtw", "sxtx",
];
const ARR: [[&str; 2]; 4] = [["8b", "16b"], ["4h", "8h"], ["2s", "4s"], ["1d", "2d"]];
const ELT: [&str; 4] = ["b", "h", "s", "d"];
const FP: [RegClass; 5] = [
    RegClass::FpB,
    RegClass::FpH,
    RegClass::FpS,
    RegClass::FpD,
    RegClass::FpQ,
];

type Out = Option<(Cow<'static, str>, Vec<Operand>)>;

fn bits(w: u32, hi: u32, lo: u32) -> u32 {
    w >> lo & ((1u64 << (hi - lo + 1)) - 1) as u32
}
fn bit(w: u32, n: u32) -> bool {
    w >> n & 1 != 0
}
fn sext(v: u64, n: u32) -> i64 {
    ((v << (64 - n)) as i64) >> (64 - n)
}
/// General register where 31 is the zero register.
fn r(x: bool, n: u32) -> Operand {
    Operand::Reg(Reg::new(
        if x { RegClass::X } else { RegClass::W },
        n as u8 & 31,
    ))
}
/// General register where 31 is the stack pointer.
fn rsp(x: bool, n: u32) -> Operand {
    let n = if n & 31 == 31 { 32 } else { n & 31 };
    Operand::Reg(Reg::new(if x { RegClass::X } else { RegClass::W }, n as u8))
}
/// Scalar FP register; `size` is log2 of its bytes.
fn fp(size: usize, n: u32) -> Operand {
    Operand::Reg(Reg::new(FP[size], n as u8 & 31))
}
fn v(n: u32, t: &'static str) -> Operand {
    V(n as u8 & 31, t, None)
}
fn name(s: impl Into<Cow<'static, str>>) -> Operand {
    Name(s.into())
}
fn ok(m: impl Into<Cow<'static, str>>, ops: Vec<Operand>) -> Out {
    Some((m.into(), ops))
}

fn mem(rn: u32, disp: i64, mode: Mode, size: u8) -> Operand {
    let Operand::Reg(base) = rsp(true, rn) else {
        unreachable!()
    };
    Operand::Mem(Mem {
        base: Some(base),
        index: None,
        disp,
        segment: None,
        size,
        addr: None,
        broadcast: 0,
        ext: None,
        mode,
    })
}

fn mem_index(
    rn: u32,
    idx: Operand,
    ext: Option<(&'static str, Option<u8>)>,
    mode: Mode,
    size: u8,
) -> Operand {
    let (Operand::Mem(mut m), Operand::Reg(i)) = (mem(rn, 0, mode, size), idx) else {
        unreachable!()
    };
    m.index = Some((i, ext.and_then(|e| e.1).map_or(1, |s| 1 << s)));
    m.ext = ext;
    Operand::Mem(m)
}

/// `DecodeBitMasks` for logical immediates.
fn bitmask(n: u32, immr: u32, imms: u32, x: bool) -> Option<u64> {
    if n == 1 && !x {
        return None;
    }
    let len = 31 - (n << 6 | (!imms & 0x3f)).checked_ilog2().map(|l| 31 - l)?;
    if len == 0 {
        return None;
    }
    let size = 1u32 << len;
    let (s, rot) = (imms & (size - 1), immr & (size - 1));
    if s == size - 1 {
        return None;
    }
    let ones = (1u64 << (s + 1)) - 1;
    let mask = if size == 64 {
        u64::MAX
    } else {
        (1 << size) - 1
    };
    let e = if rot == 0 {
        ones
    } else {
        (ones >> rot | ones << (size - rot)) & mask
    };
    let mut out = e;
    let mut w = size;
    while w < 64 {
        out |= out << w;
        w *= 2;
    }
    Some(if x { out } else { out & 0xffff_ffff })
}

/// The 8-bit floating-point immediate.
fn fp_imm(i: u32) -> f64 {
    let sign = if bit(i, 7) { -1.0 } else { 1.0 };
    let e = bits(i, 6, 4) as i32;
    let exp = if e & 4 != 0 { (e & 3) - 3 } else { (e & 3) + 1 };
    sign * (16 + (i & 15)) as f64 / 16.0 * 2f64.powi(exp)
}

/// Decode one instruction word.
pub fn decode(w: u32, addr: u64) -> Option<Insn> {
    let (mnemonic, ops) = match bits(w, 28, 25) {
        0b1000 | 0b1001 => dp_imm(w, addr),
        0b1010 | 0b1011 => branch_sys(w, addr),
        0b0100 | 0b0110 | 0b1100 | 0b1110 => load_store(w, addr),
        0b0101 | 0b1101 => dp_reg(w),
        0b0111 | 0b1111 => fp_simd(w),
        0 if w >> 16 == 0 => ok("udf", vec![Imm(w as i64)]),
        _ => None,
    }?;
    let target = match ops.last() {
        Some(Target(t)) => Some(*t),
        _ => None,
    };
    let flow = match &*mnemonic {
        "b" | "br" | "braa" | "brab" | "braaz" | "brabz" => Flow::Jump,
        "bl" | "blr" | "blraa" | "blrab" | "blraaz" | "blrabz" => Flow::Call,
        "ret" | "retaa" | "retab" | "eret" | "eretaa" | "eretab" | "drps" => Flow::Return,
        "udf" | "brk" | "hlt" => Flow::Stop,
        _ if target.is_some() => Flow::Branch,
        _ => Flow::Next,
    };
    Some(Insn {
        addr,
        len: 4,
        prefix: "",
        mnemonic,
        ops,
        mask: None,
        syntax: Syntax::Arm,
        flow,
        target,
        delay: 0,
    })
}

fn dp_imm(w: u32, addr: u64) -> Out {
    let x = bit(w, 31);
    let (rd, rn) = (w & 31, bits(w, 9, 5));
    match bits(w, 25, 23) {
        0 | 1 => {
            let imm = sext((bits(w, 23, 5) << 2 | bits(w, 30, 29)) as u64, 21);
            if x {
                ok(
                    "adrp",
                    vec![
                        r(true, rd),
                        Addr((addr & !0xfff).wrapping_add((imm << 12) as u64)),
                    ],
                )
            } else {
                ok(
                    "adr",
                    vec![r(true, rd), Addr(addr.wrapping_add(imm as u64))],
                )
            }
        }
        2 => {
            let (sub, s, sh) = (bit(w, 30), bit(w, 29), bit(w, 22));
            let imm = bits(w, 21, 10);
            if !sub && !s && imm == 0 && !sh && (rd == 31 || rn == 31) {
                return ok("mov", vec![rsp(x, rd), rsp(x, rn)]);
            }
            let mut ops = vec![
                if s { r(x, rd) } else { rsp(x, rd) },
                rsp(x, rn),
                Imm(imm as i64),
            ];
            if sh {
                ops.push(Shift("lsl", Some(12)));
            }
            if s && rd == 31 {
                ops.remove(0);
                return ok(if sub { "cmp" } else { "cmn" }, ops);
            }
            ok(
                ["add", "adds", "sub", "subs"][bits(w, 30, 29) as usize],
                ops,
            )
        }
        4 => {
            let (n, immr, imms) = (bits(w, 22, 22), bits(w, 21, 16), bits(w, 15, 10));
            let m = bitmask(n, immr, imms, x)?;
            let shown = Operand::Bits(m);
            match bits(w, 30, 29) {
                3 if rd == 31 => ok("tst", vec![r(x, rn), shown]),
                1 if rn == 31 && !move_wide(m, x) => ok(
                    "mov",
                    vec![
                        rsp(x, rd),
                        Imm(if x { m as i64 } else { m as u32 as i32 as i64 }),
                    ],
                ),
                3 => ok("ands", vec![r(x, rd), r(x, rn), shown]),
                o => ok(
                    ["and", "orr", "eor"][o as usize],
                    vec![rsp(x, rd), r(x, rn), shown],
                ),
            }
        }
        5 => {
            let (hw, imm) = (bits(w, 22, 21), bits(w, 20, 5) as u64);
            if !x && hw > 1 {
                return None;
            }
            let sh = hw * 16;
            let plain = |m: &'static str| {
                let mut ops = vec![r(x, rd), Imm(imm as i64)];
                if hw > 0 {
                    ops.push(Shift("lsl", Some(sh as u8)));
                }
                ok(m, ops)
            };
            let value = |u: u64| Imm(if x { u as i64 } else { u as u32 as i32 as i64 });
            match bits(w, 30, 29) {
                0 if (imm == 0 && hw > 0) || (!x && imm == 0xffff) => plain("movn"),
                0 => ok("mov", vec![r(x, rd), value(!(imm << sh))]),
                2 if imm == 0 && hw > 0 => plain("movz"),
                2 => ok("mov", vec![r(x, rd), value(imm << sh)]),
                3 => plain("movk"),
                _ => None,
            }
        }
        6 => {
            let (immr, imms) = (bits(w, 21, 16) as i64, bits(w, 15, 10) as i64);
            let size = if x { 64 } else { 32 };
            if bit(w, 22) != x || (!x && (immr > 31 || imms > 31)) {
                return None;
            }
            let (d, n) = (r(x, rd), r(x, rn));
            let insert = imms < immr;
            let (lsb, width) = if insert {
                (size - immr, imms + 1)
            } else {
                (immr, imms - immr + 1)
            };
            let field = |m: &'static str| ok(m, vec![r(x, rd), r(x, rn), Dec(lsb), Dec(width)]);
            match bits(w, 30, 29) {
                0 if imms == size - 1 => ok("asr", vec![d, n, Dec(immr)]),
                0 if immr == 0 && matches!(imms, 7 | 15 | 31) => ok(
                    match imms {
                        7 => "sxtb",
                        15 => "sxth",
                        _ => "sxtw",
                    },
                    vec![d, r(false, rn)],
                ),
                0 => field(if insert { "sbfiz" } else { "sbfx" }),
                1 if insert && rn == 31 => ok("bfc", vec![d, Dec(lsb), Dec(width)]),
                1 => field(if insert { "bfi" } else { "bfxil" }),
                2 if imms == size - 1 => ok("lsr", vec![d, n, Dec(immr)]),
                2 if imms + 1 == immr => ok("lsl", vec![d, n, Dec(size - immr)]),
                2 if !x && immr == 0 && imms == 7 => ok("uxtb", vec![d, n]),
                2 if !x && immr == 0 && imms == 15 => ok("uxth", vec![d, n]),
                2 => field(if insert { "ubfiz" } else { "ubfx" }),
                _ => None,
            }
        }
        7 if bits(w, 30, 29) == 0 && bit(w, 22) == x && !bit(w, 21) => {
            let (rm, s) = (bits(w, 20, 16), bits(w, 15, 10));
            if !x && s > 31 {
                None
            } else if rn == rm {
                ok("ror", vec![r(x, rd), r(x, rn), Dec(s as i64)])
            } else {
                ok("extr", vec![r(x, rd), r(x, rn), r(x, rm), Dec(s as i64)])
            }
        }
        _ => None,
    }
}

/// Whether `movz`/`movn` could produce `m`, in which case `orr` isn't `mov`.
fn move_wide(m: u64, x: bool) -> bool {
    let fits = |v: u64| (0..if x { 4 } else { 2 }).any(|h| v & !(0xffffu64 << (h * 16)) == 0);
    fits(m) || fits(if x { !m } else { !m & 0xffff_ffff })
}

fn branch_sys(w: u32, addr: u64) -> Out {
    let rel = |v: u32, n: u32| Target(addr.wrapping_add((sext(v as u64, n) << 2) as u64));
    let (rn, rt) = (bits(w, 9, 5), w & 31);
    if bits(w, 30, 26) == 0b00101 {
        return ok(
            if bit(w, 31) { "bl" } else { "b" },
            vec![rel(bits(w, 25, 0), 26)],
        );
    }
    match bits(w, 30, 25) {
        0b011010 => {
            return ok(
                if bit(w, 24) { "cbnz" } else { "cbz" },
                vec![r(bit(w, 31), rt), rel(bits(w, 23, 5), 19)],
            )
        }
        0b011011 => {
            let n = bits(w, 31, 31) << 5 | bits(w, 23, 19);
            return ok(
                if bit(w, 24) { "tbnz" } else { "tbz" },
                vec![r(n > 31, rt), Imm(n as i64), rel(bits(w, 18, 5), 14)],
            );
        }
        _ => {}
    }
    match w >> 24 {
        0x54 => ok(
            format!(
                "{}.{}",
                if bit(w, 4) { "bc" } else { "b" },
                CC[w as usize & 15]
            ),
            vec![rel(bits(w, 23, 5), 19)],
        ),
        0xd4 => {
            let m = match (bits(w, 23, 21), w & 31) {
                (0, 1) => "svc",
                (0, 2) => "hvc",
                (0, 3) => "smc",
                (1, 0) => "brk",
                (2, 0) => "hlt",
                (5, 1) => "dcps1",
                (5, 2) => "dcps2",
                (5, 3) => "dcps3",
                _ => return None,
            };
            ok(m, vec![Imm(bits(w, 20, 5) as i64)])
        }
        0xd5 => system(w),
        0xd6 | 0xd7 => {
            let (opc, op3, op4) = (bits(w, 24, 21), bits(w, 15, 10), w & 31);
            if bits(w, 20, 16) != 31 {
                return None;
            }
            let b = op3 & 1 != 0;
            match (opc, op3) {
                (0, 0) if op4 == 0 => ok("br", vec![r(true, rn)]),
                (1, 0) if op4 == 0 => ok("blr", vec![r(true, rn)]),
                (2, 0) if op4 == 0 => ok("ret", if rn == 30 { vec![] } else { vec![r(true, rn)] }),
                (4, 0) if rn == 31 && op4 == 0 => ok("eret", vec![]),
                (5, 0) if rn == 31 && op4 == 0 => ok("drps", vec![]),
                (0, 2 | 3) if op4 == 31 => ok(if b { "brabz" } else { "braaz" }, vec![r(true, rn)]),
                (1, 2 | 3) if op4 == 31 => {
                    ok(if b { "blrabz" } else { "blraaz" }, vec![r(true, rn)])
                }
                (2, 2 | 3) if rn == 31 && op4 == 31 => {
                    ok(if b { "retab" } else { "retaa" }, vec![])
                }
                (4, 2 | 3) if rn == 31 && op4 == 31 => {
                    ok(if b { "eretab" } else { "eretaa" }, vec![])
                }
                (8, 2 | 3) => ok(
                    if b { "brab" } else { "braa" },
                    vec![r(true, rn), rsp(true, op4)],
                ),
                (9, 2 | 3) => ok(
                    if b { "blrab" } else { "blraa" },
                    vec![r(true, rn), rsp(true, op4)],
                ),
                _ => None,
            }
        }
        _ => None,
    }
}

fn system(w: u32) -> Out {
    let (l, op0, op1) = (bit(w, 21), bits(w, 20, 19), bits(w, 18, 16));
    let (crn, crm, op2, rt) = (bits(w, 15, 12), bits(w, 11, 8), bits(w, 7, 5), w & 31);
    if bits(w, 23, 22) != 0 {
        return None;
    }
    match (l, op0) {
        (false, 0) if op1 == 3 && crn == 2 && rt == 31 => {
            let h = crm << 3 | op2;
            let m = match h {
                0 => "nop",
                1 => "yield",
                2 => "wfe",
                3 => "wfi",
                4 => "sev",
                5 => "sevl",
                6 => "dgh",
                7 => "xpaclri",
                8 => "pacia1716",
                10 => "pacib1716",
                12 => "autia1716",
                14 => "autib1716",
                16 => "esb",
                17 => "psb",
                18 => "tsb",
                20 => "csdb",
                24 => "paciaz",
                25 => "paciasp",
                26 => "pacibz",
                27 => "pacibsp",
                28 => "autiaz",
                29 => "autiasp",
                30 => "autibz",
                31 => "autibsp",
                32 => return ok("bti", vec![]),
                34 => return ok("bti", vec![name("c")]),
                36 => return ok("bti", vec![name("j")]),
                38 => return ok("bti", vec![name("jc")]),
                _ => return ok("hint", vec![Imm(h as i64)]),
            };
            ok(
                m,
                if matches!(h, 17 | 18) {
                    vec![name("csync")]
                } else {
                    vec![]
                },
            )
        }
        (false, 0) if op1 == 3 && crn == 3 && rt == 31 => {
            let opt = [
                "#0x0", "oshld", "oshst", "osh", "#0x4", "nshld", "nshst", "nsh", "#0x8", "ishld",
                "ishst", "ish", "#0xc", "ld", "st", "sy",
            ][crm as usize];
            match op2 {
                2 => ok(
                    "clrex",
                    if crm == 15 {
                        vec![]
                    } else {
                        vec![Imm(crm as i64)]
                    },
                ),
                4 if crm == 0 => ok("ssbb", vec![]),
                4 if crm == 4 => ok("pssbb", vec![]),
                4 => ok("dsb", vec![name(opt)]),
                5 => ok("dmb", vec![name(opt)]),
                6 => ok(
                    "isb",
                    if crm == 15 {
                        vec![]
                    } else {
                        vec![Imm(crm as i64)]
                    },
                ),
                7 if crm == 0 => ok("sb", vec![]),
                _ => None,
            }
        }
        (false, 0) if crn == 4 && rt == 31 => {
            let f = match (op1, op2) {
                (0, 3) => "UAO",
                (0, 4) => "PAN",
                (0, 5) => "SPSel",
                (3, 1) => "SSBS",
                (3, 2) => "DIT",
                (3, 6) => "DAIFSet",
                (3, 7) => "DAIFClr",
                _ => return None,
            };
            ok("msr", vec![name(f), Imm(crm as i64)])
        }
        (_, 1) => {
            let cache = match (op1, crn, crm, op2) {
                (0, 7, 1, 0) => Some(("ic", "ialluis")),
                (0, 7, 5, 0) => Some(("ic", "iallu")),
                (3, 7, 5, 1) => Some(("ic", "ivau")),
                (3, 7, 4, 1) => Some(("dc", "zva")),
                (0, 7, 6, 1) => Some(("dc", "ivac")),
                (0, 7, 6, 2) => Some(("dc", "isw")),
                (3, 7, 10, 1) => Some(("dc", "cvac")),
                (0, 7, 10, 2) => Some(("dc", "csw")),
                (3, 7, 11, 1) => Some(("dc", "cvau")),
                (3, 7, 12, 1) => Some(("dc", "cvap")),
                (3, 7, 14, 1) => Some(("dc", "civac")),
                (0, 7, 14, 2) => Some(("dc", "cisw")),
                (0, 8, 3, 0) => Some(("tlbi", "vmalle1is")),
                (0, 8, 7, 0) => Some(("tlbi", "vmalle1")),
                _ => None,
            };
            match cache.filter(|_| !l) {
                Some((m, n)) if rt == 31 && (n.contains("all")) => ok(m, vec![name(n)]),
                Some((m, n)) => ok(m, vec![name(n), r(true, rt)]),
                None => {
                    let mut ops = vec![
                        Dec(op1 as i64),
                        name(format!("c{crn}")),
                        name(format!("c{crm}")),
                        Dec(op2 as i64),
                    ];
                    if l {
                        ops.insert(0, r(true, rt));
                    } else if rt != 31 {
                        ops.push(r(true, rt));
                    }
                    ok(if l { "sysl" } else { "sys" }, ops)
                }
            }
        }
        (_, 2 | 3) => {
            let s = name(sysreg(op0, op1, crn, crm, op2));
            if l {
                ok("mrs", vec![r(true, rt), s])
            } else {
                ok("msr", vec![s, r(true, rt)])
            }
        }
        _ => None,
    }
}

fn sysreg(op0: u32, op1: u32, crn: u32, crm: u32, op2: u32) -> Cow<'static, str> {
    match (op0, op1, crn, crm, op2) {
        (3, 0, 0, 0, 0) => "MIDR_EL1",
        (3, 0, 0, 0, 5) => "MPIDR_EL1",
        (3, 0, 0, 4, 0) => "ID_AA64PFR0_EL1",
        (3, 0, 0, 4, 1) => "ID_AA64PFR1_EL1",
        (3, 0, 0, 6, 0) => "ID_AA64ISAR0_EL1",
        (3, 0, 0, 6, 1) => "ID_AA64ISAR1_EL1",
        (3, 0, 0, 7, 0) => "ID_AA64MMFR0_EL1",
        (3, 0, 0, 7, 1) => "ID_AA64MMFR1_EL1",
        (3, 0, 1, 0, 0) => "SCTLR_EL1",
        (3, 0, 1, 0, 2) => "CPACR_EL1",
        (3, 0, 2, 0, 0) => "TTBR0_EL1",
        (3, 0, 2, 0, 1) => "TTBR1_EL1",
        (3, 0, 2, 0, 2) => "TCR_EL1",
        (3, 0, 4, 0, 0) => "SPSR_EL1",
        (3, 0, 4, 0, 1) => "ELR_EL1",
        (3, 0, 4, 1, 0) => "SP_EL0",
        (3, 0, 4, 2, 0) => "SPSel",
        (3, 0, 4, 2, 2) => "CurrentEL",
        (3, 0, 5, 2, 0) => "ESR_EL1",
        (3, 0, 6, 0, 0) => "FAR_EL1",
        (3, 0, 10, 2, 0) => "MAIR_EL1",
        (3, 0, 12, 0, 0) => "VBAR_EL1",
        (3, 0, 13, 0, 1) => "CONTEXTIDR_EL1",
        (3, 0, 13, 0, 4) => "TPIDR_EL1",
        (3, 3, 0, 0, 1) => "CTR_EL0",
        (3, 3, 0, 0, 7) => "DCZID_EL0",
        (3, 3, 2, 4, 0) => "RNDR",
        (3, 3, 2, 4, 1) => "RNDRRS",
        (3, 3, 4, 2, 0) => "NZCV",
        (3, 3, 4, 2, 1) => "DAIF",
        (3, 3, 4, 2, 5) => "DIT",
        (3, 3, 4, 2, 6) => "SSBS",
        (3, 3, 4, 4, 0) => "FPCR",
        (3, 3, 4, 4, 1) => "FPSR",
        (3, 3, 9, 13, 0) => "PMCCNTR_EL0",
        (3, 3, 13, 0, 2) => "TPIDR_EL0",
        (3, 3, 13, 0, 3) => "TPIDRRO_EL0",
        (3, 3, 14, 0, 0) => "CNTFRQ_EL0",
        (3, 3, 14, 0, 1) => "CNTPCT_EL0",
        (3, 3, 14, 0, 2) => "CNTVCT_EL0",
        _ => return format!("S{op0}_{op1}_C{crn}_C{crm}_{op2}").into(),
    }
    .into()
}

fn load_store(w: u32, addr: u64) -> Out {
    let (size, vec, rn, rt) = (bits(w, 31, 30), bit(w, 26), bits(w, 9, 5), w & 31);
    match bits(w, 29, 27) {
        0b001 if !vec && !bit(w, 24) => exclusive(w),
        0b001 if vec => simd_struct(w),
        0b011 if !bit(w, 24) => {
            let t = Addr(addr.wrapping_add((sext(bits(w, 23, 5) as u64, 19) << 2) as u64));
            match (vec, size) {
                (false, 0) => ok("ldr", vec![r(false, rt), t]),
                (false, 1) => ok("ldr", vec![r(true, rt), t]),
                (false, 2) => ok("ldrsw", vec![r(true, rt), t]),
                (false, _) => ok("prfm", vec![prfop(rt), t]),
                (true, 3) => None,
                (true, s) => ok("ldr", vec![fp(s as usize + 2, rt), t]),
            }
        }
        // LDAPUR/STLUR: unscaled, ordered.
        0b011 if !vec && !bit(w, 21) && bits(w, 11, 10) == 0 => {
            let opc = bits(w, 23, 22);
            let (stem, sfx, x) = int_access(size, opc)?;
            let m = match stem {
                "str" => "stlur",
                "ldr" => "ldapur",
                _ => "ldapurs",
            };
            ok(
                format!("{m}{sfx}"),
                vec![
                    r(x, rt),
                    mem(rn, sext(bits(w, 20, 12) as u64, 9), Mode::Offset, 1 << size),
                ],
            )
        }
        0b101 => {
            let (l, rt2, mode) = (bit(w, 22), bits(w, 14, 10), bits(w, 24, 23));
            let (scale, a, b, m) = match (vec, size) {
                (true, 3) | (false, 3) => return None,
                (true, s) => (
                    s + 2,
                    fp(s as usize + 2, rt),
                    fp(s as usize + 2, rt2),
                    if l { "ldp" } else { "stp" },
                ),
                (false, 1) if l && mode != 0 => (2, r(true, rt), r(true, rt2), "ldpsw"),
                (false, 1) => return None,
                (false, s) => (
                    2 + s / 2,
                    r(s == 2, rt),
                    r(s == 2, rt2),
                    if l { "ldp" } else { "stp" },
                ),
            };
            let m = if mode == 0 {
                if l {
                    "ldnp"
                } else {
                    "stnp"
                }
            } else {
                m
            };
            let disp = sext(bits(w, 21, 15) as u64, 7) << scale;
            ok(
                m,
                vec![
                    a,
                    b,
                    mem(
                        rn,
                        disp,
                        [Mode::Offset, Mode::Post, Mode::Offset, Mode::Pre][mode as usize],
                        2 << scale,
                    ),
                ],
            )
        }
        0b111 => {
            let opc = bits(w, 23, 22);
            // ldraa / ldrab
            if !bit(w, 24) && bit(w, 21) && bit(w, 10) {
                if size != 3 || vec {
                    return None;
                }
                let disp = sext((bits(w, 22, 22) << 9 | bits(w, 20, 12)) as u64, 10) << 3;
                let mode = if bit(w, 11) { Mode::Pre } else { Mode::Offset };
                return ok(
                    if bit(w, 23) { "ldrab" } else { "ldraa" },
                    vec![r(true, rt), mem(rn, disp, mode, 8)],
                );
            }
            if !bit(w, 24) && bit(w, 21) && bits(w, 11, 10) == 0 {
                return if vec { None } else { atomic(w) };
            }
            let prfm = !vec && size == 3 && opc == 2;
            let (stem, sfx, t, scale) = if vec {
                let s = if opc & 2 != 0 {
                    if size != 0 {
                        return None;
                    } else {
                        4
                    }
                } else {
                    size
                };
                (
                    if opc & 1 != 0 { "ldr" } else { "str" },
                    "",
                    fp(s as usize, rt),
                    s,
                )
            } else if prfm {
                ("prfm", "", prfop(rt), 3)
            } else {
                let (stem, sfx, x) = int_access(size, opc)?;
                (stem, sfx, r(x, rt), size)
            };
            let bytes = 1u8 << scale;
            if bit(w, 24) {
                return ok(
                    format!("{stem}{sfx}"),
                    vec![
                        t,
                        mem(rn, (bits(w, 21, 10) << scale) as i64, Mode::Offset, bytes),
                    ],
                );
            }
            if bit(w, 21) {
                let (opt, s) = (bits(w, 15, 13), bit(w, 12));
                if opt & 2 == 0 {
                    return None;
                }
                let ext = match (opt, s) {
                    (3, false) => None,
                    (3, true) => Some(("lsl", Some(scale as u8))),
                    (_, false) => Some((EXTEND[opt as usize], None)),
                    (_, true) => Some((EXTEND[opt as usize], Some(scale as u8))),
                };
                return ok(
                    format!("{stem}{sfx}"),
                    vec![
                        t,
                        mem_index(
                            rn,
                            r(opt & 1 != 0, bits(w, 20, 16)),
                            ext,
                            Mode::Offset,
                            bytes,
                        ),
                    ],
                );
            }
            let disp = sext(bits(w, 20, 12) as u64, 9);
            let (mode, infix) = match bits(w, 11, 10) {
                0 => (Mode::Offset, "u"),
                1 => (Mode::Post, ""),
                2 if vec || prfm => return None,
                2 => (Mode::Offset, "t"),
                _ => (Mode::Pre, ""),
            };
            if prfm {
                return if infix == "u" {
                    ok("prfum", vec![t, mem(rn, disp, mode, 0)])
                } else {
                    None
                };
            }
            // `ldr` -> `ldur` / `ldtr`; `ldrs` -> `ldurs`.
            let m = match infix {
                "" => format!("{stem}{sfx}"),
                i => format!("{}{i}r{}{sfx}", &stem[..2], &stem[3..]),
            };
            ok(m, vec![t, mem(rn, disp, mode, bytes)])
        }
        _ => None,
    }
}

/// (stem, width suffix, 64-bit register) for an integer load/store.
fn int_access(size: u32, opc: u32) -> Option<(&'static str, &'static str, bool)> {
    let sfx = ["b", "h", "", ""][size as usize];
    Some(match (size, opc) {
        (_, 0) => ("str", sfx, size == 3),
        (_, 1) => ("ldr", sfx, size == 3),
        (0 | 1, _) => ("ldrs", sfx, opc == 2),
        (2, 2) => ("ldrs", "w", true),
        _ => return None,
    })
}

fn prfop(rt: u32) -> Operand {
    let (t, l, p) = (bits(rt, 4, 3) as usize, bits(rt, 2, 1) as usize, rt & 1);
    if t == 3 || l == 3 {
        return Imm(rt as i64);
    }
    name(format!(
        "{}{}{}",
        ["pld", "pli", "pst"][t],
        ["l1", "l2", "l3"][l],
        if p == 0 { "keep" } else { "strm" }
    ))
}

fn exclusive(w: u32) -> Out {
    let (size, l, rs, o0) = (bits(w, 31, 30), bit(w, 22), bits(w, 20, 16), bit(w, 15));
    let (rt2, rn, rt) = (bits(w, 14, 10), bits(w, 9, 5), w & 31);
    let x = size == 3;
    let sfx = ["b", "h", "", ""][size as usize];
    let m = mem(rn, 0, Mode::Offset, 1 << size);
    let al = |a: bool, l: bool| match (a, l) {
        (true, true) => "al",
        (true, false) => "a",
        (false, true) => "l",
        _ => "",
    };
    match (bit(w, 23), bit(w, 21)) {
        // Compilers set the unused fields to ones; the CPU ignores them.
        (false, false) => {
            if l {
                ok(
                    format!("{}{sfx}", if o0 { "ldaxr" } else { "ldxr" }),
                    vec![r(x, rt), m],
                )
            } else {
                ok(
                    format!("{}{sfx}", if o0 { "stlxr" } else { "stxr" }),
                    vec![r(false, rs), r(x, rt), m],
                )
            }
        }
        (false, true) if size < 2 => {
            let x = size == 1;
            if rt2 != 31 || rs & 1 != 0 || rt & 1 != 0 {
                return None;
            }
            ok(
                format!("casp{}", al(l, o0)),
                vec![r(x, rs), r(x, rs + 1), r(x, rt), r(x, rt + 1), m],
            )
        }
        (false, true) if l => ok(
            if o0 { "ldaxp" } else { "ldxp" },
            vec![r(x, rt), r(x, rt2), m],
        ),
        (false, true) => ok(
            if o0 { "stlxp" } else { "stxp" },
            vec![r(false, rs), r(x, rt), r(x, rt2), m],
        ),
        (true, false) => {
            let n = match (l, o0) {
                (true, true) => "ldar",
                (false, true) => "stlr",
                (true, false) => "ldlar",
                _ => "stllr",
            };
            ok(format!("{n}{sfx}"), vec![r(x, rt), m])
        }
        (true, true) if rt2 == 31 => ok(
            format!("cas{}{sfx}", al(l, o0)),
            vec![r(x, rs), r(x, rt), m],
        ),
        (true, true) => None,
    }
}

fn atomic(w: u32) -> Out {
    let (size, a, l, rs) = (bits(w, 31, 30), bit(w, 23), bit(w, 22), bits(w, 20, 16));
    let (o3, opc, rn, rt) = (bit(w, 15), bits(w, 14, 12), bits(w, 9, 5), w & 31);
    let x = size == 3;
    let sfx = ["b", "h", "", ""][size as usize];
    let m = mem(rn, 0, Mode::Offset, 1 << size);
    if o3 && opc == 4 && a && !l {
        return ok(format!("ldapr{sfx}"), vec![r(x, rt), m]);
    }
    let op = match (o3, opc) {
        (false, o) => ["add", "clr", "eor", "set", "smax", "smin", "umax", "umin"][o as usize],
        (true, 0) => "",
        _ => return None,
    };
    let ord = match (a, l) {
        (true, true) => "al",
        (true, false) => "a",
        (false, true) => "l",
        _ => "",
    };
    if !o3 && rt == 31 && !a {
        return ok(format!("st{op}{ord}{sfx}"), vec![r(x, rs), m]);
    }
    ok(
        format!("{}{op}{ord}{sfx}", if o3 { "swp" } else { "ld" }),
        vec![r(x, rs), r(x, rt), m],
    )
}

fn simd_struct(w: u32) -> Out {
    let (q, l, post, rm) = (
        bits(w, 30, 30) as usize,
        bit(w, 22),
        bit(w, 23),
        bits(w, 20, 16),
    );
    let (size, rn, rt) = (bits(w, 11, 10) as usize, bits(w, 9, 5), w as u8 & 31);
    if bit(w, 31) || (!post && rm != 0) {
        return None;
    }
    let ldst = if l { "ld" } else { "st" };
    let (m, list, bytes) = if !bit(w, 24) {
        if bit(w, 21) {
            return None;
        }
        let (n, regs) = match bits(w, 15, 12) {
            0 => (4, 4),
            2 => (1, 4),
            4 => (3, 3),
            6 => (1, 3),
            7 => (1, 1),
            8 => (2, 2),
            10 => (1, 2),
            _ => return None,
        };
        if n > 1 && size == 3 && q == 0 {
            return None;
        }
        (
            format!("{ldst}{n}"),
            List(rt, regs, ARR[size][q], None),
            (regs as usize * (8 << q)) as i64,
        )
    } else {
        let (op, s, rr) = (
            bits(w, 15, 13),
            bits(w, 12, 12) as usize,
            bits(w, 21, 21) as usize,
        );
        let n = ((op as usize & 1) << 1 | rr) + 1;
        match op >> 1 {
            3 if l && s == 0 => (
                format!("ld{n}r"),
                List(rt, n as u8, ARR[size][q], None),
                (n << size) as i64,
            ),
            3 => return None,
            g => {
                let (e, lane) = match g {
                    0 => (0, q << 3 | s << 2 | size),
                    1 if size & 1 == 0 => (1, q << 2 | s << 1 | size >> 1),
                    2 if size == 0 => (2, q << 1 | s),
                    2 if size == 1 && s == 0 => (3, q),
                    _ => return None,
                };
                (
                    format!("{ldst}{n}"),
                    List(rt, n as u8, ELT[e], Some(lane as u8)),
                    (n << e) as i64,
                )
            }
        }
    };
    let at = match (post, rm) {
        (false, _) => mem(rn, 0, Mode::Offset, bytes as u8),
        (true, 31) => mem(rn, bytes, Mode::Post, bytes as u8),
        (true, _) => mem_index(rn, r(true, rm), None, Mode::Post, bytes as u8),
    };
    ok(m, vec![list, at])
}

fn dp_reg(w: u32) -> Out {
    let (x, op, s) = (bit(w, 31), bit(w, 30), bit(w, 29));
    let (rm, rn, rd) = (bits(w, 20, 16), bits(w, 9, 5), w & 31);
    let imm6 = bits(w, 15, 10);
    let shifted = |ops: &mut Vec<Operand>, ty: u32| {
        if imm6 != 0 || ty != 0 {
            ops.push(Shift(SHIFT[ty as usize], Some(imm6 as u8)));
        }
    };
    match bits(w, 28, 24) {
        0b01010 => {
            if !x && imm6 > 31 {
                return None;
            }
            let (ty, n) = (bits(w, 23, 22), bit(w, 21));
            let o = bits(w, 30, 29) as usize;
            if o == 1 && rn == 31 && (n || (imm6 == 0 && ty == 0)) {
                let mut ops = vec![r(x, rd), r(x, rm)];
                shifted(&mut ops, ty);
                return ok(if n { "mvn" } else { "mov" }, ops);
            }
            let mut ops = vec![r(x, rd), r(x, rn), r(x, rm)];
            shifted(&mut ops, ty);
            if o == 3 && !n && rd == 31 {
                ops.remove(0);
                return ok("tst", ops);
            }
            ok(
                [["and", "orr", "eor", "ands"], ["bic", "orn", "eon", "bics"]][n as usize][o],
                ops,
            )
        }
        0b01011 => {
            let mut ops;
            if bit(w, 21) {
                let (opt, sh) = (bits(w, 15, 13), bits(w, 12, 10));
                if bits(w, 23, 22) != 0 || sh > 4 {
                    return None;
                }
                ops = vec![
                    if s { r(x, rd) } else { rsp(x, rd) },
                    rsp(x, rn),
                    r(x && opt & 3 == 3, rm),
                ];
                // uxtx/uxtw is the plain form when a stack pointer is involved.
                let natural = opt == if x { 3 } else { 2 } && (rn == 31 || (rd == 31 && !s));
                if natural {
                    if sh != 0 {
                        ops.push(Shift("lsl", Some(sh as u8)));
                    }
                } else {
                    ops.push(Shift(EXTEND[opt as usize], (sh != 0).then_some(sh as u8)));
                }
            } else {
                let ty = bits(w, 23, 22);
                if ty == 3 || (!x && imm6 > 31) {
                    return None;
                }
                ops = vec![r(x, rd), r(x, rn), r(x, rm)];
                shifted(&mut ops, ty);
                if op && rn == 31 && !(s && rd == 31) {
                    ops.remove(1);
                    return ok(if s { "negs" } else { "neg" }, ops);
                }
            }
            if s && rd == 31 {
                ops.remove(0);
                return ok(if op { "cmp" } else { "cmn" }, ops);
            }
            ok(
                ["add", "adds", "sub", "subs"][bits(w, 30, 29) as usize],
                ops,
            )
        }
        0b11010 => match bits(w, 23, 21) {
            0 if imm6 == 0 => {
                if op && rn == 31 {
                    return ok(if s { "ngcs" } else { "ngc" }, vec![r(x, rd), r(x, rm)]);
                }
                ok(
                    ["adc", "adcs", "sbc", "sbcs"][bits(w, 30, 29) as usize],
                    vec![r(x, rd), r(x, rn), r(x, rm)],
                )
            }
            2 if s && !bit(w, 10) && !bit(w, 4) => {
                let b = if bit(w, 11) { Imm(rm as i64) } else { r(x, rm) };
                ok(
                    if op { "ccmp" } else { "ccmn" },
                    vec![
                        r(x, rn),
                        b,
                        Imm((w & 15) as i64),
                        name(CC[bits(w, 15, 12) as usize]),
                    ],
                )
            }
            4 if !s && !bit(w, 11) => {
                let cond = bits(w, 15, 12) as usize;
                let inc = bit(w, 10);
                let inv = || name(CC[cond ^ 1]);
                if cond < 14 && rn == rm && (op || inc) {
                    match (op, inc) {
                        (false, true) if rn == 31 => return ok("cset", vec![r(x, rd), inv()]),
                        (true, false) if rn == 31 => return ok("csetm", vec![r(x, rd), inv()]),
                        (false, true) => return ok("cinc", vec![r(x, rd), r(x, rn), inv()]),
                        (true, false) => return ok("cinv", vec![r(x, rd), r(x, rn), inv()]),
                        _ => return ok("cneg", vec![r(x, rd), r(x, rn), inv()]),
                    }
                }
                let m = [["csel", "csinc"], ["csinv", "csneg"]][op as usize][inc as usize];
                ok(m, vec![r(x, rd), r(x, rn), r(x, rm), name(CC[cond])])
            }
            6 if !op && !s => {
                let m = match imm6 {
                    2 => "udiv",
                    3 => "sdiv",
                    8 => "lsl",
                    9 => "lsr",
                    10 => "asr",
                    11 => "ror",
                    12 if x => return ok("pacga", vec![r(x, rd), r(x, rn), rsp(x, rm)]),
                    16..=23 => {
                        let sz = imm6 as usize & 3;
                        if (sz == 3) != x {
                            return None;
                        }
                        let m = format!(
                            "crc32{}{}",
                            if imm6 & 4 != 0 { "c" } else { "" },
                            ["b", "h", "w", "x"][sz]
                        );
                        return ok(m, vec![r(false, rd), r(false, rn), r(x, rm)]);
                    }
                    _ => return None,
                };
                ok(m, vec![r(x, rd), r(x, rn), r(x, rm)])
            }
            6 if op && !s => match (rm, imm6) {
                (0, 0) => ok("rbit", vec![r(x, rd), r(x, rn)]),
                (0, 1) => ok("rev16", vec![r(x, rd), r(x, rn)]),
                (0, 2) => ok(if x { "rev32" } else { "rev" }, vec![r(x, rd), r(x, rn)]),
                (0, 3) if x => ok("rev", vec![r(x, rd), r(x, rn)]),
                (0, 4) => ok("clz", vec![r(x, rd), r(x, rn)]),
                (0, 5) => ok("cls", vec![r(x, rd), r(x, rn)]),
                (1, o @ 0..=7) if x => {
                    let m = [
                        "pacia", "pacib", "pacda", "pacdb", "autia", "autib", "autda", "autdb",
                    ][o as usize];
                    ok(m, vec![r(x, rd), rsp(x, rn)])
                }
                (1, o @ 8..=15) if x && rn == 31 => {
                    let m = [
                        "paciza", "pacizb", "pacdza", "pacdzb", "autiza", "autizb", "autdza",
                        "autdzb",
                    ][o as usize - 8];
                    ok(m, vec![r(x, rd)])
                }
                (1, 16) if x && rn == 31 => ok("xpaci", vec![r(x, rd)]),
                (1, 17) if x && rn == 31 => ok("xpacd", vec![r(x, rd)]),
                _ => None,
            },
            _ => None,
        },
        0b11011 if bits(w, 30, 29) == 0 => {
            let (ra, o0) = (bits(w, 14, 10), bit(w, 15));
            let o31 = bits(w, 23, 21);
            let (wide, n) = match o31 {
                0 => (x, if o0 { "msub" } else { "madd" }),
                1 if x => (false, if o0 { "smsubl" } else { "smaddl" }),
                5 if x => (false, if o0 { "umsubl" } else { "umaddl" }),
                2 if x && !o0 => return ok("smulh", vec![r(x, rd), r(x, rn), r(x, rm)]),
                6 if x && !o0 => return ok("umulh", vec![r(x, rd), r(x, rn), r(x, rm)]),
                _ => return None,
            };
            if ra == 31 {
                let m = match n {
                    "madd" => "mul",
                    "msub" => "mneg",
                    "smaddl" => "smull",
                    "smsubl" => "smnegl",
                    "umaddl" => "umull",
                    _ => "umnegl",
                };
                return ok(m, vec![r(x, rd), r(wide, rn), r(wide, rm)]);
            }
            ok(n, vec![r(x, rd), r(wide, rn), r(wide, rm), r(x, ra)])
        }
        _ => None,
    }
}

fn fp_simd(w: u32) -> Out {
    match (bits(w, 31, 28), bits(w, 28, 24)) {
        (0b0001 | 0b1001, 0b11110 | 0b11111) => fp_scalar(w),
        (a, _) if a & 0b1001 == 0 => simd(w),
        (0b0101 | 0b0111, _) => simd_scalar(w),
        _ => None,
    }
}

fn fp_scalar(w: u32) -> Out {
    let (x, ty, rm, rn, rd) = (
        bit(w, 31),
        bits(w, 23, 22),
        bits(w, 20, 16),
        bits(w, 9, 5),
        w & 31,
    );
    // log2 bytes of the FP type.
    let t = match ty {
        0 => 2,
        1 => 3,
        3 => 1,
        _ => 9,
    };
    if bits(w, 28, 24) == 0b11111 {
        if x || t == 9 {
            return None;
        }
        let m =
            [["fmadd", "fmsub"], ["fnmadd", "fnmsub"]][bit(w, 21) as usize][bit(w, 15) as usize];
        return ok(
            m,
            vec![fp(t, rd), fp(t, rn), fp(t, rm), fp(t, bits(w, 14, 10))],
        );
    }
    let (rmode, opcode) = (bits(w, 20, 19) as usize, bits(w, 18, 16));
    if !bit(w, 21) {
        let scale = bits(w, 15, 10);
        if t == 9 || (!x && scale < 32) {
            return None;
        }
        let f = Imm(64 - scale as i64);
        return match (rmode, opcode) {
            (0, 2) => ok("scvtf", vec![fp(t, rd), r(x, rn), f]),
            (0, 3) => ok("ucvtf", vec![fp(t, rd), r(x, rn), f]),
            (3, 0) => ok("fcvtzs", vec![r(x, rd), fp(t, rn), f]),
            (3, 1) => ok("fcvtzu", vec![r(x, rd), fp(t, rn), f]),
            _ => None,
        };
    }
    let low = bits(w, 15, 10);
    if low == 0 {
        if ty == 2 && x && rmode == 1 {
            return match opcode {
                6 => ok("fmov", vec![r(true, rd), V(rn as u8, "d", Some(1))]),
                7 => ok("fmov", vec![V(rd as u8, "d", Some(1)), r(true, rn)]),
                _ => None,
            };
        }
        if t == 9 {
            return None;
        }
        return match (opcode, rmode) {
            (0 | 1, _) => ok(
                format!(
                    "fcvt{}{}",
                    ["n", "p", "m", "z"][rmode],
                    if opcode == 0 { "s" } else { "u" }
                ),
                vec![r(x, rd), fp(t, rn)],
            ),
            (2, 0) => ok("scvtf", vec![fp(t, rd), r(x, rn)]),
            (3, 0) => ok("ucvtf", vec![fp(t, rd), r(x, rn)]),
            (4, 0) => ok("fcvtas", vec![r(x, rd), fp(t, rn)]),
            (5, 0) => ok("fcvtau", vec![r(x, rd), fp(t, rn)]),
            (6, 3) if !x && t == 3 => ok("fjcvtzs", vec![r(x, rd), fp(t, rn)]),
            (6, 0) if t == 1 || x == (t == 3) => ok("fmov", vec![r(x, rd), fp(t, rn)]),
            (7, 0) if t == 1 || x == (t == 3) => ok("fmov", vec![fp(t, rd), r(x, rn)]),
            _ => None,
        };
    }
    if x || t == 9 {
        return None;
    }
    if low & 31 == 16 {
        let o = bits(w, 20, 15);
        let m = match o {
            0 => "fmov",
            1 => "fabs",
            2 => "fneg",
            3 => "fsqrt",
            4 | 5 | 7 => {
                let to = match o {
                    4 => 2,
                    5 => 3,
                    _ => 1,
                };
                return if to == t {
                    None
                } else {
                    ok("fcvt", vec![fp(to, rd), fp(t, rn)])
                };
            }
            8 => "frintn",
            9 => "frintp",
            10 => "frintm",
            11 => "frintz",
            12 => "frinta",
            14 => "frintx",
            15 => "frinti",
            _ => return None,
        };
        return ok(m, vec![fp(t, rd), fp(t, rn)]);
    }
    if low & 15 == 8 && low >> 4 == 0 {
        let m = if bit(w, 4) { "fcmpe" } else { "fcmp" };
        return match rd & 15 {
            0 => ok(m, vec![fp(t, rn), fp(t, rm)]),
            8 if rm == 0 => ok(m, vec![fp(t, rn), name("#0.0")]),
            _ => None,
        };
    }
    if low & 7 == 4 {
        return if rn == 0 {
            ok("fmov", vec![fp(t, rd), Float(fp_imm(bits(w, 20, 13)))])
        } else {
            None
        };
    }
    let cond = name(CC[bits(w, 15, 12) as usize]);
    match low & 3 {
        1 => ok(
            if bit(w, 4) { "fccmpe" } else { "fccmp" },
            vec![fp(t, rn), fp(t, rm), Imm((w & 15) as i64), cond],
        ),
        2 => {
            let m = [
                "fmul", "fdiv", "fadd", "fsub", "fmax", "fmin", "fmaxnm", "fminnm", "fnmul",
            ]
            .get(bits(w, 15, 12) as usize)?;
            ok(*m, vec![fp(t, rd), fp(t, rn), fp(t, rm)])
        }
        3 => ok("fcsel", vec![fp(t, rd), fp(t, rn), fp(t, rm), cond]),
        _ => None,
    }
}

/// Integer three-same names by opcode: (signed/U=0, unsigned/U=1).
const SAME: [(&str, &str); 24] = [
    ("shadd", "uhadd"),
    ("sqadd", "uqadd"),
    ("srhadd", "urhadd"),
    ("", ""),
    ("shsub", "uhsub"),
    ("sqsub", "uqsub"),
    ("cmgt", "cmhi"),
    ("cmge", "cmhs"),
    ("sshl", "ushl"),
    ("sqshl", "uqshl"),
    ("srshl", "urshl"),
    ("sqrshl", "uqrshl"),
    ("smax", "umax"),
    ("smin", "umin"),
    ("sabd", "uabd"),
    ("saba", "uaba"),
    ("add", "sub"),
    ("cmtst", "cmeq"),
    ("mla", "mls"),
    ("mul", "pmul"),
    ("smaxp", "umaxp"),
    ("sminp", "uminp"),
    ("sqdmulh", "sqrdmulh"),
    ("addp", ""),
];

/// FP three-same: indexed by `U << 1 | size<1>`, then opcode - 0x18.
const FSAME: [[&str; 8]; 4] = [
    [
        "fmaxnm", "fmla", "fadd", "fmulx", "fcmeq", "", "fmax", "frecps",
    ],
    ["fminnm", "fmls", "fsub", "", "", "", "fmin", "frsqrts"],
    [
        "fmaxnmp", "", "faddp", "fmul", "fcmge", "facge", "fmaxp", "fdiv",
    ],
    ["fminnmp", "", "fabd", "", "fcmgt", "facgt", "fminp", ""],
];

/// Two-register misc, floating point: (name, compares against #0.0).
fn fmisc(u: bool, hi: bool, op: u32) -> Option<(&'static str, bool)> {
    Some(match (u, hi, op) {
        (false, true, 0x0c) => ("fcmgt", true),
        (false, true, 0x0d) => ("fcmeq", true),
        (false, true, 0x0e) => ("fcmlt", true),
        (true, true, 0x0c) => ("fcmge", true),
        (true, true, 0x0d) => ("fcmle", true),
        (false, true, 0x0f) => ("fabs", false),
        (true, true, 0x0f) => ("fneg", false),
        (true, true, 0x1f) => ("fsqrt", false),
        (false, false, 0x18) => ("frintn", false),
        (false, false, 0x19) => ("frintm", false),
        (false, true, 0x18) => ("frintp", false),
        (false, true, 0x19) => ("frintz", false),
        (true, false, 0x18) => ("frinta", false),
        (true, false, 0x19) => ("frintx", false),
        (true, true, 0x19) => ("frinti", false),
        (false, false, 0x1a) => ("fcvtns", false),
        (false, false, 0x1b) => ("fcvtms", false),
        (false, false, 0x1c) => ("fcvtas", false),
        (false, false, 0x1d) => ("scvtf", false),
        (false, true, 0x1a) => ("fcvtps", false),
        (false, true, 0x1b) => ("fcvtzs", false),
        (false, true, 0x1d) => ("frecpe", false),
        (true, false, 0x1a) => ("fcvtnu", false),
        (true, false, 0x1b) => ("fcvtmu", false),
        (true, false, 0x1c) => ("fcvtau", false),
        (true, false, 0x1d) => ("ucvtf", false),
        (true, true, 0x1a) => ("fcvtpu", false),
        (true, true, 0x1b) => ("fcvtzu", false),
        (true, true, 0x1d) => ("frsqrte", false),
        _ => return None,
    })
}

/// Shift-by-immediate names by opcode.
fn shift_name(u: bool, op: u32) -> Option<&'static str> {
    Some(match (u, op) {
        (false, 0x00) => "sshr",
        (true, 0x00) => "ushr",
        (false, 0x02) => "ssra",
        (true, 0x02) => "usra",
        (false, 0x04) => "srshr",
        (true, 0x04) => "urshr",
        (false, 0x06) => "srsra",
        (true, 0x06) => "ursra",
        (true, 0x08) => "sri",
        (false, 0x0a) => "shl",
        (true, 0x0a) => "sli",
        (true, 0x0c) => "sqshlu",
        (false, 0x0e) => "sqshl",
        (true, 0x0e) => "uqshl",
        (false, 0x10) => "shrn",
        (true, 0x10) => "sqshrun",
        (false, 0x11) => "rshrn",
        (true, 0x11) => "sqrshrun",
        (false, 0x12) => "sqshrn",
        (true, 0x12) => "uqshrn",
        (false, 0x13) => "sqrshrn",
        (true, 0x13) => "uqrshrn",
        (false, 0x14) => "sshll",
        (true, 0x14) => "ushll",
        (false, 0x1c) => "scvtf",
        (true, 0x1c) => "ucvtf",
        (false, 0x1f) => "fcvtzs",
        (true, 0x1f) => "fcvtzu",
        _ => return None,
    })
}

fn simd(w: u32) -> Out {
    let (q, u, size) = (
        bits(w, 30, 30) as usize,
        bit(w, 29),
        bits(w, 23, 22) as usize,
    );
    let (rm, rn, rd) = (bits(w, 20, 16), bits(w, 9, 5), w & 31);
    let two =
        |m: &str| -> Cow<'static, str> { format!("{m}{}", if q == 1 { "2" } else { "" }).into() };
    match bits(w, 28, 24) {
        0b01110 if bit(w, 21) && bit(w, 10) => {
            let op = bits(w, 15, 11);
            if op == 3 {
                let t = ARR[0][q];
                let m =
                    [["and", "bic", "orr", "orn"], ["eor", "bsl", "bit", "bif"]][u as usize][size];
                if m == "orr" && rn == rm {
                    return ok("mov", vec![v(rd, t), v(rn, t)]);
                }
                return ok(m, vec![v(rd, t), v(rn, t), v(rm, t)]);
            }
            let (m, sz) = if op < 24 {
                let p = SAME[op as usize];
                let no_d = matches!(op, 0 | 2 | 4 | 12..=15 | 18 | 20 | 21);
                if (size == 3 && (q == 0 || no_d))
                    || (op == 19 && (if u { size != 0 } else { size == 3 }))
                    || (op == 22 && matches!(size, 0 | 3))
                {
                    return None;
                }
                (if u { p.1 } else { p.0 }, size)
            } else {
                if size & 1 == 1 && q == 0 {
                    return None;
                }
                (
                    FSAME[(u as usize) << 1 | size >> 1][op as usize - 24],
                    2 | size & 1,
                )
            };
            if m.is_empty() {
                return None;
            }
            let t = ARR[sz][q];
            ok(m, vec![v(rd, t), v(rn, t), v(rm, t)])
        }
        0b01110 if bit(w, 21) && bits(w, 11, 10) == 0 => {
            let op = bits(w, 15, 12);
            if size == 3 && op != 14 {
                return None;
            }
            let m = match (u, op) {
                (false, 0) => "saddl",
                (true, 0) => "uaddl",
                (false, 1) => "saddw",
                (true, 1) => "uaddw",
                (false, 2) => "ssubl",
                (true, 2) => "usubl",
                (false, 3) => "ssubw",
                (true, 3) => "usubw",
                (false, 4) => "addhn",
                (true, 4) => "raddhn",
                (false, 5) => "sabal",
                (true, 5) => "uabal",
                (false, 6) => "subhn",
                (true, 6) => "rsubhn",
                (false, 7) => "sabdl",
                (true, 7) => "uabdl",
                (false, 8) => "smlal",
                (true, 8) => "umlal",
                (false, 9) if size > 0 => "sqdmlal",
                (false, 10) => "smlsl",
                (true, 10) => "umlsl",
                (false, 11) if size > 0 => "sqdmlsl",
                (false, 12) => "smull",
                (true, 12) => "umull",
                (false, 13) if size > 0 => "sqdmull",
                (false, 14) if size == 0 => "pmull",
                (false, 14) if size == 3 => {
                    return ok(
                        two("pmull"),
                        vec![v(rd, "1q"), v(rn, ARR[3][q]), v(rm, ARR[3][q])],
                    )
                }
                _ => return None,
            };
            let (n, wide) = (ARR[size][q], ARR[size + 1][1]);
            let ops = match op {
                1 | 3 => vec![v(rd, wide), v(rn, wide), v(rm, n)],
                4 | 6 => vec![v(rd, n), v(rn, wide), v(rm, wide)],
                _ => vec![v(rd, wide), v(rn, n), v(rm, n)],
            };
            ok(two(m), ops)
        }
        0b01110 if bits(w, 21, 17) == 0b10000 && bits(w, 11, 10) == 2 => {
            let op = bits(w, 16, 12);
            let t = ARR[size][q];
            if op >= 0x0c && !matches!(op, 0x12..=0x14) {
                let (hi, dbl) = (size >= 2, size & 1);
                return match (u, hi, op) {
                    (false, false, 0x16) => ok(
                        two("fcvtn"),
                        vec![v(rd, ARR[1 + dbl][q]), v(rn, ARR[2 + dbl][1])],
                    ),
                    (true, false, 0x16) if dbl == 1 => {
                        ok(two("fcvtxn"), vec![v(rd, ARR[2][q]), v(rn, "2d")])
                    }
                    (false, false, 0x17) => ok(
                        two("fcvtl"),
                        vec![v(rd, ARR[2 + dbl][1]), v(rn, ARR[1 + dbl][q])],
                    ),
                    (_, true, 0x1c) if dbl == 0 => ok(
                        if u { "ursqrte" } else { "urecpe" },
                        vec![v(rd, ARR[2][q]), v(rn, ARR[2][q])],
                    ),
                    _ => {
                        let (m, zero) = fmisc(u, hi, op)?;
                        if dbl == 1 && q == 0 {
                            return None;
                        }
                        let t = ARR[2 + dbl][q];
                        let mut ops = vec![v(rd, t), v(rn, t)];
                        if zero {
                            ops.push(name("#0.0"));
                        }
                        ok(m, ops)
                    }
                };
            }
            let simple = |m: &'static str, bad: bool| {
                if bad {
                    None
                } else {
                    ok(m, vec![v(rd, t), v(rn, t)])
                }
            };
            let d1 = size == 3 && q == 0;
            match (u, op) {
                (false, 0) => simple("rev64", size == 3),
                (true, 0) => simple("rev32", size > 1),
                (false, 1) => simple("rev16", size > 0),
                (_, 2 | 6) if size < 3 => {
                    let m = match (u, op) {
                        (false, 2) => "saddlp",
                        (true, 2) => "uaddlp",
                        (false, _) => "sadalp",
                        _ => "uadalp",
                    };
                    ok(m, vec![v(rd, ARR[size + 1][q]), v(rn, t)])
                }
                (_, 3) => simple(if u { "usqadd" } else { "suqadd" }, d1),
                (_, 4) => simple(if u { "clz" } else { "cls" }, size == 3),
                (false, 5) => simple("cnt", size > 0),
                (true, 5) if size < 2 => ok(
                    if size == 0 { "mvn" } else { "rbit" },
                    vec![v(rd, ARR[0][q]), v(rn, ARR[0][q])],
                ),
                (_, 7) => simple(if u { "sqneg" } else { "sqabs" }, d1),
                (_, 8..=10) if !d1 => {
                    let m = match (u, op) {
                        (false, 8) => "cmgt",
                        (false, 9) => "cmeq",
                        (false, _) => "cmlt",
                        (true, 8) => "cmge",
                        (true, 9) => "cmle",
                        _ => return None,
                    };
                    ok(m, vec![v(rd, t), v(rn, t), Imm(0)])
                }
                (_, 11) => simple(if u { "neg" } else { "abs" }, d1),
                (_, 0x12 | 0x14) if size < 3 => {
                    let m = match (u, op) {
                        (false, 0x12) => "xtn",
                        (true, 0x12) => "sqxtun",
                        (false, _) => "sqxtn",
                        _ => "uqxtn",
                    };
                    ok(two(m), vec![v(rd, t), v(rn, ARR[size + 1][1])])
                }
                (true, 0x13) if size < 3 => ok(
                    two("shll"),
                    vec![v(rd, ARR[size + 1][1]), v(rn, t), Imm(8 << size)],
                ),
                _ => None,
            }
        }
        // AES
        0b01110
            if bits(w, 21, 17) == 0b10100 && bits(w, 11, 10) == 2 && q == 1 && !u && size == 0 =>
        {
            let m = match bits(w, 16, 12) {
                4 => "aese",
                5 => "aesd",
                6 => "aesmc",
                7 => "aesimc",
                _ => return None,
            };
            ok(m, vec![v(rd, "16b"), v(rn, "16b")])
        }
        0b01110 if bits(w, 21, 17) == 0b11000 && bits(w, 11, 10) == 2 => {
            let op = bits(w, 16, 12);
            if matches!(op, 0x0c | 0x0f) {
                let m = match (op, size >= 2) {
                    (0x0c, false) => "fmaxnmv",
                    (0x0c, true) => "fminnmv",
                    (_, false) => "fmaxv",
                    _ => "fminv",
                };
                return if u && size & 1 == 0 && q == 1 {
                    ok(m, vec![fp(2, rd), v(rn, "4s")])
                } else {
                    None
                };
            }
            if size == 3 || (size == 2 && q == 0) {
                return None;
            }
            let m = match (u, op) {
                (false, 3) => "saddlv",
                (true, 3) => "uaddlv",
                (false, 10) => "smaxv",
                (true, 10) => "umaxv",
                (false, 0x1a) => "sminv",
                (true, 0x1a) => "uminv",
                (false, 0x1b) => "addv",
                _ => return None,
            };
            ok(
                m,
                vec![fp(size + (op == 3) as usize, rd), v(rn, ARR[size][q])],
            )
        }
        // copy
        0b01110 if size == 0 && !bit(w, 21) && !bit(w, 15) && bit(w, 10) => {
            let (imm5, imm4) = (rm, bits(w, 14, 11));
            let e = imm5.trailing_zeros() as usize;
            if e > 3 {
                return None;
            }
            let lane = (imm5 >> (e + 1)) as u8;
            if u {
                return if q == 1 {
                    ok(
                        "mov",
                        vec![
                            V(rd as u8, ELT[e], Some(lane)),
                            V(rn as u8, ELT[e], Some((imm4 >> e) as u8)),
                        ],
                    )
                } else {
                    None
                };
            }
            match imm4 {
                0 if e < 3 || q == 1 => ok(
                    "dup",
                    vec![v(rd, ARR[e][q]), V(rn as u8, ELT[e], Some(lane))],
                ),
                1 if e < 3 || q == 1 => ok("dup", vec![v(rd, ARR[e][q]), r(e == 3, rn)]),
                3 if q == 1 => ok("mov", vec![V(rd as u8, ELT[e], Some(lane)), r(e == 3, rn)]),
                5 if e < 2 + q => ok("smov", vec![r(q == 1, rd), V(rn as u8, ELT[e], Some(lane))]),
                7 if (e == 3) == (q == 1) => ok(
                    if e >= 2 { "mov" } else { "umov" },
                    vec![r(q == 1, rd), V(rn as u8, ELT[e], Some(lane))],
                ),
                _ => None,
            }
        }
        // sdot/udot, sqrdmlah/sqrdmlsh
        0b01110 if !bit(w, 21) && bit(w, 15) && bit(w, 10) => match bits(w, 14, 11) {
            2 if size == 2 => ok(
                if u { "udot" } else { "sdot" },
                vec![v(rd, ARR[2][q]), v(rn, ARR[0][q]), v(rm, ARR[0][q])],
            ),
            o @ 0..=1 if u && matches!(size, 1 | 2) => {
                let t = ARR[size][q];
                ok(
                    if o == 0 { "sqrdmlah" } else { "sqrdmlsh" },
                    vec![v(rd, t), v(rn, t), v(rm, t)],
                )
            }
            _ => None,
        },
        // permute / table / ext
        0b01110 if !bit(w, 21) && !bit(w, 15) && bits(w, 11, 10) == 2 && !u => {
            if size == 3 && q == 0 {
                return None;
            }
            let m =
                ["", "uzp1", "trn1", "zip1", "", "uzp2", "trn2", "zip2"][bits(w, 14, 12) as usize];
            let t = ARR[size][q];
            if m.is_empty() {
                None
            } else {
                ok(m, vec![v(rd, t), v(rn, t), v(rm, t)])
            }
        }
        0b01110 if size == 0 && !bit(w, 21) && !bit(w, 15) && bits(w, 11, 10) == 0 && !u => {
            let t = ARR[0][q];
            ok(
                if bit(w, 12) { "tbx" } else { "tbl" },
                vec![
                    v(rd, t),
                    List(rn as u8, bits(w, 14, 13) as u8 + 1, "16b", None),
                    v(rm, t),
                ],
            )
        }
        0b01110 if size == 0 && !bit(w, 21) && !bit(w, 15) && !bit(w, 10) && u => {
            let (i, t) = (bits(w, 14, 11), ARR[0][q]);
            if q == 0 && i > 7 {
                None
            } else {
                ok("ext", vec![v(rd, t), v(rn, t), v(rm, t), Imm(i as i64)])
            }
        }
        0b01111 if bit(w, 10) && !bit(w, 23) => {
            let immh = bits(w, 22, 19);
            if immh == 0 {
                return modified_imm(w);
            }
            let op = bits(w, 15, 11);
            let m = shift_name(u, op)?;
            let e = immh.ilog2() as usize;
            let raw = bits(w, 22, 16) as i64;
            let (right, left) = ((16 << e) - raw, raw - (8 << e));
            match op {
                0x10..=0x13 if e < 3 => ok(
                    two(m),
                    vec![v(rd, ARR[e][q]), v(rn, ARR[e + 1][1]), Imm(right)],
                ),
                0x14 if e < 3 && left == 0 => ok(
                    two(if u { "uxtl" } else { "sxtl" }),
                    vec![v(rd, ARR[e + 1][1]), v(rn, ARR[e][q])],
                ),
                0x14 if e < 3 => ok(
                    two(m),
                    vec![v(rd, ARR[e + 1][1]), v(rn, ARR[e][q]), Imm(left)],
                ),
                0x10..=0x14 => None,
                _ if e == 3 && q == 0 => None,
                0x1c | 0x1f if e < 1 => None,
                0x0a | 0x0c | 0x0e => ok(m, vec![v(rd, ARR[e][q]), v(rn, ARR[e][q]), Imm(left)]),
                _ => ok(m, vec![v(rd, ARR[e][q]), v(rn, ARR[e][q]), Imm(right)]),
            }
        }
        0b01111 if !bit(w, 10) => by_element(w, false),
        _ => None,
    }
}

fn modified_imm(w: u32) -> Out {
    let (q, op, cmode, rd) = (
        bits(w, 30, 30) as usize,
        bit(w, 29),
        bits(w, 15, 12),
        w & 31,
    );
    let imm = bits(w, 18, 16) << 5 | bits(w, 9, 5);
    if bit(w, 11) {
        return None;
    }
    let with = |m: &'static str, t: &'static str, sh: Option<(&'static str, u8)>| {
        let mut ops = vec![v(rd, t), Imm(imm as i64)];
        if let Some((n, a)) = sh.filter(|s| s.1 != 0) {
            ops.push(Shift(n, Some(a)));
        }
        ok(m, ops)
    };
    let name4 = [["movi", "orr"], ["mvni", "bic"]][op as usize];
    match cmode {
        0..=7 => with(
            name4[cmode as usize & 1],
            ARR[2][q],
            Some(("lsl", (cmode as u8 >> 1) * 8)),
        ),
        8..=11 => with(
            name4[cmode as usize & 1],
            ARR[1][q],
            Some(("lsl", (cmode as u8 >> 1 & 1) * 8)),
        ),
        12 | 13 => with(
            name4[0],
            ARR[2][q],
            Some(("msl", if cmode == 12 { 8 } else { 16 })),
        ),
        14 if !op => with("movi", ARR[0][q], None),
        14 => {
            let m = (0..8)
                .filter(|i| imm >> i & 1 == 1)
                .fold(0u64, |a, i| a | 0xff << (8 * i));
            ok(
                "movi",
                vec![if q == 1 { v(rd, "2d") } else { fp(3, rd) }, Imm(m as i64)],
            )
        }
        _ if op && q == 0 => None,
        _ => ok(
            "fmov",
            vec![v(rd, if op { "2d" } else { ARR[2][q] }), Float(fp_imm(imm))],
        ),
    }
}

/// Vector × indexed element, vector or scalar destination.
fn by_element(w: u32, scalar: bool) -> Out {
    let (q, u, size) = (
        bits(w, 30, 30) as usize,
        bit(w, 29),
        bits(w, 23, 22) as usize,
    );
    let (l, m, h) = (bits(w, 21, 21), bits(w, 20, 20), bits(w, 11, 11));
    let (rm, op, rn, rd) = (bits(w, 19, 16), bits(w, 15, 12), bits(w, 9, 5), w & 31);
    let fpop = matches!(op, 1 | 5 | 9);
    let dot = op == 14;
    let (e, reg, lane) = match size {
        1 if !fpop => (1, rm, h << 2 | l << 1 | m),
        2 => (2, m << 4 | rm, h << 1 | l),
        3 if fpop && l == 0 => (3, m << 4 | rm, h),
        _ => return None,
    };
    let (n, long) = match (u, op) {
        (true, 0) => ("mla", false),
        (true, 4) => ("mls", false),
        (false, 8) => ("mul", false),
        (_, 2) => (if u { "umlal" } else { "smlal" }, true),
        (_, 6) => (if u { "umlsl" } else { "smlsl" }, true),
        (_, 10) => (if u { "umull" } else { "smull" }, true),
        (false, 3) => ("sqdmlal", true),
        (false, 7) => ("sqdmlsl", true),
        (false, 11) => ("sqdmull", true),
        (false, 12) => ("sqdmulh", false),
        (false, 13) => ("sqrdmulh", false),
        (true, 13) => ("sqrdmlah", false),
        (true, 15) => ("sqrdmlsh", false),
        (false, 1) => ("fmla", false),
        (false, 5) => ("fmls", false),
        (_, 9) => (if u { "fmulx" } else { "fmul" }, false),
        (_, 14) if size == 2 && !scalar => (if u { "udot" } else { "sdot" }, false),
        _ => return None,
    };
    if scalar {
        if !(fpop || matches!(op, 3 | 7 | 11..=13 | 15)) {
            return None;
        }
        let d = e + long as usize;
        return ok(
            n,
            vec![fp(d, rd), fp(e, rn), V(reg as u8, ELT[e], Some(lane as u8))],
        );
    }
    if e == 3 && q == 0 {
        return None;
    }
    if dot {
        return ok(
            n,
            vec![
                v(rd, ARR[2][q]),
                v(rn, ARR[0][q]),
                V(reg as u8, "4b", Some(lane as u8)),
            ],
        );
    }
    let el = V(reg as u8, ELT[e], Some(lane as u8));
    if long {
        return ok(
            format!("{n}{}", if q == 1 { "2" } else { "" }),
            vec![v(rd, ARR[e + 1][1]), v(rn, ARR[e][q]), el],
        );
    }
    ok(n, vec![v(rd, ARR[e][q]), v(rn, ARR[e][q]), el])
}

fn simd_scalar(w: u32) -> Out {
    let (u, size) = (bit(w, 29), bits(w, 23, 22) as usize);
    let (rm, rn, rd) = (bits(w, 20, 16), bits(w, 9, 5), w & 31);
    match bits(w, 28, 24) {
        0b11110 if bit(w, 21) && bit(w, 10) => {
            let op = bits(w, 15, 11);
            let (m, t) = if op < 24 {
                let p = SAME[op as usize];
                let any = matches!(op, 1 | 5 | 9 | 11) || (op == 22 && matches!(size, 1 | 2));
                if !(any || (size == 3 && matches!(op, 6..=8 | 10 | 16 | 17))) {
                    return None;
                }
                (if u { p.1 } else { p.0 }, size)
            } else {
                let m = FSAME[(u as usize) << 1 | size >> 1][op as usize - 24];
                if !matches!(
                    m,
                    "fmulx"
                        | "fcmeq"
                        | "frecps"
                        | "frsqrts"
                        | "fcmge"
                        | "facge"
                        | "fabd"
                        | "fcmgt"
                        | "facgt"
                ) {
                    return None;
                }
                (m, 2 | size & 1)
            };
            ok(m, vec![fp(t, rd), fp(t, rn), fp(t, rm)])
        }
        0b11110 if bits(w, 21, 17) == 0b10000 && bits(w, 11, 10) == 2 => {
            let op = bits(w, 16, 12);
            let same = |m: &'static str, t: usize| ok(m, vec![fp(t, rd), fp(t, rn)]);
            match (u, op) {
                (_, 3) => same(if u { "usqadd" } else { "suqadd" }, size),
                (_, 7) => same(if u { "sqneg" } else { "sqabs" }, size),
                (_, 8..=10) if size == 3 => {
                    let m = match (u, op) {
                        (false, 8) => "cmgt",
                        (false, 9) => "cmeq",
                        (false, _) => "cmlt",
                        (true, 8) => "cmge",
                        (true, 9) => "cmle",
                        _ => return None,
                    };
                    ok(m, vec![fp(3, rd), fp(3, rn), Imm(0)])
                }
                (_, 11) if size == 3 => same(if u { "neg" } else { "abs" }, 3),
                (_, 0x12 | 0x14) if size < 3 && (u || op == 0x14) => {
                    let m = match (u, op) {
                        (true, 0x12) => "sqxtun",
                        (false, _) => "sqxtn",
                        _ => "uqxtn",
                    };
                    ok(m, vec![fp(size, rd), fp(size + 1, rn)])
                }
                (true, 0x16) if size == 1 => ok("fcvtxn", vec![fp(2, rd), fp(3, rn)]),
                (false, 0x1f) if size >= 2 => same("frecpx", 2 | size & 1),
                _ if op >= 0x0c => {
                    let (m, zero) = fmisc(u, size >= 2, op)?;
                    if m.starts_with("frint") || matches!(m, "fabs" | "fneg" | "fsqrt") {
                        return None;
                    }
                    let t = 2 | size & 1;
                    let mut ops = vec![fp(t, rd), fp(t, rn)];
                    if zero {
                        ops.push(name("#0.0"));
                    }
                    ok(m, ops)
                }
                _ => None,
            }
        }
        0b11110 if bits(w, 21, 17) == 0b11000 && bits(w, 11, 10) == 2 => {
            let op = bits(w, 16, 12);
            if !u {
                return if op == 0x1b && size == 3 {
                    ok("addp", vec![fp(3, rd), v(rn, "2d")])
                } else {
                    None
                };
            }
            let m = match (op, size >= 2) {
                (0x0c, false) => "fmaxnmp",
                (0x0c, true) => "fminnmp",
                (0x0d, false) => "faddp",
                (0x0f, false) => "fmaxp",
                (0x0f, true) => "fminp",
                _ => return None,
            };
            ok(
                m,
                vec![
                    fp(2 | size & 1, rd),
                    v(rn, if size & 1 == 1 { "2d" } else { "2s" }),
                ],
            )
        }
        // three different: sqdmlal & co.
        0b11110 if bit(w, 21) && bits(w, 11, 10) == 0 && !u && matches!(size, 1 | 2) => {
            let m = match bits(w, 15, 12) {
                9 => "sqdmlal",
                11 => "sqdmlsl",
                13 => "sqdmull",
                _ => return None,
            };
            ok(m, vec![fp(size + 1, rd), fp(size, rn), fp(size, rm)])
        }
        // sha two-register
        0b11110 if bits(w, 23, 17) == 0b0010100 && bits(w, 11, 10) == 2 && !u => {
            match bits(w, 16, 12) {
                0 => ok("sha1h", vec![fp(2, rd), fp(2, rn)]),
                1 => ok("sha1su1", vec![v(rd, "4s"), v(rn, "4s")]),
                2 => ok("sha256su0", vec![v(rd, "4s"), v(rn, "4s")]),
                _ => None,
            }
        }
        0b11110 if size == 0 && !bit(w, 21) && !bit(w, 15) && bits(w, 11, 10) == 0 && !u => {
            match bits(w, 14, 12) {
                o @ 0..=2 => ok(
                    ["sha1c", "sha1p", "sha1m"][o as usize],
                    vec![fp(4, rd), fp(2, rn), v(rm, "4s")],
                ),
                3 => ok("sha1su0", vec![v(rd, "4s"), v(rn, "4s"), v(rm, "4s")]),
                o @ 4..=5 => ok(
                    ["sha256h", "sha256h2"][o as usize - 4],
                    vec![fp(4, rd), fp(4, rn), v(rm, "4s")],
                ),
                6 => ok("sha256su1", vec![v(rd, "4s"), v(rn, "4s"), v(rm, "4s")]),
                _ => None,
            }
        }
        0b11110 if size == 0 && !bit(w, 21) && bits(w, 15, 10) == 1 && !u => {
            let e = rm.trailing_zeros() as usize;
            if e > 3 {
                None
            } else {
                ok(
                    "mov",
                    vec![fp(e, rd), V(rn as u8, ELT[e], Some((rm >> (e + 1)) as u8))],
                )
            }
        }
        0b11111 if bit(w, 10) && !bit(w, 23) => {
            let (immh, op) = (bits(w, 22, 19), bits(w, 15, 11));
            let m = shift_name(u, op)?;
            let e = immh.checked_ilog2()? as usize;
            let raw = bits(w, 22, 16) as i64;
            let (right, left) = ((16 << e) - raw, raw - (8 << e));
            match op {
                0x10 | 0x11 if !u => None,
                0x10..=0x13 if e < 3 => ok(m, vec![fp(e, rd), fp(e + 1, rn), Imm(right)]),
                0x0c | 0x0e => ok(m, vec![fp(e, rd), fp(e, rn), Imm(left)]),
                0x0a if e == 3 => ok(m, vec![fp(e, rd), fp(e, rn), Imm(left)]),
                0x1c | 0x1f if e > 0 => ok(m, vec![fp(e, rd), fp(e, rn), Imm(right)]),
                0x00..=0x08 if e == 3 => ok(m, vec![fp(e, rd), fp(e, rn), Imm(right)]),
                _ => None,
            }
        }
        0b11111 if !bit(w, 10) => by_element(w, true),
        _ => None,
    }
}
