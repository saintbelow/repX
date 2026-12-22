//! Lifting machine instructions to a small expression language.
//!
//! x86 and AArch64 both become [`Stmt`]s over [`Expr`]s, so the decompiler and
//! the reasoning engine are written once. Nothing is dropped silently: an
//! instruction without a precise meaning here becomes an [`Expr::Opaque`]
//! carrying its mnemonic and inputs.
//!
//! One simplification is deliberate and worth knowing when reading output:
//! memory is assumed not to alias the stack frame unless a frame address
//! escapes.

use crate::arch::Arch;
use crate::disasm::{Flow, Insn, Mem, Mode, Operand, Reg, RegClass};

/// A storage location.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
pub enum Loc {
    /// General register; on AArch64, 31 is the stack pointer.
    Gpr(u8),
    Vec(u8),
    X87(u8),
    Mask(u8),
    Flags,
    /// Stack slot at an offset from the stack pointer at function entry.
    Slot(i64),
    /// A variable after renaming (index into the decompiler's table).
    Var(u32),
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub enum Op {
    Add,
    Sub,
    Mul,
    SDiv,
    UDiv,
    SRem,
    URem,
    And,
    Or,
    Xor,
    Shl,
    Shr,
    Sar,
    FAdd,
    FSub,
    FMul,
    FDiv,
    Eq,
    Ne,
    SLt,
    SLe,
    SGt,
    SGe,
    ULt,
    ULe,
    UGt,
    UGe,
    LAnd,
    LOr,
}

impl Op {
    pub fn symbol(self) -> &'static str {
        match self {
            Op::Add | Op::FAdd => "+",
            Op::Sub | Op::FSub => "-",
            Op::Mul | Op::FMul => "*",
            Op::SDiv | Op::UDiv | Op::FDiv => "/",
            Op::SRem | Op::URem => "%",
            Op::And => "&",
            Op::Or => "|",
            Op::Xor => "^",
            Op::Shl => "<<",
            Op::Shr | Op::Sar => ">>",
            Op::Eq => "==",
            Op::Ne => "!=",
            Op::SLt | Op::ULt => "<",
            Op::SLe | Op::ULe => "<=",
            Op::SGt | Op::UGt => ">",
            Op::SGe | Op::UGe => ">=",
            Op::LAnd => "&&",
            Op::LOr => "||",
        }
    }

    pub fn is_compare(self) -> bool {
        self.negated().is_some()
    }

    /// The comparison that is true exactly when this one is false.
    pub fn negated(self) -> Option<Op> {
        Some(match self {
            Op::Eq => Op::Ne,
            Op::Ne => Op::Eq,
            Op::SLt => Op::SGe,
            Op::SGe => Op::SLt,
            Op::SLe => Op::SGt,
            Op::SGt => Op::SLe,
            Op::ULt => Op::UGe,
            Op::UGe => Op::ULt,
            Op::ULe => Op::UGt,
            Op::UGt => Op::ULe,
            _ => return None,
        })
    }
}

/// What set the flags.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FlagOp {
    /// `a - b`
    Cmp,
    /// `a & b`
    Test,
    /// `a + b`
    Cmn,
    /// Floating-point compare.
    Float,
}

/// Architecture-neutral condition codes.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Cc {
    Eq,
    Ne,
    Ult,
    Uge,
    Ule,
    Ugt,
    Slt,
    Sge,
    Sle,
    Sgt,
    Neg,
    Pos,
    Overflow,
    NoOverflow,
    Parity,
    NoParity,
}

impl Cc {
    /// From an x86 (`ae`) or AArch64 (`hs`) suffix.
    pub fn parse(s: &str) -> Option<Cc> {
        Some(match s {
            "e" | "eq" => Cc::Eq,
            "ne" => Cc::Ne,
            "b" | "lo" => Cc::Ult,
            "ae" | "hs" => Cc::Uge,
            "be" | "ls" => Cc::Ule,
            "a" | "hi" => Cc::Ugt,
            "l" | "lt" => Cc::Slt,
            "ge" => Cc::Sge,
            "le" => Cc::Sle,
            "g" | "gt" => Cc::Sgt,
            "s" | "mi" => Cc::Neg,
            "ns" | "pl" => Cc::Pos,
            "o" | "vs" => Cc::Overflow,
            "no" | "vc" => Cc::NoOverflow,
            "p" => Cc::Parity,
            "np" => Cc::NoParity,
            _ => return None,
        })
    }

    /// Evaluate against literal AArch64 `nzcv` bits.
    fn eval(self, nzcv: u8) -> bool {
        let (n, z, c, v) = (nzcv & 8 != 0, nzcv & 4 != 0, nzcv & 2 != 0, nzcv & 1 != 0);
        match self {
            Cc::Eq => z,
            Cc::Ne => !z,
            Cc::Uge => c,
            Cc::Ult => !c,
            Cc::Neg => n,
            Cc::Pos => !n,
            Cc::Overflow | Cc::Parity => v,
            Cc::NoOverflow | Cc::NoParity => !v,
            Cc::Ugt => c && !z,
            Cc::Ule => !c || z,
            Cc::Sge => n == v,
            Cc::Slt => n != v,
            Cc::Sgt => !z && n == v,
            Cc::Sle => z || n != v,
        }
    }
}

#[derive(Clone, PartialEq, Debug)]
pub enum Expr {
    Const(u64),
    Loc(Loc),
    /// Read `size` bytes at an address.
    Load(Box<Expr>, u8),
    /// Binary operation at an operand size in bytes.
    Bin(Op, Box<Expr>, Box<Expr>, u8),
    Not(Box<Expr>),
    /// Logical negation.
    LNot(Box<Expr>),
    Neg(Box<Expr>),
    /// The low `n` bytes, zero-extended.
    Cast(u8, Box<Expr>),
    /// Sign extension: `(from, to, value)`, in bytes.
    Sext(u8, u8, Box<Expr>),
    Select(Box<Expr>, Box<Expr>, Box<Expr>),
    Flags(FlagOp, Box<Expr>, Box<Expr>, u8),
    /// AArch64 `ccmp`: if the condition holds, these flags, else literal nzcv.
    CondFlags(Box<Expr>, Box<Expr>, u8),
    /// A condition whose flags couldn't be traced.
    Cond(Cc, Box<Expr>),
    /// Address of a stack slot.
    SlotAddr(i64),
    Call(Box<Target>, Vec<Expr>),
    /// Anything else: an intrinsic with inputs.
    Opaque(String, Vec<Expr>),
}

impl Expr {
    pub fn zero() -> Expr {
        Expr::Const(0)
    }

    pub fn bin(op: Op, a: Expr, b: Expr, size: u8) -> Expr {
        Expr::Bin(op, Box::new(a), Box::new(b), size)
    }

    /// Visit this expression and everything inside it.
    pub fn walk(&self, f: &mut impl FnMut(&Expr)) {
        f(self);
        match self {
            Expr::Load(a, _)
            | Expr::Not(a)
            | Expr::LNot(a)
            | Expr::Neg(a)
            | Expr::Cast(_, a)
            | Expr::Sext(_, _, a)
            | Expr::Cond(_, a) => a.walk(f),
            Expr::Bin(_, a, b, _) | Expr::Flags(_, a, b, _) | Expr::CondFlags(a, b, _) => {
                a.walk(f);
                b.walk(f);
            }
            Expr::Select(a, b, c) => {
                a.walk(f);
                b.walk(f);
                c.walk(f);
            }
            Expr::Opaque(_, v) => v.iter().for_each(|e| e.walk(f)),
            Expr::Call(t, v) => {
                if let Target::Expr(e) = &**t {
                    e.walk(f);
                }
                v.iter().for_each(|e| e.walk(f));
            }
            Expr::Const(_) | Expr::Loc(_) | Expr::SlotAddr(_) => {}
        }
    }

    /// Rewrite bottom-up.
    pub fn map(self, f: &mut impl FnMut(Expr) -> Expr) -> Expr {
        let mut b = |e: Box<Expr>| Box::new(e.map(f));
        let e = match self {
            Expr::Load(a, s) => Expr::Load(b(a), s),
            Expr::Not(a) => Expr::Not(b(a)),
            Expr::LNot(a) => Expr::LNot(b(a)),
            Expr::Neg(a) => Expr::Neg(b(a)),
            Expr::Cast(t, a) => Expr::Cast(t, b(a)),
            Expr::Sext(s, t, a) => Expr::Sext(s, t, b(a)),
            Expr::Cond(c, a) => Expr::Cond(c, b(a)),
            Expr::Bin(o, x, y, s) => Expr::Bin(o, b(x), b(y), s),
            Expr::Flags(o, x, y, s) => Expr::Flags(o, b(x), b(y), s),
            Expr::CondFlags(x, y, n) => Expr::CondFlags(b(x), b(y), n),
            Expr::Select(x, y, z) => Expr::Select(b(x), b(y), b(z)),
            Expr::Opaque(n, v) => Expr::Opaque(n, v.into_iter().map(|e| e.map(f)).collect()),
            Expr::Call(t, v) => {
                let t = match *t {
                    Target::Expr(e) => Target::Expr(e.map(f)),
                    t => t,
                };
                Expr::Call(Box::new(t), v.into_iter().map(|e| e.map(f)).collect())
            }
            e => e,
        };
        f(e)
    }

    pub fn has_load(&self) -> bool {
        let mut hit = false;
        self.walk(&mut |e| hit |= matches!(e, Expr::Load(..) | Expr::Opaque(..) | Expr::Call(..)));
        hit
    }

    /// Number of nodes, to stop inlining from building unreadable lines.
    pub fn weight(&self) -> usize {
        let mut n = 0;
        self.walk(&mut |_| n += 1);
        n
    }

    /// Logical negation, pushed inward where that reads better.
    pub fn negate(self) -> Expr {
        match self {
            Expr::Bin(op, a, b, s) if op.negated().is_some() => {
                Expr::Bin(op.negated().unwrap_or(op), a, b, s)
            }
            Expr::Bin(Op::LAnd, a, b, s) => Expr::bin(Op::LOr, a.negate(), b.negate(), s),
            Expr::Bin(Op::LOr, a, b, s) => Expr::bin(Op::LAnd, a.negate(), b.negate(), s),
            Expr::LNot(a) => *a,
            e => Expr::LNot(Box::new(e)),
        }
    }
}

/// The boolean an architectural condition means, given what set the flags.
pub fn condition(cc: Cc, flags: &Expr) -> Expr {
    let bin = |op, a: &Expr, b: &Expr, s| Expr::bin(op, a.clone(), b.clone(), s);
    match flags {
        Expr::Flags(FlagOp::Cmp, a, b, s) => {
            let op = match cc {
                Cc::Eq => Op::Eq,
                Cc::Ne => Op::Ne,
                Cc::Ult => Op::ULt,
                Cc::Uge => Op::UGe,
                Cc::Ule => Op::ULe,
                Cc::Ugt => Op::UGt,
                Cc::Slt => Op::SLt,
                Cc::Sge => Op::SGe,
                Cc::Sle => Op::SLe,
                Cc::Sgt => Op::SGt,
                Cc::Neg | Cc::Pos => {
                    let diff = if **b == Expr::zero() {
                        (**a).clone()
                    } else {
                        bin(Op::Sub, a, b, *s)
                    };
                    return Expr::bin(
                        if cc == Cc::Neg { Op::SLt } else { Op::SGe },
                        diff,
                        Expr::zero(),
                        *s,
                    );
                }
                _ => return Expr::Cond(cc, Box::new(flags.clone())),
            };
            bin(op, a, b, *s)
        }
        Expr::Flags(k @ (FlagOp::Test | FlagOp::Cmn), a, b, s) => {
            let op = match cc {
                Cc::Eq => Op::Eq,
                Cc::Ne => Op::Ne,
                Cc::Neg => Op::SLt,
                Cc::Pos => Op::SGe,
                // `test` clears carry and overflow.
                Cc::Ule if *k == FlagOp::Test => Op::Eq,
                Cc::Ugt if *k == FlagOp::Test => Op::Ne,
                Cc::Slt if *k == FlagOp::Test => Op::SLt,
                Cc::Sge if *k == FlagOp::Test => Op::SGe,
                Cc::Sle if *k == FlagOp::Test => Op::SLe,
                Cc::Sgt if *k == FlagOp::Test => Op::SGt,
                _ => return Expr::Cond(cc, Box::new(flags.clone())),
            };
            let v = match k {
                FlagOp::Test if a == b => (**a).clone(),
                FlagOp::Test => bin(Op::And, a, b, *s),
                _ => bin(Op::Add, a, b, *s),
            };
            Expr::bin(op, v, Expr::zero(), *s)
        }
        Expr::Flags(FlagOp::Float, a, b, s) => {
            let op = match cc {
                Cc::Eq => Op::Eq,
                Cc::Ne => Op::Ne,
                Cc::Ugt | Cc::Sgt => Op::SGt,
                Cc::Uge | Cc::Sge | Cc::Pos => Op::SGe,
                Cc::Ult | Cc::Slt | Cc::Neg => Op::SLt,
                Cc::Ule | Cc::Sle => Op::SLe,
                Cc::Parity | Cc::Overflow => {
                    return Expr::Opaque("isunordered".into(), vec![(**a).clone(), (**b).clone()])
                }
                Cc::NoParity | Cc::NoOverflow => {
                    return Expr::LNot(Box::new(Expr::Opaque(
                        "isunordered".into(),
                        vec![(**a).clone(), (**b).clone()],
                    )))
                }
            };
            bin(op, a, b, *s)
        }
        Expr::CondFlags(c, f, nzcv) => {
            let then = condition(cc, f);
            if cc.eval(*nzcv) {
                Expr::bin(Op::LOr, (**c).clone().negate(), then, 1)
            } else {
                Expr::bin(Op::LAnd, (**c).clone(), then, 1)
            }
        }
        f => Expr::Cond(cc, Box::new(f.clone())),
    }
}

#[derive(Clone, PartialEq, Debug)]
pub enum Target {
    Addr(u64),
    /// Through a pointer.
    Expr(Expr),
}

#[derive(Clone, PartialEq, Debug)]
pub enum Kind {
    /// Write the low `size` bytes of a location (the rest becomes zero).
    Set(Loc, u8, Expr),
    Store(Expr, u8, Expr),
    /// `args` is filled in by the decompiler, which knows the convention.
    Call {
        target: Target,
        args: Vec<Expr>,
        tail: bool,
    },
    Return(Option<Expr>),
    Branch(Expr),
    /// Indirect jump through a table, switching on this value.
    Switch(Expr),
    /// `ud2`, `brk`…
    Trap(String),
}

#[derive(Clone, PartialEq, Debug)]
pub struct Stmt {
    pub addr: u64,
    pub kind: Kind,
}

pub struct Lifter {
    pub arch: Arch,
}

fn loc(r: Reg) -> Option<Loc> {
    Some(match r.class {
        RegClass::Gp8 | RegClass::Gp8High | RegClass::Gp16 | RegClass::Gp32 | RegClass::Gp64 => {
            Loc::Gpr(r.num)
        }
        RegClass::W | RegClass::X => match r.num {
            31 => return None,
            32 => Loc::Gpr(31),
            n => Loc::Gpr(n),
        },
        RegClass::Xmm
        | RegClass::Ymm
        | RegClass::Zmm
        | RegClass::FpB
        | RegClass::FpH
        | RegClass::FpS
        | RegClass::FpD
        | RegClass::FpQ => Loc::Vec(r.num),
        RegClass::Mmx | RegClass::X87 => Loc::X87(r.num),
        RegClass::Mask => Loc::Mask(r.num),
        _ => return None,
    })
}

/// Stands in for an operand an instruction turned out not to have.
fn missing() -> Expr {
    Expr::Opaque("__missing".into(), vec![])
}

fn low(e: Expr, size: u8) -> Expr {
    match e {
        Expr::Const(v) if size < 8 => Expr::Const(v & ((1 << (size as u32 * 8)) - 1)),
        e => Expr::Cast(size, Box::new(e)),
    }
}

impl Lifter {
    pub fn sp(&self) -> Loc {
        Loc::Gpr(if self.arch == Arch::AArch64 { 31 } else { 4 })
    }

    pub fn word(&self) -> u8 {
        if self.arch == Arch::X86 {
            4
        } else {
            8
        }
    }

    /// The register results come back in.
    pub fn ret(&self) -> Loc {
        Loc::Gpr(0)
    }

    fn reg(&self, r: Reg) -> Expr {
        match loc(r) {
            None if matches!(r.class, RegClass::W | RegClass::X) => Expr::zero(),
            None => Expr::Opaque(r.to_string(), vec![]),
            Some(l) => {
                let v = Expr::Loc(l);
                match r.class {
                    RegClass::Gp8High => low(Expr::bin(Op::Shr, v, Expr::Const(8), 4), 1),
                    _ if matches!(l, Loc::Gpr(_)) && r.size() < self.word() => low(v, r.size()),
                    _ => v,
                }
            }
        }
    }

    fn addr(&self, m: &Mem) -> Expr {
        let w = self.word();
        if let Some(a) = m.addr {
            if m.segment.map_or(true, |s| s.num < 4) {
                return Expr::Const(a);
            }
        }
        let mut e: Option<Expr> = None;
        let mut add = |x: Expr| {
            e = Some(match e.take() {
                None => x,
                Some(a) => Expr::bin(Op::Add, a, x, w),
            });
        };
        if let Some(s) = m.segment.filter(|s| s.num >= 4) {
            add(Expr::Opaque(format!("{s}_base"), vec![]));
        }
        if let Some(b) = m.base {
            add(self.reg(b));
        }
        if let Some((r, scale)) = m.index {
            let mut x = self.reg(r);
            if let Some((ext, _)) = m.ext.filter(|e| e.0 != "lsl") {
                if ext == "sxtw" {
                    x = Expr::Sext(4, 8, Box::new(x));
                }
            }
            add(if scale > 1 {
                Expr::bin(Op::Mul, x, Expr::Const(scale as u64), w)
            } else {
                x
            });
        }
        if m.disp != 0 && m.mode != Mode::Post {
            add(Expr::Const(if w == 4 {
                m.disp as u32 as u64
            } else {
                m.disp as u64
            }));
        }
        e.unwrap_or(Expr::Const(m.disp as u64))
    }

    /// The value of an operand used as a `size`-byte source.
    pub(crate) fn read(&self, o: &Operand, size: u8) -> Expr {
        match o {
            Operand::Reg(r) => self.reg(*r),
            Operand::Mem(m) => Expr::Load(
                Box::new(self.addr(m)),
                if m.size == 0 { size } else { m.size },
            ),
            Operand::Imm(v) | Operand::Dec(v) => {
                let v = *v as u64;
                Expr::Const(if size < 8 {
                    v & ((1 << (size as u32 * 8)) - 1)
                } else {
                    v
                })
            }
            Operand::Bits(v) | Operand::Target(v) | Operand::Addr(v) => Expr::Const(*v),
            Operand::Float(v) => Expr::Opaque(format!("{v:?}"), vec![]),
            Operand::Vec(n, t, None) => Expr::Opaque(t.to_string(), vec![Expr::Loc(Loc::Vec(*n))]),
            Operand::Vec(n, t, Some(l)) => {
                Expr::Opaque(format!("{t}{l}"), vec![Expr::Loc(Loc::Vec(*n))])
            }
            Operand::List(n, c, ..) => Expr::Opaque(
                "vregs".into(),
                (0..*c).map(|i| Expr::Loc(Loc::Vec((n + i) & 31))).collect(),
            ),
            Operand::Shift(n, _) => Expr::Opaque((*n).into(), vec![]),
            Operand::Name(n) if n == "#0.0" => Expr::zero(),
            Operand::Name(n) => Expr::Opaque(n.to_string(), vec![]),
            Operand::Far(..) => Expr::Opaque(o.to_string(), vec![]),
        }
    }

    pub(crate) fn width(&self, o: &Operand) -> u8 {
        match o {
            Operand::Reg(r) => r.size(),
            Operand::Mem(m) if m.size != 0 => m.size,
            Operand::Vec(..) => 16,
            _ => self.word(),
        }
    }

    pub(crate) fn write(&self, o: &Operand, e: Expr) -> Option<Kind> {
        Some(match o {
            Operand::Reg(r) => {
                let l = loc(*r)?;
                // x86 keeps the rest of the register on 8- and 16-bit writes.
                let keep: u64 = match r.class {
                    RegClass::Gp8 => !0xff,
                    RegClass::Gp8High => !0xff00,
                    RegClass::Gp16 => !0xffff,
                    _ => return Some(Kind::Set(l, r.size(), e)),
                };
                let w = self.word();
                let keep = if w == 4 { keep & 0xffff_ffff } else { keep };
                let mut new = low(e, r.size());
                if r.class == RegClass::Gp8High {
                    new = Expr::bin(Op::Shl, new, Expr::Const(8), w);
                }
                let old = Expr::bin(Op::And, Expr::Loc(l), Expr::Const(keep), w);
                Kind::Set(l, w, Expr::bin(Op::Or, old, new, w))
            }
            Operand::Mem(m) => Kind::Store(self.addr(m), m.size.max(1), e),
            Operand::Vec(n, _, _) => Kind::Set(Loc::Vec(*n), 16, e),
            _ => return None,
        })
    }

    /// Lift one instruction. `before` is the code leading up to it in the
    /// block; `wants` is the condition that will next test the flags.
    pub fn lift(&self, i: &Insn, before: &[Insn], wants: Option<Cc>) -> Vec<Stmt> {
        let mut out = Vec::new();
        if self.arch == Arch::AArch64 {
            self.a64(i, &mut out);
        } else {
            self.x86(i, before, wants, &mut out);
        }
        out.into_iter()
            .map(|kind| Stmt { addr: i.addr, kind })
            .collect()
    }

    /// The condition an instruction tests, if any.
    pub fn tests(&self, i: &Insn) -> Option<Cc> {
        let m = &*i.mnemonic;
        if self.arch == Arch::AArch64 {
            if let Some(c) = m.strip_prefix("b.") {
                return Cc::parse(c);
            }
            return match i.ops.last() {
                Some(Operand::Name(n)) => Cc::parse(n),
                _ => None,
            };
        }
        ["cmov", "set", "j"]
            .iter()
            .find_map(|p| m.strip_prefix(p))
            .and_then(Cc::parse)
    }

    /// Whether an instruction redefines the flags.
    pub fn sets_flags(&self, i: &Insn) -> bool {
        let m = &*i.mnemonic;
        if self.arch == Arch::AArch64 {
            return matches!(
                m,
                "cmp"
                    | "cmn"
                    | "tst"
                    | "subs"
                    | "adds"
                    | "ands"
                    | "bics"
                    | "ccmp"
                    | "ccmn"
                    | "fcmp"
                    | "fcmpe"
                    | "negs"
            );
        }
        !(i.flow != Flow::Next
            || m.starts_with("mov")
            || m.starts_with("cmov")
            || m.starts_with("set")
            || m.starts_with("nop")
            || matches!(
                m,
                "lea" | "push" | "pop" | "not" | "xchg" | "cdq" | "cqo" | "cdqe" | "cwde" | "leave"
            ))
            && !i.ops.iter().any(|o| {
                matches!(o, Operand::Reg(r) if r.class == RegClass::Xmm) && !m.contains("comis")
            })
    }

    fn x86(&self, i: &Insn, before: &[Insn], wants: Option<Cc>, out: &mut Vec<Kind>) {
        let m = &*i.mnemonic;
        let ops = i.ops.as_slice();
        let word = self.word();
        let sp = Expr::Loc(self.sp());
        let size = ops.first().map_or(word, |o| self.width(o));
        let get = |k: usize| ops.get(k).map_or_else(missing, |o| self.read(o, size));
        let put = |out: &mut Vec<Kind>, e: Expr| out.extend(self.write(&ops[0], e));
        let flags = |op, a, b| {
            Kind::Set(
                Loc::Flags,
                1,
                Expr::Flags(op, Box::new(a), Box::new(b), size),
            )
        };
        let push = |out: &mut Vec<Kind>, e: Expr| {
            // `push [esp+8]` computes its address from the old stack pointer.
            let down = Expr::bin(Op::Sub, sp.clone(), Expr::Const(word as u64), word);
            out.push(Kind::Store(down.clone(), word, e));
            out.push(Kind::Set(self.sp(), word, down));
        };
        // Only zero/sign tests can be answered from the result itself.
        let by_result = !matches!(
            wants,
            Some(
                Cc::Ult
                    | Cc::Uge
                    | Cc::Ule
                    | Cc::Ugt
                    | Cc::Slt
                    | Cc::Sge
                    | Cc::Sle
                    | Cc::Sgt
                    | Cc::Overflow
                    | Cc::NoOverflow
            )
        );
        // `op dst, src` with flags taken from the result where possible.
        let arith = |out: &mut Vec<Kind>, op: Op, a: Expr, b: Expr| {
            let flag_after = by_result && matches!(ops[0], Operand::Reg(_));
            if !flag_after {
                let k = match op {
                    Op::Sub => FlagOp::Cmp,
                    Op::Add => FlagOp::Cmn,
                    _ => FlagOp::Test,
                };
                if matches!(op, Op::Sub | Op::Add | Op::And) {
                    out.push(flags(k, a.clone(), b.clone()));
                } else {
                    let v = Expr::bin(op, a.clone(), b.clone(), size);
                    out.push(flags(FlagOp::Cmp, v, Expr::zero()));
                }
            }
            out.extend(self.write(&ops[0], Expr::bin(op, a, b, size)));
            if flag_after {
                out.push(flags(FlagOp::Cmp, self.read(&ops[0], size), Expr::zero()));
            }
        };
        // `call next; pop reg` reads the program counter.
        if i.flow == Flow::Call && i.target == Some(i.next()) {
            push(out, Expr::Const(i.next()));
            return;
        }
        match i.flow {
            Flow::Call | Flow::Jump => {
                let target = match i.target {
                    Some(t) => Target::Addr(t),
                    None if ops.is_empty() => return,
                    None => Target::Expr(self.read(&ops[0], word)),
                };
                out.push(Kind::Call {
                    target,
                    args: vec![],
                    tail: i.flow == Flow::Jump,
                });
                return;
            }
            Flow::Branch => {
                let f = Expr::Loc(Loc::Flags);
                let cond = match m.strip_prefix('j').and_then(Cc::parse) {
                    Some(cc) => Expr::Cond(cc, Box::new(f)),
                    None if m.ends_with("cxz") => {
                        Expr::bin(Op::Eq, Expr::Loc(Loc::Gpr(1)), Expr::zero(), word)
                    }
                    None => {
                        let c = Expr::Loc(Loc::Gpr(1));
                        out.push(Kind::Set(
                            Loc::Gpr(1),
                            word,
                            Expr::bin(Op::Sub, c.clone(), Expr::Const(1), word),
                        ));
                        // `loop` tests the count after decrementing it.
                        Expr::bin(Op::Ne, c, Expr::zero(), word)
                    }
                };
                out.push(Kind::Branch(cond));
                return;
            }
            Flow::Return => {
                out.push(Kind::Return(None));
                return;
            }
            Flow::Stop => {
                out.push(Kind::Trap(i.to_string()));
                return;
            }
            Flow::Next => {}
        }
        let same = ops.len() >= 2 && ops[ops.len() - 2] == ops[ops.len() - 1];
        match m {
            _ if m.starts_with("nop")
                || m.starts_with("endbr")
                || m.starts_with("prefetch")
                || m == "pause" => {}
            "mov" | "movabs" | "movaps" | "movups" | "movapd" | "movupd" | "movdqa" | "movdqu"
            | "movd" | "movq" => put(out, get(1)),
            "movss" | "movsd"
                if ops.len() == 2
                    && !i.ops.iter().any(
                        |o| matches!(o, Operand::Mem(m) if m.segment.is_some_and(|s| s.num == 0)),
                    ) =>
            {
                put(out, get(1))
            }
            "movzx" => put(out, self.read(&ops[1], 1)),
            "movsx" | "movsxd" => put(
                out,
                Expr::Sext(self.width(&ops[1]), size, Box::new(self.read(&ops[1], 4))),
            ),
            "lea" => {
                if let Operand::Mem(x) = &ops[1] {
                    put(out, self.addr(x));
                }
            }
            "add" => arith(out, Op::Add, get(0), get(1)),
            "sub" if same => put(out, Expr::zero()),
            "sub" => arith(out, Op::Sub, get(0), get(1)),
            "and" => arith(out, Op::And, get(0), get(1)),
            "or" => arith(out, Op::Or, get(0), get(1)),
            "xor" if same => {
                put(out, Expr::zero());
                out.push(flags(FlagOp::Cmp, Expr::zero(), Expr::zero()));
            }
            "xor" => arith(out, Op::Xor, get(0), get(1)),
            "inc" => arith(out, Op::Add, get(0), Expr::Const(1)),
            "dec" => arith(out, Op::Sub, get(0), Expr::Const(1)),
            "shl" | "shr" | "sar" => {
                let n = if ops.len() > 1 {
                    self.read(&ops[1], 1)
                } else {
                    Expr::Const(1)
                };
                arith(
                    out,
                    match m {
                        "shl" => Op::Shl,
                        "shr" => Op::Shr,
                        _ => Op::Sar,
                    },
                    get(0),
                    n,
                );
            }
            "neg" => {
                let v = Expr::Neg(Box::new(get(0)));
                put(out, v);
                out.push(flags(FlagOp::Cmp, get(0), Expr::zero()));
            }
            "not" => put(out, Expr::Not(Box::new(get(0)))),
            "imul" if ops.len() >= 2 => {
                let (a, b) = if ops.len() == 3 {
                    (get(1), get(2))
                } else {
                    (get(0), get(1))
                };
                put(out, Expr::bin(Op::Mul, a, b, size));
            }
            "mul" | "imul" if size >= 4 => {
                let a = self.reg(Reg::new(
                    if size == 8 {
                        RegClass::Gp64
                    } else {
                        RegClass::Gp32
                    },
                    0,
                ));
                let b = get(0);
                let hi = Expr::Opaque(
                    format!(
                        "mulhi_{}{}",
                        if m == "mul" { "u" } else { "i" },
                        size as u32 * 8
                    ),
                    vec![a.clone(), b.clone()],
                );
                out.push(Kind::Set(Loc::Gpr(2), size, hi));
                out.push(Kind::Set(Loc::Gpr(0), size, Expr::bin(Op::Mul, a, b, size)));
            }
            "div" | "idiv" if size >= 4 => {
                // The dividend is rdx:rax. It is only a plain division when
                // rdx was just set to the extension of rax.
                let plain = before.iter().rev().take(8).any(|p| match &*p.mnemonic {
                    "cdq" | "cqo" => true,
                    "xor" => matches!(p.ops.as_slice(), [Operand::Reg(a), Operand::Reg(b)] if a == b && a.num == 2),
                    _ => false,
                });
                let a = self.reg(Reg::new(
                    if size == 8 {
                        RegClass::Gp64
                    } else {
                        RegClass::Gp32
                    },
                    0,
                ));
                let b = get(0);
                let (q, r) = if !plain {
                    let wide = vec![Expr::Loc(Loc::Gpr(2)), a, b];
                    (
                        Expr::Opaque(format!("{m}_wide"), wide.clone()),
                        Expr::Opaque(format!("{m}_wide_rem"), wide),
                    )
                } else if m == "div" {
                    (
                        Expr::bin(Op::UDiv, a.clone(), b.clone(), size),
                        Expr::bin(Op::URem, a, b, size),
                    )
                } else {
                    (
                        Expr::bin(Op::SDiv, a.clone(), b.clone(), size),
                        Expr::bin(Op::SRem, a, b, size),
                    )
                };
                out.push(Kind::Set(Loc::Gpr(2), size, r));
                out.push(Kind::Set(Loc::Gpr(0), size, q));
                // Both read the old rax, so compute the remainder first.
            }
            "cdq" => out.push(Kind::Set(
                Loc::Gpr(2),
                4,
                Expr::bin(Op::Sar, low(Expr::Loc(Loc::Gpr(0)), 4), Expr::Const(31), 4),
            )),
            "cqo" => out.push(Kind::Set(
                Loc::Gpr(2),
                8,
                Expr::bin(Op::Sar, Expr::Loc(Loc::Gpr(0)), Expr::Const(63), 8),
            )),
            "cdqe" => out.push(Kind::Set(
                Loc::Gpr(0),
                8,
                Expr::Sext(4, 8, Box::new(Expr::Loc(Loc::Gpr(0)))),
            )),
            "cwde" => out.push(Kind::Set(
                Loc::Gpr(0),
                4,
                Expr::Sext(2, 4, Box::new(Expr::Loc(Loc::Gpr(0)))),
            )),
            "cmp" => out.push(flags(FlagOp::Cmp, get(0), get(1))),
            "test" => out.push(flags(FlagOp::Test, get(0), get(1))),
            "ucomiss" | "ucomisd" | "comiss" | "comisd" | "vucomiss" | "vucomisd" => {
                out.push(flags(FlagOp::Float, get(0), get(1)))
            }
            "push" => push(out, get(0)),
            "pop" => {
                put(out, Expr::Load(Box::new(sp.clone()), word));
                out.push(Kind::Set(
                    self.sp(),
                    word,
                    Expr::bin(Op::Add, sp, Expr::Const(word as u64), word),
                ));
            }
            "leave" => {
                let bp = Expr::Loc(Loc::Gpr(5));
                out.push(Kind::Set(self.sp(), word, bp));
                out.push(Kind::Set(
                    Loc::Gpr(5),
                    word,
                    Expr::Load(Box::new(sp.clone()), word),
                ));
                out.push(Kind::Set(
                    self.sp(),
                    word,
                    Expr::bin(Op::Add, sp, Expr::Const(word as u64), word),
                ));
            }
            "xchg" => {
                // Through a scratch name so neither read sees the other write.
                let (a, b) = (get(0), get(1));
                out.push(Kind::Set(Loc::Mask(31), size, a));
                put(out, b);
                out.extend(self.write(&ops[1], Expr::Loc(Loc::Mask(31))));
            }
            "addss" | "addsd" | "subss" | "subsd" | "mulss" | "mulsd" | "divss" | "divsd" => {
                let op = match &m[..3] {
                    "add" => Op::FAdd,
                    "sub" => Op::FSub,
                    "mul" => Op::FMul,
                    _ => Op::FDiv,
                };
                put(
                    out,
                    Expr::bin(op, get(0), get(1), if m.ends_with("ss") { 4 } else { 8 }),
                );
            }
            "xorps" | "xorpd" | "pxor" | "vpxor" | "vxorps" | "vxorpd" if same => {
                put(out, Expr::zero())
            }
            _ if m.starts_with("set") => {
                if let Some(cc) = Cc::parse(&m[3..]) {
                    put(out, Expr::Cond(cc, Box::new(Expr::Loc(Loc::Flags))));
                }
            }
            _ if m.starts_with("cmov") => {
                if let Some(cc) = Cc::parse(&m[4..]) {
                    let c = Expr::Cond(cc, Box::new(Expr::Loc(Loc::Flags)));
                    put(
                        out,
                        Expr::Select(Box::new(c), Box::new(get(1)), Box::new(get(0))),
                    );
                }
            }
            _ if !i.prefix.is_empty() && (m.starts_with("stos") || m.starts_with("movs")) => {
                let unit = match m.as_bytes()[4] {
                    b'b' => 1,
                    b'w' => 2,
                    b'q' => 8,
                    _ => 4,
                };
                let (di, si, cx) = (
                    Expr::Loc(Loc::Gpr(7)),
                    Expr::Loc(Loc::Gpr(6)),
                    Expr::Loc(Loc::Gpr(1)),
                );
                let n = if unit == 1 {
                    cx
                } else {
                    Expr::bin(Op::Mul, cx, Expr::Const(unit), word)
                };
                let (name, src) = if m.starts_with("stos") {
                    ("__stos", Expr::Loc(Loc::Gpr(0)))
                } else {
                    ("__movs", si)
                };
                out.push(Kind::Call {
                    target: Target::Expr(Expr::Opaque(name.into(), vec![])),
                    args: vec![di, src, n],
                    tail: false,
                });
            }
            _ => self.generic(i, out),
        }
    }

    /// No model for this instruction: keep its name and inputs.
    fn generic(&self, i: &Insn, out: &mut Vec<Kind>) {
        let name = i.mnemonic.to_string();
        let Some(first) = i.ops.first() else {
            out.push(Kind::Call {
                target: Target::Expr(Expr::Opaque(format!("__{name}"), vec![])),
                args: vec![],
                tail: false,
            });
            return;
        };
        // x86 two-operand forms also read their destination.
        let from = if self.arch == Arch::AArch64
            || i.ops.len() > 2
            || i.ops.len() == 1 && !matches!(first, Operand::Reg(_))
        {
            1
        } else {
            0
        };
        let args: Vec<Expr> = i.ops[from.min(i.ops.len())..]
            .iter()
            .map(|o| self.read(o, self.width(first)))
            .collect();
        match self.write(first, Expr::Opaque(format!("__{name}"), args.clone())) {
            Some(k) => out.push(k),
            None => out.push(Kind::Call {
                target: Target::Expr(Expr::Opaque(format!("__{name}"), vec![])),
                args: i.ops.iter().map(|o| self.read(o, self.word())).collect(),
                tail: false,
            }),
        }
    }

    fn a64(&self, i: &Insn, out: &mut Vec<Kind>) {
        let m = &*i.mnemonic;
        // The last operand may be a shift or extension of the one before it.
        let mut ops = i.ops.clone();
        let modifier = match ops.last() {
            Some(Operand::Shift(n, a)) => {
                let x = (*n, *a);
                ops.pop();
                Some(x)
            }
            _ => None,
        };
        let size = ops.first().map_or(8, |o| self.width(o));
        let shift = |e: Expr| match modifier {
            None => e,
            Some(("lsl", a)) => Expr::bin(Op::Shl, e, Expr::Const(a.unwrap_or(0) as u64), size),
            Some(("lsr", a)) => Expr::bin(Op::Shr, e, Expr::Const(a.unwrap_or(0) as u64), size),
            Some(("asr", a)) => Expr::bin(Op::Sar, e, Expr::Const(a.unwrap_or(0) as u64), size),
            Some(("ror", a)) => {
                Expr::Opaque("ror".into(), vec![e, Expr::Const(a.unwrap_or(0) as u64)])
            }
            Some((x, a)) => {
                let from = match x.as_bytes()[3] {
                    b'b' => 1,
                    b'h' => 2,
                    b'w' => 4,
                    _ => 8,
                };
                let e = if x.starts_with('s') && from < size {
                    Expr::Sext(from, size, Box::new(e))
                } else {
                    low(e, from)
                };
                match a {
                    Some(n) if n > 0 => Expr::bin(Op::Shl, e, Expr::Const(n as u64), size),
                    _ => e,
                }
            }
        };
        let last = ops.len().saturating_sub(1);
        let get = |k: usize| {
            let e = ops.get(k).map_or_else(missing, |o| self.read(o, size));
            if k == last {
                shift(e)
            } else {
                e
            }
        };
        let num = |k: usize| match ops.get(k) {
            Some(Operand::Imm(v) | Operand::Dec(v)) => *v as u64,
            _ => 0,
        };
        let put = |out: &mut Vec<Kind>, e: Expr| out.extend(self.write(&ops[0], e));
        let flags = |op, a, b| {
            Kind::Set(
                Loc::Flags,
                1,
                Expr::Flags(op, Box::new(a), Box::new(b), size),
            )
        };
        let cc = |k: usize| match ops.get(k) {
            Some(Operand::Name(n)) => {
                Cc::parse(n).map(|c| Expr::Cond(c, Box::new(Expr::Loc(Loc::Flags))))
            }
            _ => None,
        };
        let mask = |bits: u64| {
            if bits >= 64 {
                u64::MAX
            } else {
                (1 << bits) - 1
            }
        };

        match i.flow {
            Flow::Call | Flow::Jump => {
                let target = match i.target {
                    Some(t) => Target::Addr(t),
                    None => Target::Expr(self.read(&ops[0], 8)),
                };
                out.push(Kind::Call {
                    target,
                    args: vec![],
                    tail: i.flow == Flow::Jump,
                });
                return;
            }
            Flow::Branch => {
                let e = match m {
                    "cbz" | "cbnz" => Expr::bin(
                        if m == "cbz" { Op::Eq } else { Op::Ne },
                        self.read(&ops[0], size),
                        Expr::zero(),
                        size,
                    ),
                    "tbz" | "tbnz" => {
                        let bit = Expr::bin(
                            Op::And,
                            self.read(&ops[0], size),
                            Expr::Const(1 << (num(1) & 63)),
                            size,
                        );
                        Expr::bin(
                            if m == "tbz" { Op::Eq } else { Op::Ne },
                            bit,
                            Expr::zero(),
                            size,
                        )
                    }
                    _ => match self.tests(i) {
                        Some(c) => Expr::Cond(c, Box::new(Expr::Loc(Loc::Flags))),
                        None => Expr::Opaque(m.into(), vec![]),
                    },
                };
                out.push(Kind::Branch(e));
                return;
            }
            Flow::Return => {
                out.push(Kind::Return(None));
                return;
            }
            Flow::Stop => {
                out.push(Kind::Trap(i.to_string()));
                return;
            }
            Flow::Next => {}
        }

        // Memory access, with writeback.
        if let Some(Operand::Mem(x)) = ops
            .last()
            .filter(|_| m.starts_with("ld") || m.starts_with("st"))
        {
            let simple = (m.starts_with("ldr")
                || m.starts_with("ldur")
                || m.starts_with("ldp")
                || m.starts_with("ldnp")
                || m.starts_with("ldar")
                || m.starts_with("ldapr")
                || m.starts_with("ldaxr")
                || m.starts_with("ldxr")
                || m.starts_with("ldraa"))
                || (m.starts_with("str")
                    || m.starts_with("stur")
                    || m.starts_with("stp")
                    || m.starts_with("stnp")
                    || m.starts_with("stlr"));
            if simple {
                let at = self.addr(x);
                let pair = ops.len() == 3;
                let each = if pair { x.size / 2 } else { x.size };
                let place = |k: u64| {
                    if k == 0 {
                        at.clone()
                    } else {
                        Expr::bin(Op::Add, at.clone(), Expr::Const(k * each as u64), 8)
                    }
                };
                let n = if pair { 2 } else { 1 };
                if m.starts_with("st") {
                    for (k, o) in ops.iter().enumerate().take(n) {
                        let v = self.read(o, each);
                        let v = if each < self.width(o) {
                            low(v, each)
                        } else {
                            v
                        };
                        out.push(Kind::Store(place(k as u64), each, v));
                    }
                } else {
                    let signed = m.contains("rs") || m == "ldpsw";
                    // If the first result overwrites the base, load it last.
                    let base = x.base.and_then(loc);
                    let clash = matches!(&ops[0], Operand::Reg(r) if loc(*r) == base) && pair;
                    let order: &[usize] = if clash { &[1, 0] } else { &[0, 1] };
                    for &k in order.iter().filter(|&&k| k < n) {
                        let v = Expr::Load(Box::new(place(k as u64)), each);
                        let w = self.width(&ops[k]);
                        let v = if signed && each < w {
                            Expr::Sext(each, w, Box::new(v))
                        } else {
                            v
                        };
                        out.extend(self.write(&ops[k], v));
                    }
                }
                if let (Mode::Pre | Mode::Post, Some(b)) = (x.mode, x.base.and_then(loc)) {
                    let step = match x.index {
                        Some((r, _)) => self.reg(r),
                        None => Expr::Const(x.disp as u64),
                    };
                    let wb = Kind::Set(b, 8, Expr::bin(Op::Add, Expr::Loc(b), step, 8));
                    // Pre-index accesses already used base+disp above, so the
                    // update can follow either way.
                    out.push(wb);
                }
                return;
            }
        }
        // Vector forms share mnemonics with the scalar ones but not meaning.
        if matches!(ops.first(), Some(Operand::Vec(..))) && !matches!(m, "mov" | "movi" | "fmov") {
            self.generic(i, out);
            return;
        }
        let arith = |op: Op| Expr::bin(op, get(1), get(2), size);
        match m {
            "nop" | "bti" | "paciasp" | "pacibsp" | "autiasp" | "autibsp" | "paciaz" | "pacibz"
            | "autiaz" | "autibz" | "hint" | "xpaclri" | "prfm" | "prfum" | "yield" | "csdb" => {}
            // Signing or stripping a pointer doesn't change where it points.
            _ if matches!(m, "xpaci" | "xpacd")
                || ((m.starts_with("pac") || m.starts_with("aut")) && m != "pacga") => {}
            "mov" | "adr" | "adrp" | "fmov" => put(out, get(1)),
            "movz" => put(out, get(1)),
            "movn" => put(out, Expr::Not(Box::new(get(1)))),
            "movk" => {
                let sh = modifier.and_then(|x| x.1).unwrap_or(0) as u64;
                let keep = Expr::bin(
                    Op::And,
                    self.read(&ops[0], size),
                    Expr::Const(!(0xffffu64 << sh) & mask(size as u64 * 8)),
                    size,
                );
                put(
                    out,
                    Expr::bin(Op::Or, keep, Expr::Const(num(1) << sh), size),
                );
            }
            "add" => put(out, arith(Op::Add)),
            "sub" => put(out, arith(Op::Sub)),
            "and" => put(out, arith(Op::And)),
            "orr" => put(out, arith(Op::Or)),
            "eor" => put(out, arith(Op::Xor)),
            "lsl" => put(out, arith(Op::Shl)),
            "lsr" => put(out, arith(Op::Shr)),
            "asr" => put(out, arith(Op::Sar)),
            "mul" => put(out, arith(Op::Mul)),
            "sdiv" => put(out, arith(Op::SDiv)),
            "udiv" => put(out, arith(Op::UDiv)),
            "fadd" | "fsub" | "fmul" | "fdiv" if matches!(ops[0], Operand::Reg(_)) => {
                put(
                    out,
                    arith(match m {
                        "fadd" => Op::FAdd,
                        "fsub" => Op::FSub,
                        "fmul" => Op::FMul,
                        _ => Op::FDiv,
                    }),
                );
            }
            "umulh" | "smulh" => put(
                out,
                Expr::Opaque(
                    format!("mulhi_{}64", if m == "umulh" { "u" } else { "i" }),
                    vec![get(1), get(2)],
                ),
            ),
            "bic" => put(
                out,
                Expr::bin(Op::And, get(1), Expr::Not(Box::new(get(2))), size),
            ),
            "orn" => put(
                out,
                Expr::bin(Op::Or, get(1), Expr::Not(Box::new(get(2))), size),
            ),
            "eon" => put(
                out,
                Expr::bin(Op::Xor, get(1), Expr::Not(Box::new(get(2))), size),
            ),
            "mvn" => put(out, Expr::Not(Box::new(get(1)))),
            "neg" | "fneg" => put(out, Expr::Neg(Box::new(get(1)))),
            "subs" | "adds" | "ands" => {
                let (f, op) = match m {
                    "subs" => (FlagOp::Cmp, Op::Sub),
                    "adds" => (FlagOp::Cmn, Op::Add),
                    _ => (FlagOp::Test, Op::And),
                };
                out.push(flags(f, get(1), get(2)));
                put(out, arith(op));
            }
            "cmp" | "fcmp" | "fcmpe" => out.push(flags(
                if m == "cmp" {
                    FlagOp::Cmp
                } else {
                    FlagOp::Float
                },
                get(0),
                get(1),
            )),
            "cmn" => out.push(flags(FlagOp::Cmn, get(0), get(1))),
            "tst" => out.push(flags(FlagOp::Test, get(0), get(1))),
            "ccmp" | "ccmn" => {
                if let Some(c) = cc(3) {
                    let k = if m == "ccmp" {
                        FlagOp::Cmp
                    } else {
                        FlagOp::Cmn
                    };
                    let f = Expr::Flags(k, Box::new(get(0)), Box::new(get(1)), size);
                    out.push(Kind::Set(
                        Loc::Flags,
                        1,
                        Expr::CondFlags(Box::new(c), Box::new(f), num(2) as u8),
                    ));
                }
            }
            "madd" => put(
                out,
                Expr::bin(
                    Op::Add,
                    get(3),
                    Expr::bin(Op::Mul, get(1), get(2), size),
                    size,
                ),
            ),
            "msub" => put(
                out,
                Expr::bin(
                    Op::Sub,
                    get(3),
                    Expr::bin(Op::Mul, get(1), get(2), size),
                    size,
                ),
            ),
            "mneg" => put(out, Expr::Neg(Box::new(arith(Op::Mul)))),
            "smull" | "umull" | "smaddl" | "umaddl" | "smsubl" | "umsubl"
                if matches!(ops[0], Operand::Reg(_)) =>
            {
                let s = m.starts_with('s');
                let wide = |k| {
                    let e = self.read(&ops[k], 4);
                    if s {
                        Expr::Sext(4, 8, Box::new(e))
                    } else {
                        e
                    }
                };
                let p = Expr::bin(Op::Mul, wide(1), wide(2), 8);
                put(
                    out,
                    match &m[1..] {
                        "mull" => p,
                        "maddl" => Expr::bin(Op::Add, get(3), p, 8),
                        _ => Expr::bin(Op::Sub, get(3), p, 8),
                    },
                );
            }
            "sxtb" | "sxth" | "sxtw" | "uxtb" | "uxth" => {
                let from = match &m[3..] {
                    "b" => 1,
                    "h" => 2,
                    _ => 4,
                };
                put(
                    out,
                    if m.starts_with('s') {
                        Expr::Sext(from, size, Box::new(get(1)))
                    } else {
                        low(get(1), from)
                    },
                );
            }
            "ubfx" | "sbfx" => {
                let (lsb, w) = (num(2), num(3));
                let v = if lsb == 0 {
                    get(1)
                } else {
                    Expr::bin(Op::Shr, get(1), Expr::Const(lsb), size)
                };
                if m == "ubfx" {
                    put(out, Expr::bin(Op::And, v, Expr::Const(mask(w)), size));
                } else if matches!(w, 8 | 16 | 32) {
                    put(out, Expr::Sext((w / 8) as u8, size, Box::new(v)));
                } else {
                    let up = Expr::Const(size as u64 * 8 - w);
                    put(
                        out,
                        Expr::bin(Op::Sar, Expr::bin(Op::Shl, v, up.clone(), size), up, size),
                    );
                }
            }
            "ubfiz" | "sbfiz" => {
                let (lsb, w) = (num(2), num(3));
                let v = if m == "sbfiz" && matches!(w, 8 | 16 | 32) {
                    Expr::Sext((w / 8) as u8, size, Box::new(get(1)))
                } else if m == "sbfiz" {
                    Expr::Opaque("sbits".into(), vec![get(1), Expr::Const(w)])
                } else {
                    Expr::bin(Op::And, get(1), Expr::Const(mask(w)), size)
                };
                put(out, Expr::bin(Op::Shl, v, Expr::Const(lsb), size));
            }
            "bfi" | "bfxil" | "bfc" => {
                let (src, lsb, w) = if m == "bfc" {
                    (Expr::zero(), num(1), num(2))
                } else {
                    (get(1), num(2), num(3))
                };
                let (at, v) = if m == "bfxil" {
                    (
                        0,
                        Expr::bin(
                            Op::And,
                            Expr::bin(Op::Shr, src, Expr::Const(lsb), size),
                            Expr::Const(mask(w)),
                            size,
                        ),
                    )
                } else {
                    (
                        lsb,
                        Expr::bin(
                            Op::Shl,
                            Expr::bin(Op::And, src, Expr::Const(mask(w)), size),
                            Expr::Const(lsb),
                            size,
                        ),
                    )
                };
                let keep = Expr::bin(
                    Op::And,
                    self.read(&ops[0], size),
                    Expr::Const(!(mask(w) << at) & mask(size as u64 * 8)),
                    size,
                );
                put(
                    out,
                    if m == "bfc" {
                        keep
                    } else {
                        Expr::bin(Op::Or, keep, v, size)
                    },
                );
            }
            "csel" | "fcsel" | "csinc" | "csinv" | "csneg" => {
                if let Some(c) = cc(3) {
                    let b = get(2);
                    let b = match m {
                        "csinc" => Expr::bin(Op::Add, b, Expr::Const(1), size),
                        "csinv" => Expr::Not(Box::new(b)),
                        "csneg" => Expr::Neg(Box::new(b)),
                        _ => b,
                    };
                    put(
                        out,
                        Expr::Select(Box::new(c), Box::new(get(1)), Box::new(b)),
                    );
                }
            }
            "cset" => {
                if let Some(c) = cc(1) {
                    put(out, c);
                }
            }
            "csetm" => {
                if let Some(c) = cc(1) {
                    put(out, Expr::Neg(Box::new(c)));
                }
            }
            "cinc" | "cinv" | "cneg" => {
                if let Some(c) = cc(2) {
                    let a = get(1);
                    let t = match m {
                        "cinc" => Expr::bin(Op::Add, a.clone(), Expr::Const(1), size),
                        "cinv" => Expr::Not(Box::new(a.clone())),
                        _ => Expr::Neg(Box::new(a.clone())),
                    };
                    put(out, Expr::Select(Box::new(c), Box::new(t), Box::new(a)));
                }
            }
            // Zeroing a whole vector register.
            "movi" if num(1) == 0 => put(out, Expr::zero()),
            _ => self.generic(i, out),
        }
    }
}
