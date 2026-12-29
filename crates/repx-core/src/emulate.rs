//! Running code without running the program.
//!
//! [`Machine`] interprets x86, x86-64 and AArch64 instructions over its own
//! registers and memory, using the same [`lift`](crate::lift)ed meaning the
//! decompiler reads. The target never executes on the real CPU, so a Windows
//! driver can be stepped through on a Mac.
//!
//! Every change is logged, so [`Machine::back`] undoes instructions exactly.
//! Memory can come from a file image or be read on demand from a live process,
//! which lets a debugger fork a stopped process into the emulator.
//!
//! An instruction without an exact meaning here stops the machine with
//! [`Stop::Unsupported`]. It never guesses.

use crate::arch::Arch;
use crate::disasm::{self, Flow, Insn, Operand, Reg, RegClass};
use crate::image::Image;
use crate::lift::{Cc, Expr, FlagOp, Kind, Lifter, Loc, Op, Stmt, Target};
use std::collections::{HashMap, HashSet, VecDeque};
use std::hash::{BuildHasherDefault, Hasher};
use std::sync::Arc;

const PAGE: usize = 4096;
/// Returning here means the starting function has finished.
pub const EXIT: u64 = 0x7fff_f000_0000;
const STACK_TOP: u64 = 0x7ffe_0000_0000;
const STACK_SIZE: u64 = 1 << 20;
const HEAP: u64 = 0x6000_0000_0000;
/// Undo records kept: enough for roughly a million instructions.
const HISTORY: usize = 4_000_000;

/// Addresses are already well spread; one multiply is enough.
#[derive(Default)]
struct Fast(u64);

impl Hasher for Fast {
    fn finish(&self) -> u64 {
        self.0
    }
    fn write(&mut self, b: &[u8]) {
        for &x in b {
            self.write_u64(x as u64);
        }
    }
    fn write_u64(&mut self, v: u64) {
        self.0 = (self.0 ^ v)
            .wrapping_mul(0x9e37_79b9_7f4a_7c15)
            .rotate_left(26);
    }
}

type Map<V> = HashMap<u64, V, BuildHasherDefault<Fast>>;

/// Why the machine stopped.
#[derive(Clone, PartialEq, Debug)]
pub enum Stop {
    /// Finished the requested step.
    Step,
    Breakpoint,
    /// A watched address was about to be written or read.
    Watch {
        addr: u64,
        write: bool,
    },
    /// The starting function returned this.
    Returned(u64),
    /// Memory that isn't mapped, or isn't writable.
    Fault {
        addr: u64,
        write: bool,
    },
    /// Calls a library function there is no model for. `pc` is still at the
    /// call; [`Machine::skip_import`] continues past it.
    Import(String),
    Unsupported(String),
    Trap(String),
    /// Ran the instruction budget; call again to continue.
    Limit,
}

#[derive(Clone, Copy, PartialEq, Debug)]
struct Flags {
    op: FlagOp,
    a: u64,
    b: u64,
    size: u8,
    /// Known values: AArch64 `nzcv`, with x86 parity above it.
    literal: Option<u8>,
    /// Carry and overflow computed by an `adc`-like instruction.
    carry: Option<bool>,
}

struct PageData {
    bytes: Box<[u8; PAGE]>,
    write: bool,
}

type Reader = Box<dyn FnMut(u64, &mut [u8; PAGE]) -> bool + Send>;

enum Undo {
    /// Start of an instruction, and where it was.
    Insn(u64),
    Gpr(u8, u64),
    Vector(u8, u128),
    Scratch(u8, u64),
    Flags(Flags),
    Memory(u64, u8, u128),
    Bulk(u64, Box<[u8]>),
    Heap(u64),
    Output(usize),
}

struct Decoded {
    insn: Insn,
    stmts: Vec<Stmt>,
}

pub struct Machine {
    pub arch: Arch,
    lifter: Lifter,
    /// x86: rax, rcx, rdx, rbx, rsp, rbp, rsi, rdi, r8…; AArch64: x0…x30, sp.
    pub regs: [u64; 32],
    pub vectors: [u128; 32],
    scratch: [u64; 32],
    flags: Flags,
    pub pc: u64,
    pages: Map<PageData>,
    reader: Option<Reader>,
    missing: HashSet<u64>,
    code: Map<Arc<Decoded>>,
    imports: HashMap<u64, String>,
    heap: u64,
    undo: VecDeque<Undo>,
    pub breakpoints: HashSet<u64>,
    pub watches: Vec<(u64, u64, bool)>,
    watch_hit: Option<Stop>,
    /// Instructions executed, less those undone.
    pub count: u64,
    /// What modelled functions such as `printf` would have written.
    pub output: String,
    /// Standing in for a real CPU: refuse anything whose result could differ
    /// from the hardware's. See [`shadow`](Self::shadow).
    strict: bool,
}

/// What the last instruction changed besides general registers.
#[derive(Default, Debug)]
pub struct Changes {
    pub flags: bool,
    pub memory: Vec<(u64, u8)>,
}

/// Whether an instruction uses state a shadow doesn't have.
fn needs_cpu(d: &Decoded) -> bool {
    let m = &*d.insn.mnemonic;
    let signed = |p: &str| m.starts_with(p);
    let keys = signed("pac")
        || signed("aut")
        || signed("xpac")
        || signed("ldra")
        || matches!(m, "retaa" | "retab" | "braa" | "brab" | "braaz" | "brabz")
        || signed("blraa")
        || signed("blrab");
    let vector = |r: &Reg| {
        !matches!(
            r.class,
            RegClass::Gp8
                | RegClass::Gp8High
                | RegClass::Gp16
                | RegClass::Gp32
                | RegClass::Gp64
                | RegClass::W
                | RegClass::X
        )
    };
    // These move either way, depending on a flag the emulator doesn't keep.
    let string = ["movs", "stos", "lods", "scas", "cmps"].iter().any(|s| {
        m.strip_prefix(s)
            .is_some_and(|t| matches!(t, "b" | "w" | "d" | "q"))
    });
    keys || string
        || d.insn.ops.iter().any(|o| match o {
            Operand::Reg(r) => vector(r),
            Operand::Vec(..) | Operand::List(..) => true,
            _ => false,
        })
}

fn ones(n: u8) -> u64 {
    if n >= 8 {
        u64::MAX
    } else {
        (1 << (n as u32 * 8)) - 1
    }
}

/// The bits of a floating-point result `r`, `size` bytes wide, of an
/// operation on operands with the bits `from`. A NaN is the one the emulated
/// CPU gives: the first operand that is a NaN, made quiet (AArch64 looks for
/// a signalling one first), or if the operation itself is invalid its
/// default NaN, which is negative on x86 and positive on AArch64.
///
/// The host's NaN is never used: its sign is the host's, and the compiler
/// may fold away a choice between NaNs made on `f64`s.
fn float_bits(arch: Arch, size: u8, r: f64, from: &[u64]) -> u64 {
    if !r.is_nan() {
        return if size == 4 {
            (r as f32).to_bits() as u64
        } else {
            r.to_bits()
        };
    }
    let (sign, infinity, quiet) = if size == 4 {
        (1u64 << 31, 0x7f80_0000, 1u64 << 22)
    } else {
        (1u64 << 63, 0x7ff0_0000_0000_0000, 1u64 << 51)
    };
    let mut nans = from
        .iter()
        .map(|v| v & ones(size))
        .filter(|v| v & !sign > infinity);
    let first = nans.clone().next();
    let arm = arch == Arch::AArch64;
    match nans.find(|v| arm && v & quiet == 0).or(first) {
        Some(v) => v | quiet,
        None if arm => infinity | quiet,
        None => sign | infinity | quiet,
    }
}

fn signed(v: u64, size: u8) -> i64 {
    let sh = 64 - size.min(8) as u32 * 8;
    ((v << sh) as i64) >> sh
}

/// Instructions that can't be expressed as lifted statements still run here.
type Done = Result<(), Stop>;

impl Machine {
    fn blank(arch: Arch) -> Machine {
        Machine {
            arch,
            lifter: Lifter { arch },
            regs: [0; 32],
            vectors: [0; 32],
            scratch: [0; 32],
            flags: Flags {
                op: FlagOp::Cmp,
                a: 1,
                b: 0,
                size: 8,
                literal: None,
                carry: None,
            },
            pc: 0,
            pages: Map::default(),
            reader: None,
            missing: HashSet::new(),
            code: Map::default(),
            imports: HashMap::new(),
            heap: HEAP,
            undo: VecDeque::new(),
            breakpoints: HashSet::new(),
            watches: Vec::new(),
            watch_hit: None,
            count: 0,
            output: String::new(),
            strict: false,
        }
    }

    /// Like [`fork`](Self::fork), for working out a real process's next step
    /// exactly. Vector registers are unknown, and signed pointers need the
    /// CPU's keys, so instructions using either are unsupported.
    pub fn shadow(arch: Arch, pc: u64, regs: [u64; 32], flags: u64, reader: Reader) -> Machine {
        let mut m = Machine::fork(arch, pc, regs, [0; 32], reader);
        m.set_flags(flags);
        m.strict = true;
        m
    }

    /// What the last instruction did.
    pub fn changes(&self) -> Changes {
        let mut c = Changes::default();
        for u in self.undo.iter().rev() {
            match u {
                Undo::Insn(_) => break,
                Undo::Flags(_) => c.flags = true,
                Undo::Memory(a, n, _) => c.memory.push((*a, *n)),
                _ => {}
            }
        }
        c
    }

    /// Ready to call the function at `addr` with these integer arguments.
    pub fn call(image: &Image, addr: u64, args: &[u64]) -> Machine {
        let mut m = Machine::blank(image.arch());
        for r in &image.regions {
            let data = image.data.get(r.off..r.off + r.len).unwrap_or(&[]);
            m.map(r.va, r.size.min(1 << 30), r.perms.w);
            m.fill(r.va, data);
        }
        m.imports = image.imports.clone();
        let wide = m.word() == 8;
        let top = if wide { STACK_TOP } else { 0x7ffe_0000 };
        m.map(top - STACK_SIZE, STACK_SIZE, true);
        m.heap = if wide { HEAP } else { 0x6000_0000 };
        let mut sp = top - 0x1000;
        m.pc = addr;
        let exit = EXIT & ones(m.word());
        if m.arch == Arch::AArch64 {
            m.regs[30] = exit;
            for (r, v) in args.iter().take(8).enumerate() {
                m.regs[r] = *v;
            }
        } else if !wide {
            for v in args.iter().rev() {
                sp -= 4;
                m.fill(sp, &(*v as u32).to_le_bytes());
            }
            sp -= 4;
            m.fill(sp, &(exit as u32).to_le_bytes());
        } else {
            let windows = matches!(
                image.program.format,
                crate::Format::Pe | crate::Format::Coff
            );
            let order: &[usize] = if windows {
                &[1, 2, 8, 9]
            } else {
                &[7, 6, 2, 1, 8, 9]
            };
            for (r, v) in order.iter().zip(args) {
                m.regs[*r] = *v;
            }
            if windows {
                sp -= 32; // shadow space
            }
            sp -= 8;
            m.fill(sp, &exit.to_le_bytes());
        }
        let s = m.sp();
        m.regs[s] = sp;
        m
    }

    /// Continue from a stopped process: its registers, and memory fetched a
    /// page at a time as it is touched. The process itself is never changed.
    pub fn fork(
        arch: Arch,
        pc: u64,
        regs: [u64; 32],
        vectors: [u128; 32],
        reader: Reader,
    ) -> Machine {
        let mut m = Machine::blank(arch);
        (m.pc, m.regs, m.vectors, m.reader) = (pc, regs, vectors, Some(reader));
        m
    }

    /// Set flags from AArch64 `nzcv`, or x86 `eflags`.
    pub fn set_flags(&mut self, raw: u64) {
        let nzcv = if self.arch == Arch::AArch64 {
            (raw >> 28 & 15) as u8
        } else {
            // Stored with the AArch64 sense of carry: set means no borrow.
            let bit = |n: u32| (raw >> n & 1) as u8;
            bit(2) << 4 | bit(7) << 3 | bit(6) << 2 | (1 - bit(0)) << 1 | bit(11)
        };
        self.flags = Flags {
            op: FlagOp::Cmp,
            a: 0,
            b: 0,
            size: 8,
            literal: Some(nzcv),
            carry: None,
        };
    }

    /// The four condition flags: negative, zero, carry, overflow, in the
    /// architecture's own sense.
    pub fn nzcv(&self) -> [bool; 4] {
        let c = if self.arch == Arch::AArch64 {
            Cc::Uge
        } else {
            Cc::Ult
        };
        [Cc::Neg, Cc::Eq, c, Cc::Overflow].map(|c| self.test(c, &self.flags))
    }

    pub fn word(&self) -> u8 {
        self.lifter.word()
    }

    fn sp(&self) -> usize {
        if self.arch == Arch::AArch64 {
            31
        } else {
            4
        }
    }

    pub fn stack_pointer(&self) -> u64 {
        self.regs[self.sp()]
    }

    /// The register results are returned in.
    pub fn result(&self) -> u64 {
        self.regs[0]
    }

    // ---- memory ----

    pub fn map(&mut self, at: u64, size: u64, write: bool) {
        let (first, last) = (at / PAGE as u64, (at + size.max(1) - 1) / PAGE as u64);
        for n in first..=last {
            // Sections can share a page; it is writable if either is.
            let p = self.pages.entry(n).or_insert_with(|| PageData {
                bytes: Box::new([0; PAGE]),
                write,
            });
            p.write |= write;
        }
    }

    /// Memory in use: start, size and whether it is writable, with
    /// neighbouring pages of the same kind merged, lowest first.
    pub fn mapped(&self) -> Vec<(u64, u64, bool)> {
        let mut pages: Vec<(u64, bool)> = self.pages.iter().map(|(n, p)| (*n, p.write)).collect();
        pages.sort_unstable();
        let mut out: Vec<(u64, u64, bool)> = Vec::new();
        for (n, w) in pages {
            let at = n * PAGE as u64;
            match out.last_mut() {
                Some(r) if r.0 + r.1 == at && r.2 == w => r.1 += PAGE as u64,
                _ => out.push((at, PAGE as u64, w)),
            }
        }
        out
    }

    /// Write without permissions, logging or watches: for setting up.
    fn fill(&mut self, at: u64, data: &[u8]) {
        for (k, &b) in data.iter().enumerate() {
            let a = at + k as u64;
            if let Some(p) = self.pages.get_mut(&(a / PAGE as u64)) {
                p.bytes[a as usize % PAGE] = b;
            }
        }
    }

    fn page(&mut self, n: u64) -> Option<&mut PageData> {
        if !self.pages.contains_key(&n) {
            let reader = self
                .reader
                .as_mut()
                .filter(|_| !self.missing.contains(&n))?;
            let mut bytes = Box::new([0; PAGE]);
            if !reader(n * PAGE as u64, &mut bytes) {
                self.missing.insert(n);
                return None;
            }
            self.pages.insert(n, PageData { bytes, write: true });
        }
        self.pages.get_mut(&n)
    }

    /// Copy memory out; `false` if any of it isn't mapped.
    pub fn peek(&mut self, at: u64, out: &mut [u8]) -> bool {
        let mut done = 0;
        while done < out.len() {
            let a = at.wrapping_add(done as u64);
            let off = a as usize % PAGE;
            let n = (PAGE - off).min(out.len() - done);
            let Some(p) = self.page(a / PAGE as u64) else {
                return false;
            };
            out[done..done + n].copy_from_slice(&p.bytes[off..off + n]);
            done += n;
        }
        true
    }

    fn load(&mut self, at: u64, size: u8) -> Result<u128, Stop> {
        if !self.watches.is_empty() {
            self.check_watch(at, size, false);
        }
        let (off, n) = (at as usize % PAGE, size as usize);
        let fault = Stop::Fault {
            addr: at,
            write: false,
        };
        if off + n <= PAGE {
            let p = self.page(at / PAGE as u64).ok_or(fault)?;
            return Ok(p.bytes[off..off + n]
                .iter()
                .rev()
                .fold(0, |v, &b| v << 8 | b as u128));
        }
        let mut b = [0u8; 16];
        if !self.peek(at, &mut b[..n]) {
            return Err(fault);
        }
        Ok(u128::from_le_bytes(b))
    }

    fn check_watch(&mut self, at: u64, size: u8, write: bool) {
        let hit = self.watches.iter().any(|&(a, n, only_write)| {
            (write || !only_write) && at < a + n && a < at + size as u64
        });
        if hit && self.watch_hit.is_none() {
            self.watch_hit = Some(Stop::Watch { addr: at, write });
        }
    }

    fn store(&mut self, at: u64, size: u8, v: u128) -> Done {
        if !self.watches.is_empty() {
            self.check_watch(at, size, true);
        }
        let n = size as usize;
        // Check every page first, so a fault changes nothing.
        for a in [at, at.wrapping_add(size as u64 - 1)] {
            if !self.page(a / PAGE as u64).is_some_and(|p| p.write) {
                return Err(Stop::Fault {
                    addr: at,
                    write: true,
                });
            }
        }
        let new = v.to_le_bytes();
        let mut old = [0u8; 16];
        for k in 0..n {
            let a = at.wrapping_add(k as u64);
            if let Some(p) = self.pages.get_mut(&(a / PAGE as u64)) {
                old[k] = std::mem::replace(&mut p.bytes[a as usize % PAGE], new[k]);
            }
        }
        self.undo
            .push_back(Undo::Memory(at, size, u128::from_le_bytes(old)));
        Ok(())
    }

    /// Change memory from outside the program, undoably.
    pub fn poke(&mut self, at: u64, data: &[u8]) -> bool {
        let mut old = vec![0u8; data.len()];
        if !self.peek(at, &mut old) {
            return false;
        }
        self.undo.push_back(Undo::Bulk(at, old.into()));
        self.fill(at, data);
        self.code.clear(); // it may have been an instruction
        true
    }

    // ---- registers ----

    pub fn set_reg(&mut self, n: usize, v: u64) {
        self.undo.push_back(Undo::Gpr(n as u8, self.regs[n]));
        self.regs[n] = v;
    }

    fn set(&mut self, l: Loc, size: u8, v: u128) {
        match l {
            Loc::Gpr(n) => self.set_reg(n as usize & 31, v as u64 & ones(size)),
            Loc::Vec(n) => {
                let n = n as usize & 31;
                self.undo.push_back(Undo::Vector(n as u8, self.vectors[n]));
                self.vectors[n] = if size >= 16 {
                    v
                } else {
                    v & ((1 << (size as u32 * 8)) - 1)
                };
            }
            Loc::Mask(n) => {
                let n = n as usize & 31;
                self.undo.push_back(Undo::Scratch(n as u8, self.scratch[n]));
                self.scratch[n] = v as u64;
            }
            _ => {}
        }
    }

    fn set_flag_state(&mut self, f: Flags) {
        self.undo.push_back(Undo::Flags(self.flags));
        self.flags = f;
    }

    fn test(&self, cc: Cc, f: &Flags) -> bool {
        let arm = self.arch == Arch::AArch64;
        let (n, z, mut c, v, parity);
        if let Some(l) = f.literal {
            (n, z, c, v, parity) = (l & 8 != 0, l & 4 != 0, l & 2 != 0, l & 1 != 0, l & 16 != 0);
        } else if f.op == FlagOp::Float {
            let (a, b) = if f.size == 4 {
                (
                    f32::from_bits(f.a as u32) as f64,
                    f32::from_bits(f.b as u32) as f64,
                )
            } else {
                (f64::from_bits(f.a), f64::from_bits(f.b))
            };
            let unordered = a.is_nan() || b.is_nan();
            if arm {
                // fcmp: less N; equal ZC; greater C; unordered CV.
                (n, z, c, v, parity) = (a < b, a == b, a >= b || unordered, unordered, unordered);
            } else {
                // ucomis: unordered sets ZF, PF and CF.
                (n, z, c, v, parity) = (
                    false,
                    a == b || unordered,
                    !(a < b || unordered),
                    false,
                    unordered,
                );
            }
        } else {
            let (a, b, m) = (f.a & ones(f.size), f.b & ones(f.size), ones(f.size));
            let sign = |x: u64| signed(x, f.size) < 0;
            let r = match f.op {
                FlagOp::Cmp => a.wrapping_sub(b) & m,
                FlagOp::Cmn => a.wrapping_add(b) & m,
                _ => a & b,
            };
            n = sign(r);
            z = r == 0;
            // `c` is "no borrow" for subtraction and carry-out for addition.
            (c, v) = match f.op {
                FlagOp::Cmp => (a >= b, sign(a) != sign(b) && sign(r) != sign(a)),
                FlagOp::Cmn => (r < a, sign(a) == sign(b) && sign(r) != sign(a)),
                // Logic clears carry on both, which AArch64 reads as `lo`.
                _ => (!arm, false),
            };
            if f.op == FlagOp::Cmn && !arm {
                c = !c; // x86 `jb` after `add` means carry set
            }
            parity = (r as u8).count_ones() % 2 == 0;
        }
        if let Some(carry) = f.carry {
            c = if arm { carry } else { !carry };
        }
        match cc {
            Cc::Eq => z,
            Cc::Ne => !z,
            Cc::Uge => c,
            Cc::Ult => !c,
            Cc::Ugt => c && !z,
            Cc::Ule => !c || z,
            Cc::Neg => n,
            Cc::Pos => !n,
            Cc::Overflow => v,
            Cc::NoOverflow => !v,
            Cc::Sge => n == v,
            Cc::Slt => n != v,
            Cc::Sgt => !z && n == v,
            Cc::Sle => z || n != v,
            Cc::Parity => parity,
            Cc::NoParity => !parity,
        }
    }

    // ---- expressions ----

    fn flags_of(&mut self, e: &Expr) -> Result<Flags, Stop> {
        Ok(match e {
            Expr::Loc(Loc::Flags) => self.flags,
            Expr::Flags(op, a, b, size) => Flags {
                op: *op,
                a: self.eval(a)? as u64,
                b: self.eval(b)? as u64,
                size: *size,
                literal: None,
                carry: None,
            },
            Expr::CondFlags(c, f, nzcv) => {
                if self.eval(c)? != 0 {
                    self.flags_of(f)?
                } else {
                    Flags {
                        op: FlagOp::Cmp,
                        a: 0,
                        b: 0,
                        size: 8,
                        literal: Some(*nzcv),
                        carry: None,
                    }
                }
            }
            _ => return Err(Stop::Unsupported("flags".into())),
        })
    }

    fn eval(&mut self, e: &Expr) -> Result<u128, Stop> {
        Ok(match e {
            Expr::Const(v) => *v as u128,
            Expr::Loc(Loc::Gpr(n)) => self.regs[*n as usize & 31] as u128,
            Expr::Loc(Loc::Vec(n)) => self.vectors[*n as usize & 31],
            Expr::Loc(Loc::Mask(n)) => self.scratch[*n as usize & 31] as u128,
            Expr::Load(a, size) => {
                let at = self.eval(a)? as u64 & ones(self.word());
                if *size > 16 {
                    return Err(Stop::Unsupported("a 256-bit load".into()));
                }
                self.load(at, *size)?
            }
            Expr::Cast(size, x) => self.eval(x)? & ones(*size) as u128,
            Expr::Sext(from, to, x) => {
                (signed(self.eval(x)? as u64, *from) as u64 & ones(*to)) as u128
            }
            Expr::Not(x) => !self.eval(x)? as u64 as u128,
            Expr::Neg(x) => (self.eval(x)? as u64).wrapping_neg() as u128,
            Expr::LNot(x) => (self.eval(x)? == 0) as u128,
            Expr::Select(c, a, b) => {
                let pick = if self.eval(c)? != 0 { a } else { b };
                self.eval(pick)?
            }
            Expr::Cond(cc, f) => {
                let f = self.flags_of(f)?;
                self.test(*cc, &f) as u128
            }
            Expr::Bin(op, a, b, size) => {
                let (x, y) = (self.eval(a)?, self.eval(b)?);
                if *size > 8 {
                    return match op {
                        Op::And => Ok(x & y),
                        Op::Or => Ok(x | y),
                        Op::Xor => Ok(x ^ y),
                        _ => Err(Stop::Unsupported("vector arithmetic".into())),
                    };
                }
                self.binary(*op, x as u64, y as u64, *size)? as u128
            }
            Expr::Opaque(n, v) if n.starts_with("mulhi_") => {
                let (a, b) = (self.eval(&v[0])? as u64, self.eval(&v[1])? as u64);
                match n.as_str() {
                    "mulhi_u64" => (a as u128 * b as u128) >> 64,
                    "mulhi_i64" => ((a as i64 as i128 * b as i64 as i128) >> 64) as u64 as u128,
                    "mulhi_u32" => ((a as u32 as u64 * b as u32 as u64) >> 32) as u128,
                    _ => ((a as i32 as i64 * b as i32 as i64) >> 32) as u32 as u128,
                }
            }
            Expr::Opaque(n, _) => return Err(Stop::Unsupported(n.trim_start_matches('_').into())),
            _ => return Err(Stop::Unsupported("an expression".into())),
        })
    }

    fn binary(&self, op: Op, x: u64, y: u64, size: u8) -> Result<u64, Stop> {
        let m = ones(size);
        let (a, b) = (x & m, y & m);
        let (sa, sb) = (signed(a, size), signed(b, size));
        let shift = y as u32 & if size == 8 { 63 } else { 31 };
        let bits = size as u32 * 8;
        let float = |f: fn(f64, f64) -> f64| {
            let r = if size == 4 {
                f(
                    f32::from_bits(x as u32) as f64,
                    f32::from_bits(y as u32) as f64,
                )
            } else {
                f(f64::from_bits(x), f64::from_bits(y))
            };
            float_bits(self.arch, size, r, &[x, y])
        };
        Ok(match op {
            Op::Add => a.wrapping_add(b),
            Op::Sub => a.wrapping_sub(b),
            Op::Mul => a.wrapping_mul(b),
            // AArch64 defines division by zero as zero; x86 traps.
            Op::UDiv | Op::URem | Op::SDiv | Op::SRem if b == 0 && self.arch == Arch::AArch64 => 0,
            Op::UDiv | Op::URem | Op::SDiv | Op::SRem if b == 0 => {
                return Err(Stop::Trap("division by zero".into()))
            }
            Op::UDiv => a / b,
            Op::URem => a % b,
            Op::SDiv => sa.wrapping_div(sb) as u64,
            Op::SRem => sa.wrapping_rem(sb) as u64,
            Op::And => a & b,
            Op::Or => a | b,
            Op::Xor => a ^ b,
            Op::Shl => {
                if shift >= bits {
                    0
                } else {
                    a << shift
                }
            }
            Op::Shr => {
                if shift >= bits {
                    0
                } else {
                    a >> shift
                }
            }
            Op::Sar => (sa >> shift.min(63)) as u64,
            Op::FAdd => return Ok(float(|a, b| a + b)),
            Op::FSub => return Ok(float(|a, b| a - b)),
            Op::FMul => return Ok(float(|a, b| a * b)),
            Op::FDiv => return Ok(float(|a, b| a / b)),
            Op::Eq => (a == b) as u64,
            Op::Ne => (a != b) as u64,
            Op::ULt => (a < b) as u64,
            Op::ULe => (a <= b) as u64,
            Op::UGt => (a > b) as u64,
            Op::UGe => (a >= b) as u64,
            Op::SLt => (sa < sb) as u64,
            Op::SLe => (sa <= sb) as u64,
            Op::SGt => (sa > sb) as u64,
            Op::SGe => (sa >= sb) as u64,
            Op::LAnd => (x != 0 && y != 0) as u64,
            Op::LOr => (x != 0 || y != 0) as u64,
        } & m)
    }

    // ---- execution ----

    fn decode(&mut self, pc: u64) -> Result<Arc<Decoded>, Stop> {
        if let Some(d) = self.code.get(&pc) {
            return Ok(d.clone());
        }
        let mut b = [0u8; 15];
        let mut n = b.len();
        // An instruction can end just before unmapped memory.
        while n > 0 && !self.peek(pc, &mut b[..n]) {
            n -= 1;
        }
        if n == 0 {
            return Err(Stop::Fault {
                addr: pc,
                write: false,
            });
        }
        let insn = disasm::decode(self.arch, &b[..n], pc)
            .ok_or_else(|| Stop::Unsupported(format!("bytes {:02x?}", &b[..n.min(4)])))?;
        // Ask for flags in their exact form: the reader isn't known yet.
        let stmts = self.lifter.lift(&insn, &[], Some(Cc::Ult));
        let d = Arc::new(Decoded { insn, stmts });
        self.code.insert(pc, d.clone());
        Ok(d)
    }

    /// The instruction about to run.
    pub fn current(&mut self) -> Option<Insn> {
        self.decode(self.pc).ok().map(|d| d.insn.clone())
    }

    fn push(&mut self, v: u64) -> Done {
        let w = self.word();
        let sp = self.stack_pointer().wrapping_sub(w as u64) & ones(w);
        self.store(sp, w, v as u128)?;
        self.set_reg(4, sp);
        Ok(())
    }

    fn pop(&mut self) -> Result<u64, Stop> {
        let (w, sp) = (self.word(), self.stack_pointer());
        let v = self.load(sp, w)? as u64;
        self.set_reg(4, sp.wrapping_add(w as u64) & ones(w));
        Ok(v)
    }

    /// Run one instruction. On anything but [`Stop::Step`] and
    /// [`Stop::Returned`], nothing has changed and `pc` is still there.
    pub fn step(&mut self) -> Stop {
        if !disasm::lifts(self.arch) {
            return Stop::Unsupported(format!("{} code (not yet for this CPU)", self.arch));
        }
        if let Some(name) = self.imports.get(&self.pc).cloned() {
            return self.import(&name);
        }
        let d = match self.decode(self.pc) {
            Ok(d) => d,
            Err(s) => return s,
        };
        if self.strict && needs_cpu(&d) {
            return Stop::Unsupported(d.insn.mnemonic.to_string());
        }
        let pc = self.pc;
        self.undo.push_back(Undo::Insn(pc));
        match self.execute(&d) {
            Ok(()) => {}
            Err(s) => {
                self.count += 1;
                self.back();
                return s;
            }
        }
        self.count += 1;
        if self.undo.len() > HISTORY {
            self.forget();
        }
        if self.pc == EXIT & ones(self.word()) {
            return Stop::Returned(self.result());
        }
        Stop::Step
    }

    /// Drop the oldest tenth of history, at an instruction boundary.
    fn forget(&mut self) {
        self.undo.drain(..HISTORY / 10);
        while !matches!(self.undo.front(), None | Some(Undo::Insn(_))) {
            self.undo.pop_front();
        }
    }

    /// Undo one instruction. `false` at the start of recorded history.
    pub fn back(&mut self) -> bool {
        let mut any = false;
        while let Some(u) = self.undo.pop_back() {
            any = true;
            match u {
                Undo::Insn(pc) => {
                    self.pc = pc;
                    self.count = self.count.saturating_sub(1);
                    return true;
                }
                Undo::Gpr(n, v) => self.regs[n as usize] = v,
                Undo::Vector(n, v) => self.vectors[n as usize] = v,
                Undo::Scratch(n, v) => self.scratch[n as usize] = v,
                Undo::Flags(f) => self.flags = f,
                Undo::Memory(a, n, v) => self.fill(a, &v.to_le_bytes()[..n as usize]),
                Undo::Bulk(a, b) => {
                    self.fill(a, &b);
                    self.code.clear();
                }
                Undo::Heap(h) => self.heap = h,
                Undo::Output(n) => self.output.truncate(n),
            }
        }
        any
    }

    /// Run until something stops it, at most `limit` instructions.
    pub fn run(&mut self, limit: u64) -> Stop {
        for n in 0..limit {
            match self.step() {
                Stop::Step => {}
                s => return s,
            }
            if let Some(w) = self.watch_hit.take() {
                return w;
            }
            if !self.breakpoints.is_empty() && self.breakpoints.contains(&self.pc) {
                return Stop::Breakpoint;
            }
            let _ = n;
        }
        Stop::Limit
    }

    /// Run backwards to the previous breakpoint, or the start of history.
    pub fn run_back(&mut self) -> Stop {
        loop {
            if !self.back() {
                return Stop::Limit;
            }
            if self.breakpoints.contains(&self.pc) {
                return Stop::Breakpoint;
            }
        }
    }

    fn execute(&mut self, d: &Decoded) -> Done {
        let i = &d.insn;
        let mut next = i.next() & ones(self.word());
        if self.special(i)? {
            self.pc = next;
            return Ok(());
        }
        for s in &d.stmts {
            match &s.kind {
                Kind::Set(Loc::Flags, _, e) => {
                    let f = self.flags_of(e)?;
                    self.set_flag_state(f);
                }
                Kind::Set(l, size, e) => {
                    let v = self.eval(e)?;
                    self.set(*l, *size, v);
                }
                Kind::Store(a, size, e) => {
                    let at = self.eval(a)? as u64 & ones(self.word());
                    let v = self.eval(e)?;
                    if *size > 16 {
                        return Err(Stop::Unsupported(i.mnemonic.to_string()));
                    }
                    self.store(at, *size, v)?;
                }
                Kind::Branch(e) => {
                    if self.eval(e)? != 0 {
                        next = i.target.unwrap_or(next);
                    }
                }
                Kind::Call {
                    target: Target::Expr(Expr::Opaque(n, _)),
                    args,
                    ..
                } if n == "__stos" || n == "__movs" => {
                    self.repeat(i, n == "__movs", args)?;
                }
                Kind::Call { target, tail, .. } => {
                    let to = match target {
                        Target::Addr(a) => *a,
                        Target::Expr(e) => self.eval(e)? as u64,
                    };
                    if i.flow != Flow::Call && i.flow != Flow::Jump {
                        return Err(Stop::Unsupported(i.mnemonic.to_string()));
                    }
                    if !tail {
                        if self.arch == Arch::AArch64 {
                            self.set_reg(30, next);
                        } else {
                            self.push(next)?;
                        }
                    }
                    next = to;
                }
                Kind::Return(_) => {
                    next = if self.arch == Arch::AArch64 {
                        match i.ops.first() {
                            Some(Operand::Reg(r)) => self.regs[r.num as usize & 31],
                            _ => self.regs[30],
                        }
                    } else {
                        let to = self.pop()?;
                        if let Some(Operand::Imm(n)) = i.ops.first() {
                            let sp =
                                self.stack_pointer().wrapping_add(*n as u64) & ones(self.word());
                            self.set_reg(4, sp);
                        }
                        to
                    };
                }
                Kind::Trap(t) => return Err(Stop::Trap(t.clone())),
                Kind::Switch(_) => return Err(Stop::Unsupported(i.mnemonic.to_string())),
            }
        }
        self.pc = next;
        Ok(())
    }

    /// `rep stos` and `rep movs`.
    fn repeat(&mut self, i: &Insn, copy: bool, args: &[Expr]) -> Done {
        let w = self.word();
        let (to, src, n) = (
            self.eval(&args[0])? as u64,
            self.eval(&args[1])? as u64,
            self.eval(&args[2])? as u64,
        );
        if n > 1 << 30 {
            return Err(Stop::Unsupported(format!("{} of {n} bytes", i.mnemonic)));
        }
        let unit = match i.mnemonic.as_bytes()[4] {
            b'b' => 1u64,
            b'w' => 2,
            b'q' => 8,
            _ => 4,
        };
        for k in 0..n / unit {
            let v = if copy {
                self.load(src + k * unit, unit as u8)?
            } else {
                src as u128
            };
            self.store(to + k * unit, unit as u8, v & ones(unit as u8) as u128)?;
        }
        self.set_reg(1, 0);
        self.set_reg(7, to.wrapping_add(n) & ones(w));
        if copy {
            self.set_reg(6, src.wrapping_add(n) & ones(w));
        }
        Ok(())
    }

    // ---- instructions the lifter leaves opaque ----

    fn get(&mut self, o: &Operand) -> Result<u128, Stop> {
        let size = self.lifter.width(o);
        let e = self.lifter.read(o, size);
        self.eval(&e)
    }

    fn put(&mut self, o: &Operand, v: u128) -> Done {
        if let Operand::Reg(Reg {
            class:
                RegClass::Xmm
                | RegClass::FpB
                | RegClass::FpH
                | RegClass::FpS
                | RegClass::FpD
                | RegClass::FpQ,
            num,
        }) = o
        {
            self.set(Loc::Vec(*num), 16, v);
            return Ok(());
        }
        // 128-bit values only go to vector registers and memory.
        if let Operand::Mem(_) = o {
            if let Some(Kind::Store(a, size, _)) = self.lifter.write(o, Expr::zero()) {
                let at = self.eval(&a)? as u64 & ones(self.word());
                return self.store(at, size, v);
            }
        }
        match self.lifter.write(o, Expr::Const(v as u64)) {
            Some(Kind::Set(l, size, e)) => {
                let v = self.eval(&e)?;
                self.set(l, size, v);
                Ok(())
            }
            // Writes to xzr vanish.
            _ => Ok(()),
        }
    }

    fn arith_flags(&mut self, op: FlagOp, a: u64, b: u64, size: u8, carry: Option<bool>) {
        self.set_flag_state(Flags {
            op,
            a,
            b,
            size,
            literal: None,
            carry,
        });
    }

    /// Returns whether the instruction was handled here.
    fn special(&mut self, i: &Insn) -> Result<bool, Stop> {
        let m = &*i.mnemonic;
        let ops = &i.ops[..];
        if self.arch == Arch::AArch64 {
            self.special_a64(m, ops)
        } else {
            self.special_x86(m, ops)
        }
    }

    fn special_x86(&mut self, m: &str, ops: &[Operand]) -> Result<bool, Stop> {
        let size = ops.first().map_or(0, |o| self.lifter.width(o));
        let bits = size as u32 * 8;
        let mask = ones(size);
        let vector = |o: &Operand| {
            matches!(
                o,
                Operand::Reg(Reg {
                    class: RegClass::Xmm,
                    ..
                })
            )
        };
        match (m, ops) {
            ("adc" | "sbb", [d, s]) => {
                let (a, b) = (self.get(d)? as u64 & mask, self.get(s)? as u64 & mask);
                let c = self.test(Cc::Ult, &self.flags) as u64;
                let (r, out) = if m == "adc" {
                    let w = a as u128 + b as u128 + c as u128;
                    (w as u64 & mask, w >> bits != 0)
                } else {
                    (
                        a.wrapping_sub(b).wrapping_sub(c) & mask,
                        (a as u128) < b as u128 + c as u128,
                    )
                };
                self.put(d, r as u128)?;
                // Overflow after adc/sbb isn't tracked; sign, zero and carry are.
                self.arith_flags(FlagOp::Cmp, r, 0, size, Some(out));
            }
            ("rol" | "ror", [d, rest @ ..]) => {
                let n = match rest.first() {
                    Some(o) => self.get(o)? as u32,
                    None => 1,
                } & if size == 8 { 63 } else { 31 };
                let v = self.get(d)? as u64 & mask;
                let n = n % bits;
                let n = if m == "rol" { n } else { (bits - n) % bits };
                let r = if n == 0 {
                    v
                } else {
                    (v << n | v >> (bits - n)) & mask
                };
                self.put(d, r as u128)?;
            }
            ("shld" | "shrd", [d, s, c]) if size >= 4 => {
                let n = self.get(c)? as u32 & if size == 8 { 63 } else { 31 };
                let (a, b) = (self.get(d)? as u64 & mask, self.get(s)? as u64 & mask);
                if n != 0 {
                    let r = if m == "shld" {
                        a << n | b >> (bits - n)
                    } else {
                        a >> n | b << (bits - n)
                    } & mask;
                    self.put(d, r as u128)?;
                    self.arith_flags(FlagOp::Cmp, r, 0, size, None);
                }
            }
            ("bt" | "bts" | "btr" | "btc", [d, s])
                if matches!(d, Operand::Reg(_)) || matches!(s, Operand::Imm(_)) =>
            {
                let n = self.get(s)? as u32 % bits;
                let v = self.get(d)? as u64;
                let bit = v >> n & 1 != 0;
                match m {
                    "bts" => self.put(d, (v | 1 << n) as u128)?,
                    "btr" => self.put(d, (v & !(1 << n)) as u128)?,
                    "btc" => self.put(d, (v ^ 1 << n) as u128)?,
                    _ => {}
                }
                self.arith_flags(FlagOp::Cmp, v & mask, 0, size, Some(bit));
            }
            ("bsf" | "tzcnt" | "bsr" | "lzcnt" | "popcnt", [d, s]) => {
                let v = self.get(s)? as u64 & mask;
                let r = match m {
                    "popcnt" => v.count_ones(),
                    "tzcnt" if v == 0 => bits,
                    "lzcnt" => v.leading_zeros() + bits - 64,
                    _ if v == 0 => {
                        self.arith_flags(FlagOp::Cmp, 0, 0, size, None);
                        return Ok(true); // bsf/bsr of 0 leave the destination
                    }
                    "bsr" => 63 - v.leading_zeros(),
                    _ => v.trailing_zeros(),
                };
                self.put(d, r as u128)?;
                self.arith_flags(FlagOp::Cmp, v, 0, size, None);
            }
            ("bswap", [d]) => {
                let v = self.get(d)? as u64;
                let r = if size == 8 {
                    v.swap_bytes()
                } else {
                    (v as u32).swap_bytes() as u64
                };
                self.put(d, r as u128)?;
            }
            ("mul" | "imul", [s]) => {
                let (a, b) = (self.regs[0] & mask, self.get(s)? as u64 & mask);
                let wide = if m == "mul" {
                    a as u128 * b as u128
                } else {
                    (signed(a, size) as i128 * signed(b, size) as i128) as u128
                };
                if size == 1 {
                    let keep = self.regs[0] & !0xffff;
                    self.set_reg(0, keep | wide as u64 & 0xffff);
                } else if size == 2 {
                    let (keep, high) = (self.regs[0] & !0xffff, self.regs[2] & !0xffff);
                    self.set_reg(0, keep | wide as u64 & 0xffff);
                    self.set_reg(2, high | (wide >> 16) as u64 & 0xffff);
                } else {
                    self.set_reg(0, wide as u64 & mask);
                    self.set_reg(2, (wide >> bits) as u64 & mask);
                }
            }
            ("div" | "idiv", [s]) if size >= 4 => {
                let (hi, lo, b) = (
                    self.regs[2] & mask,
                    self.regs[0] & mask,
                    self.get(s)? as u64 & mask,
                );
                let n = (hi as u128) << bits | lo as u128;
                let (q, r, fits);
                if b == 0 {
                    return Err(Stop::Trap("division by zero".into()));
                }
                if m == "div" {
                    (q, r) = (n / b as u128, (n % b as u128) as u64);
                    fits = q <= mask as u128;
                } else {
                    let sh = 128 - bits * 2;
                    let n = ((n << sh) as i128) >> sh;
                    let b = signed(b, size) as i128;
                    let (x, y) = (n.wrapping_div(b), n.wrapping_rem(b));
                    fits = signed(x as u64 & mask, size) as i128 == x;
                    (q, r) = (x as u128, y as u64);
                }
                if !fits {
                    return Err(Stop::Trap("division overflow".into()));
                }
                self.set_reg(0, q as u64 & mask);
                self.set_reg(2, r & mask);
            }
            ("xadd", [d, s]) => {
                let (a, b) = (self.get(d)? as u64 & mask, self.get(s)? as u64 & mask);
                self.put(s, a as u128)?;
                self.put(d, (a.wrapping_add(b) & mask) as u128)?;
                self.arith_flags(FlagOp::Cmn, a, b, size, None);
            }
            ("cmpxchg", [d, s]) => {
                let (a, b, want) = (
                    self.get(d)? as u64 & mask,
                    self.get(s)?,
                    self.regs[0] & mask,
                );
                if a == want {
                    self.put(d, b)?;
                } else {
                    let keep = if size >= 4 { 0 } else { self.regs[0] & !mask };
                    self.set_reg(0, keep | a);
                }
                self.arith_flags(FlagOp::Cmp, want, a, size, None);
            }
            // Scalar moves between registers keep the rest of the target.
            ("movss" | "movsd", [d, s]) if vector(d) && vector(s) => {
                let low = if m == "movss" {
                    u32::MAX as u128
                } else {
                    u64::MAX as u128
                };
                let v = self.get(d)? & !low | self.get(s)? & low;
                self.put(d, v)?;
            }
            (
                "addss" | "addsd" | "subss" | "subsd" | "mulss" | "mulsd" | "divss" | "divsd"
                | "minsd" | "maxsd" | "minss" | "maxss" | "sqrtss" | "sqrtsd",
                [d, s],
            ) => {
                let single = m.ends_with("ss");
                let low = if single {
                    u32::MAX as u128
                } else {
                    u64::MAX as u128
                };
                let (x, y) = (self.get(d)?, self.get(s)?);
                let f = |v: u128| {
                    if single {
                        f32::from_bits(v as u32) as f64
                    } else {
                        f64::from_bits(v as u64)
                    }
                };
                let (a, b) = (f(x), f(y));
                let size = if single { 4 } else { 8 };
                let made = |r: f64, from: &[u64]| float_bits(self.arch, size, r, from) as u128;
                let both = [x as u64, y as u64];
                let r = match &m[..3] {
                    "add" => made(a + b, &both),
                    "sub" => made(a - b, &both),
                    "mul" => made(a * b, &both),
                    "div" => made(a / b, &both),
                    // The second operand as it is, where neither is less.
                    "min" => (if a < b { x } else { y }) & low,
                    "max" => (if a > b { x } else { y }) & low,
                    _ => made(b.sqrt(), &both[1..]),
                };
                self.put(d, x & !low | r)?;
            }
            ("cvtsi2sd" | "cvtsi2ss", [d, s]) => {
                let n = signed(self.get(s)? as u64, self.lifter.width(s));
                let x = self.get(d)?;
                let v = if m == "cvtsi2sd" {
                    x & !(u64::MAX as u128) | (n as f64).to_bits() as u128
                } else {
                    x & !(u32::MAX as u128) | (n as f32).to_bits() as u128
                };
                self.put(d, v)?;
            }
            ("cvttsd2si" | "cvttss2si", [d, s]) => {
                let x = self.get(s)?;
                let f = if m == "cvttsd2si" {
                    f64::from_bits(x as u64)
                } else {
                    f32::from_bits(x as u32) as f64
                };
                let limit = if size == 8 {
                    9223372036854775808.0
                } else {
                    2147483648.0
                };
                // Out of range gives the "integer indefinite" value.
                let v = if f.is_nan() || f >= limit || f < -limit {
                    1u64 << (bits - 1)
                } else {
                    f as i64 as u64 & mask
                };
                self.put(d, v as u128)?;
            }
            ("cvtss2sd" | "cvtsd2ss", [d, s]) => {
                let (x, y) = (self.get(d)?, self.get(s)?);
                let v = if m == "cvtss2sd" {
                    x & !(u64::MAX as u128) | (f32::from_bits(y as u32) as f64).to_bits() as u128
                } else {
                    x & !(u32::MAX as u128) | (f64::from_bits(y as u64) as f32).to_bits() as u128
                };
                self.put(d, v)?;
            }
            (
                "pxor" | "xorps" | "xorpd" | "pand" | "andps" | "andpd" | "por" | "orps" | "orpd"
                | "pandn" | "andnps" | "andnpd",
                [d, s],
            ) => {
                let (a, b) = (self.get(d)?, self.get(s)?);
                let v = if m.contains("xor") {
                    a ^ b
                } else if m.contains("andn") {
                    !a & b
                } else if m.contains("and") {
                    a & b
                } else {
                    a | b
                };
                self.put(d, v)?;
            }
            _ => return Ok(false),
        }
        Ok(true)
    }

    fn special_a64(&mut self, m: &str, ops: &[Operand]) -> Result<bool, Stop> {
        let size = ops.first().map_or(0, |o| self.lifter.width(o));
        let bits = size as u32 * 8;
        let mask = ones(size);
        let general = matches!(
            ops.first(),
            Some(Operand::Reg(Reg {
                class: RegClass::W | RegClass::X,
                ..
            }))
        );
        match (m, ops) {
            ("adc" | "adcs" | "sbc" | "sbcs", [d, a, b]) => {
                let (x, mut y) = (self.get(a)? as u64 & mask, self.get(b)? as u64 & mask);
                let c = self.test(Cc::Uge, &self.flags);
                if m.starts_with("sbc") {
                    y = !y & mask;
                }
                let w = x as u128 + y as u128 + c as u128;
                let r = w as u64 & mask;
                self.put(d, r as u128)?;
                if m.ends_with('s') {
                    let n = signed(r, size) < 0;
                    let v = (signed(x, size) < 0) == (signed(y, size) < 0)
                        && n != (signed(x, size) < 0);
                    let l = (n as u8) << 3
                        | ((r == 0) as u8) << 2
                        | ((w >> bits != 0) as u8) << 1
                        | v as u8;
                    self.set_flag_state(Flags {
                        op: FlagOp::Cmp,
                        a: 0,
                        b: 0,
                        size,
                        literal: Some(l),
                        carry: None,
                    });
                }
            }
            ("ror", [d, a, b]) if general => {
                let (v, n) = (self.get(a)? as u64 & mask, self.get(b)? as u32 % bits);
                let r = if n == 0 {
                    v
                } else {
                    (v >> n | v << (bits - n)) & mask
                };
                self.put(d, r as u128)?;
            }
            ("extr", [d, a, b, n]) => {
                let (x, y, n) = (
                    self.get(a)? as u64 & mask,
                    self.get(b)? as u64 & mask,
                    self.get(n)? as u32,
                );
                let r = if n == 0 {
                    y
                } else {
                    (y >> n | x << (bits - n)) & mask
                };
                self.put(d, r as u128)?;
            }
            // A shifted operand that rotates: `eor w0, w1, w2, ror #7`.
            (
                "and" | "orr" | "eor" | "bic" | "orn" | "eon" | "mvn" | "tst" | "ands" | "bics",
                [.., Operand::Shift("ror", Some(n))],
            ) if general => {
                let k = ops.len() - 1;
                let v = self.get(&ops[k - 1])? as u64 & mask;
                let n = *n as u32 % bits;
                let mut b = if n == 0 {
                    v
                } else {
                    (v >> n | v << (bits - n)) & mask
                };
                let a = if k >= 2 && m != "mvn" {
                    self.get(&ops[k - 2])? as u64 & mask
                } else {
                    0
                };
                if matches!(m, "bic" | "orn" | "eon" | "mvn" | "bics") {
                    b = !b & mask;
                }
                let r = match m {
                    "and" | "bic" | "tst" | "ands" | "bics" => a & b,
                    "eor" | "eon" => a ^ b,
                    _ => a | b,
                };
                if matches!(m, "tst" | "ands" | "bics") {
                    self.arith_flags(FlagOp::Test, r, r, size, None);
                }
                if m != "tst" {
                    self.put(&ops[0], r as u128)?;
                }
            }
            ("bics", [d, a, b]) => {
                let r = self.get(a)? as u64 & !(self.get(b)? as u64) & mask;
                self.arith_flags(FlagOp::Test, r, r, size, None);
                self.put(d, r as u128)?;
            }
            ("clz" | "cls" | "rbit" | "rev" | "rev16" | "rev32", [d, a]) if general => {
                let v = self.get(a)? as u64 & mask;
                let up = 64 - bits;
                let r = match m {
                    "clz" => (v << up).leading_zeros().min(bits) as u64,
                    "cls" => {
                        let s = signed(v, size);
                        ((s ^ (s >> 63)) as u64).leading_zeros() as u64 - up as u64 - 1
                    }
                    "rbit" => v.reverse_bits() >> up,
                    "rev" => v.swap_bytes() >> up,
                    "rev16" => (v & 0x00ff_00ff_00ff_00ff) << 8 | v >> 8 & 0x00ff_00ff_00ff_00ff,
                    _ => v.swap_bytes().rotate_left(32),
                };
                self.put(d, (r & mask) as u128)?;
            }
            (_, [st, v @ .., Operand::Mem(_)])
                if matches!(
                    m,
                    "stxr" | "stlxr" | "stxrb" | "stlxrb" | "stxrh" | "stlxrh"
                ) =>
            {
                let x = self.get(&v[0])?;
                let at = &ops[ops.len() - 1];
                self.put(at, x)?;
                self.put(st, 0)?; // nothing else is running, so it succeeds
            }
            (_, [s, t, at @ Operand::Mem(x)])
                if general
                    && (m.starts_with("ldadd")
                        || m.starts_with("swp")
                        || m.starts_with("ldset")
                        || m.starts_with("ldclr")
                        || m.starts_with("ldeor")) =>
            {
                let (n, k) = (ones(x.size), self.get(s)? as u64);
                let old = self.get(at)? as u64 & n;
                let new = match &m[..4.min(m.len())] {
                    "ldad" => old.wrapping_add(k),
                    "ldse" => old | k,
                    "ldcl" => old & !k,
                    "ldeo" => old ^ k,
                    _ => k,
                };
                self.put(at, (new & n) as u128)?;
                self.put(t, old as u128)?;
            }
            (_, [s, t, at @ Operand::Mem(x)]) if m.starts_with("cas") && !m.starts_with("casp") => {
                let n = ones(x.size);
                let (want, new, old) = (
                    self.get(s)? as u64 & n,
                    self.get(t)? as u64 & n,
                    self.get(at)? as u64 & n,
                );
                if old == want {
                    self.put(at, new as u128)?;
                }
                self.put(s, old as u128)?;
            }
            ("movi", [Operand::Vec(d, t, None), Operand::Imm(v), rest @ ..]) => {
                let shift = match rest {
                    [Operand::Shift("lsl", Some(n))] => *n as u32,
                    [] => 0,
                    _ => return Ok(false),
                };
                let (v, width) = (
                    (*v as u64) << shift,
                    match t.as_bytes()[t.len() - 1] {
                        b'b' => 1u32,
                        b'h' => 2,
                        b's' => 4,
                        _ => 8,
                    },
                );
                let full = if t.starts_with("16") || matches!(*t, "8h" | "4s" | "2d") {
                    16
                } else {
                    8
                };
                let r = (0..full / width).fold(0u128, |a, k| {
                    a | ((v & ones(width as u8)) as u128) << (k * width * 8)
                });
                self.set(Loc::Vec(*d), 16, r);
            }
            ("movi", [d @ Operand::Reg(_), Operand::Imm(v)]) => self.put(d, *v as u64 as u128)?,
            (
                "and" | "orr" | "eor" | "bic" | "orn",
                [Operand::Vec(d, "16b" | "8b", None), Operand::Vec(a, ..), Operand::Vec(b, t, None)],
            ) => {
                let (x, y) = (
                    self.vectors[*a as usize & 31],
                    self.vectors[*b as usize & 31],
                );
                let r = match m {
                    "and" => x & y,
                    "orr" => x | y,
                    "eor" => x ^ y,
                    "bic" => x & !y,
                    _ => x | !y,
                };
                self.set(Loc::Vec(*d), if *t == "8b" { 8 } else { 16 }, r);
            }
            ("mov", [Operand::Vec(d, _, None), Operand::Vec(s, t, None)]) => {
                let v = self.vectors[*s as usize & 31];
                self.set(Loc::Vec(*d), if *t == "8b" { 8 } else { 16 }, v);
            }
            ("scvtf" | "ucvtf", [d, s]) if matches!(d, Operand::Reg(_)) => {
                let from = self.lifter.width(s);
                let v = self.get(s)? as u64 & ones(from);
                let r = match (m, size) {
                    ("scvtf", 8) => (signed(v, from) as f64).to_bits(),
                    ("scvtf", 4) => (signed(v, from) as f32).to_bits() as u64,
                    ("ucvtf", 8) => (v as f64).to_bits(),
                    ("ucvtf", 4) => (v as f32).to_bits() as u64,
                    _ => return Ok(false),
                };
                self.put(d, r as u128)?;
            }
            ("fcvtzs" | "fcvtzu", [d, s]) if general && matches!(self.lifter.width(s), 4 | 8) => {
                let f = self.float(s)?;
                // Rust's casts saturate, as these do.
                let r = match (m, size) {
                    ("fcvtzs", 8) => f as i64 as u64,
                    ("fcvtzs", _) => f as i32 as u32 as u64,
                    (_, 8) => f as u64,
                    _ => f as u32 as u64,
                };
                self.put(d, r as u128)?;
            }
            (
                "fcvt" | "fsqrt" | "fabs" | "fneg" | "frintz" | "frintm" | "frintp",
                [d @ Operand::Reg(_), s],
            ) if matches!((size, self.lifter.width(s)), (4 | 8, 4 | 8)) => {
                let (v, from) = (self.get(s)? as u64, self.lifter.width(s));
                // These two only change the sign, a NaN's too.
                let sign = 1u64 << (from as u32 * 8 - 1);
                match m {
                    "fabs" => self.put(d, (v & !sign) as u128)?,
                    "fneg" => self.put(d, (v ^ sign) as u128)?,
                    "fcvt" => {
                        let f = self.float(s)?;
                        self.put_float(d, f)?;
                    }
                    _ => {
                        let f = self.float(s)?;
                        let r = match m {
                            "fsqrt" => f.sqrt(),
                            "frintz" => f.trunc(),
                            "frintm" => f.floor(),
                            _ => f.ceil(),
                        };
                        self.put(d, float_bits(self.arch, size, r, &[v]) as u128)?;
                    }
                }
            }
            ("fmadd" | "fmsub" | "fnmadd" | "fnmsub", [d, a, b, c]) if matches!(size, 4 | 8) => {
                let sign = 1u64 << (size as u32 * 8 - 1);
                let (mut x, y) = (self.get(a)? as u64, self.get(b)? as u64);
                let mut z = self.get(c)? as u64;
                if matches!(m, "fmsub" | "fnmadd") {
                    x ^= sign;
                }
                if matches!(m, "fnmadd" | "fnmsub") {
                    z ^= sign;
                }
                let r = if size == 4 {
                    let f = |v: u64| f32::from_bits(v as u32);
                    f(x).mul_add(f(y), f(z)) as f64
                } else {
                    let f = f64::from_bits;
                    f(x).mul_add(f(y), f(z))
                };
                // Zero times infinity is invalid even when the addend is a
                // quiet NaN.
                let zero = |v: u64| v & (sign - 1) == 0;
                let infinite = |v: u64| {
                    v & (sign - 1)
                        == if size == 4 {
                            0x7f80_0000
                        } else {
                            0x7ff0_0000_0000_0000
                        }
                };
                let quiet = 1u64 << if size == 4 { 22 } else { 51 };
                let invalid = zero(x) && infinite(y) || infinite(x) && zero(y);
                let from: &[u64] = if invalid && z & quiet != 0 {
                    &[]
                } else {
                    &[z, x, y]
                };
                self.put(d, float_bits(self.arch, size, r, from) as u128)?;
            }
            ("cnt", [Operand::Vec(d, t @ ("8b" | "16b"), None), Operand::Vec(s, ..)]) => {
                let v = self.vectors[*s as usize & 31]
                    .to_le_bytes()
                    .map(|b| b.count_ones() as u8);
                self.set(
                    Loc::Vec(*d),
                    if *t == "8b" { 8 } else { 16 },
                    u128::from_le_bytes(v),
                );
            }
            (
                "addv" | "uaddlv",
                [d @ Operand::Reg(_), Operand::Vec(s, t @ ("8b" | "16b"), None)],
            ) => {
                let n = if *t == "8b" { 8 } else { 16 };
                let sum: u32 = self.vectors[*s as usize & 31].to_le_bytes()[..n]
                    .iter()
                    .map(|&b| b as u32)
                    .sum();
                self.put(d, if m == "addv" { sum & 0xff } else { sum } as u128)?;
            }
            ("fmov", [d, Operand::Float(v)]) if matches!(d, Operand::Reg(_)) => {
                self.put_float(d, *v)?
            }
            _ => return Ok(false),
        }
        Ok(true)
    }

    fn float(&mut self, o: &Operand) -> Result<f64, Stop> {
        let v = self.get(o)?;
        Ok(if self.lifter.width(o) == 4 {
            f32::from_bits(v as u32) as f64
        } else {
            f64::from_bits(v as u64)
        })
    }

    fn put_float(&mut self, o: &Operand, v: f64) -> Done {
        let bits = if self.lifter.width(o) == 4 {
            (v as f32).to_bits() as u128
        } else {
            v.to_bits() as u128
        };
        self.put(o, bits)
    }

    // ---- library functions ----

    /// The `n`th integer argument at a call, before the callee runs.
    pub fn argument(&mut self, n: usize) -> u64 {
        match self.arch {
            Arch::AArch64 => self.regs[n.min(7)],
            Arch::X86_64 => self.regs[[7, 6, 2, 1, 8, 9][n.min(5)]],
            _ => {
                let at = self.stack_pointer() + 4 + n as u64 * 4;
                self.load(at, 4).unwrap_or(0) as u64
            }
        }
    }

    fn c_string(&mut self, at: u64) -> Result<Vec<u8>, Stop> {
        let mut out = Vec::new();
        while out.len() < 1 << 20 {
            match self.load(at + out.len() as u64, 1)? as u8 {
                0 => break,
                c => out.push(c),
            }
        }
        Ok(out)
    }

    /// Leave an import as if it had returned `value`.
    pub fn skip_import(&mut self, value: u64) -> Stop {
        self.undo.push_back(Undo::Insn(self.pc));
        self.count += 1;
        match self.finish_import(value) {
            Ok(()) if self.pc == EXIT & ones(self.word()) => Stop::Returned(self.result()),
            Ok(()) => Stop::Step,
            Err(s) => {
                self.back();
                s
            }
        }
    }

    fn finish_import(&mut self, value: u64) -> Done {
        let to = if self.arch == Arch::AArch64 {
            self.regs[30]
        } else {
            self.pop()?
        };
        self.set_reg(0, value & ones(self.word()));
        self.pc = to;
        Ok(())
    }

    /// Run a common C function's effect, or stop for the caller to decide.
    fn import(&mut self, name: &str) -> Stop {
        let plain = name
            .trim_start_matches('_')
            .trim_end_matches("_chk")
            .to_string();
        self.undo.push_back(Undo::Insn(self.pc));
        self.count += 1;
        let done = self.model(&plain).and_then(|v| match v {
            Some(v) => self.finish_import(v),
            None => Err(Stop::Import(name.to_string())),
        });
        match done {
            Ok(()) if self.pc == EXIT & ones(self.word()) => Stop::Returned(self.result()),
            Ok(()) => Stop::Step,
            Err(s) => {
                self.back();
                s
            }
        }
    }

    fn copy(&mut self, to: u64, data: &[u8]) -> Done {
        for (k, &b) in data.iter().enumerate() {
            self.store(to + k as u64, 1, b as u128)?;
        }
        Ok(())
    }

    fn bytes(&mut self, at: u64, n: u64) -> Result<Vec<u8>, Stop> {
        let mut v = vec![0u8; n.min(1 << 28) as usize];
        if self.peek(at, &mut v) {
            Ok(v)
        } else {
            Err(Stop::Fault {
                addr: at,
                write: false,
            })
        }
    }

    fn model(&mut self, name: &str) -> Result<Option<u64>, Stop> {
        let a: [u64; 4] = std::array::from_fn(|n| self.argument(n));
        let order = |o: std::cmp::Ordering| o as i32 as u32 as u64;
        Ok(Some(match name {
            "malloc" | "calloc" => {
                let n = if name == "calloc" {
                    a[0].saturating_mul(a[1])
                } else {
                    a[0]
                };
                if n > 1 << 28 {
                    return Ok(Some(0));
                }
                self.undo.push_back(Undo::Heap(self.heap));
                let at = self.heap;
                self.heap += (n + 31) & !15;
                self.map(at, n.max(1), true);
                at
            }
            "free" => 0,
            "strlen" => self.c_string(a[0])?.len() as u64,
            "memcpy" | "memmove" => {
                let v = self.bytes(a[1], a[2])?;
                self.copy(a[0], &v)?;
                a[0]
            }
            "memset" => {
                self.copy(a[0], &vec![a[1] as u8; a[2].min(1 << 28) as usize])?;
                a[0]
            }
            "memcmp" => order(self.bytes(a[0], a[2])?.cmp(&self.bytes(a[1], a[2])?)),
            "strcmp" => order(self.c_string(a[0])?.cmp(&self.c_string(a[1])?)),
            "strncmp" => {
                let (mut x, mut y) = (self.c_string(a[0])?, self.c_string(a[1])?);
                x.truncate(a[2] as usize);
                y.truncate(a[2] as usize);
                order(x.cmp(&y))
            }
            "strcpy" => {
                let mut v = self.c_string(a[1])?;
                v.push(0);
                self.copy(a[0], &v)?;
                a[0]
            }
            "strchr" => self
                .c_string(a[0])?
                .iter()
                .position(|&c| c == a[1] as u8)
                .map_or(0, |i| a[0] + i as u64),
            "puts" | "printf" => {
                // The format itself; filling it in would need varargs rules.
                let s = self.c_string(a[0])?;
                self.undo.push_back(Undo::Output(self.output.len()));
                self.output.push_str(&String::from_utf8_lossy(&s));
                if name == "puts" {
                    self.output.push('\n');
                }
                s.len() as u64
            }
            "toupper" => (a[0] as u8).to_ascii_uppercase() as u64,
            "tolower" => (a[0] as u8).to_ascii_lowercase() as u64,
            "abs" => (a[0] as i32).unsigned_abs() as u64,
            _ => return Ok(None),
        }))
    }
}
