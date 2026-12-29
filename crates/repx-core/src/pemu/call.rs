//! Calling a function in the p-code machine: arguments in, a sentinel return
//! address, and the result out.
//!
//! The conventions here are a stand-in for the compiler specifications
//! (`.cspec`) that workstream D reads from Ghidra: just the integer argument
//! registers, the return register, the stack pointer and where the return
//! address goes, for the CPUs repX's checks call functions on. When D's
//! conventions land, [`Convention::for_lang`] becomes a lookup there.

use super::lang::Lang;
use super::machine::{Machine, Stop};

/// Where a call leaves its return address.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ReturnAddress {
    /// Pushed on the stack (x86).
    Stack,
    /// In a link register.
    Register(&'static str),
}

/// How a 32-bit integer argument sits in a 64-bit register.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Narrow {
    /// The callee ignores the upper half (x86-64, AArch64), or registers
    /// are 32 bits wide anyway.
    Ignored,
    /// Sign-extended, signed or not (RV64, MIPS64).
    Sign,
    /// Extended as its type says (PowerPC64).
    ByType,
}

/// A calling convention, as much of it as calling a function with integer
/// arguments needs.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Convention {
    pub name: &'static str,
    /// Integer arguments, in order; the rest go on the stack.
    pub args: &'static [&'static str],
    pub ret: &'static str,
    pub sp: &'static str,
    pub ra: ReturnAddress,
    /// Bytes the caller reserves on the stack below the stack arguments
    /// (Windows x64's home space, MIPS o32's argument area).
    pub reserve: u64,
    /// Registers that hold the function's own address on entry (MIPS `t9`,
    /// 64-bit PowerPC `r12`).
    pub entry_regs: &'static [&'static str],
    pub narrow: Narrow,
}

const SYSV_X64: Convention = Convention {
    name: "System V x86-64",
    args: &["RDI", "RSI", "RDX", "RCX", "R8", "R9"],
    ret: "RAX",
    sp: "RSP",
    ra: ReturnAddress::Stack,
    reserve: 0,
    entry_regs: &[],
    narrow: Narrow::Ignored,
};

const WIN_X64: Convention = Convention {
    name: "Windows x64",
    args: &["RCX", "RDX", "R8", "R9"],
    ret: "RAX",
    sp: "RSP",
    ra: ReturnAddress::Stack,
    reserve: 32,
    entry_regs: &[],
    narrow: Narrow::Ignored,
};

const CDECL: Convention = Convention {
    name: "cdecl",
    args: &[],
    ret: "EAX",
    sp: "ESP",
    ra: ReturnAddress::Stack,
    reserve: 0,
    entry_regs: &[],
    narrow: Narrow::Ignored,
};

const AAPCS64: Convention = Convention {
    name: "AAPCS64",
    args: &["x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7"],
    ret: "x0",
    sp: "sp",
    ra: ReturnAddress::Register("x30"),
    reserve: 0,
    entry_regs: &[],
    narrow: Narrow::Ignored,
};

const AAPCS: Convention = Convention {
    name: "AAPCS",
    args: &["r0", "r1", "r2", "r3"],
    ret: "r0",
    sp: "sp",
    ra: ReturnAddress::Register("lr"),
    reserve: 0,
    entry_regs: &[],
    narrow: Narrow::Ignored,
};

const MIPS_O32: Convention = Convention {
    name: "MIPS o32",
    args: &["a0", "a1", "a2", "a3"],
    ret: "v0",
    sp: "sp",
    ra: ReturnAddress::Register("ra"),
    reserve: 16,
    entry_regs: &["t9"],
    narrow: Narrow::Ignored,
};

const MIPS_N64: Convention = Convention {
    name: "MIPS n64",
    args: &["a0", "a1", "a2", "a3", "t0", "t1", "t2", "t3"],
    ret: "v0",
    sp: "sp",
    ra: ReturnAddress::Register("ra"),
    reserve: 0,
    entry_regs: &["t9"],
    narrow: Narrow::Sign,
};

const RISCV: Convention = Convention {
    name: "RISC-V",
    args: &["a0", "a1", "a2", "a3", "a4", "a5", "a6", "a7"],
    ret: "a0",
    sp: "sp",
    ra: ReturnAddress::Register("ra"),
    reserve: 0,
    entry_regs: &[],
    narrow: Narrow::Sign,
};

const PPC32: Convention = Convention {
    name: "PowerPC SysV",
    args: &["r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10"],
    ret: "r3",
    sp: "r1",
    ra: ReturnAddress::Register("LR"),
    reserve: 0,
    entry_regs: &[],
    narrow: Narrow::Ignored,
};

const PPC64: Convention = Convention {
    name: "PowerPC64 ELFv2",
    args: &["r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10"],
    ret: "r3",
    sp: "r1",
    ra: ReturnAddress::Register("LR"),
    reserve: 32,
    entry_regs: &["r12"],
    narrow: Narrow::ByType,
};

impl Convention {
    /// The convention for a language, and for Windows programs on x86-64.
    pub fn for_lang(id: &str, windows: bool) -> Option<Convention> {
        let p = |s: &str| id.starts_with(s);
        Some(if p("x86:LE:64") {
            if windows {
                WIN_X64
            } else {
                SYSV_X64
            }
        } else if p("x86:LE:32") {
            CDECL
        } else if p("AARCH64") {
            AAPCS64
        } else if p("ARM") {
            AAPCS
        } else if p("MIPS:BE:32") || p("MIPS:LE:32") {
            MIPS_O32
        } else if p("MIPS") {
            MIPS_N64
        } else if p("RISCV") {
            RISCV
        } else if p("PowerPC:BE:32") || p("PowerPC:LE:32") {
            PPC32
        } else if p("PowerPC") {
            PPC64
        } else {
            return None;
        })
    }

    /// An argument of `bits` bits (32 or 64), signed or not, as its register
    /// holds it.
    pub fn arg(&self, value: u64, bits: u32, signed: bool) -> u64 {
        if bits >= 64 {
            return value;
        }
        let low = value & ((1u64 << bits) - 1);
        let sign = (low >> (bits - 1)) & 1 != 0;
        let sext = if sign {
            low | !((1u64 << bits) - 1)
        } else {
            low
        };
        match self.narrow {
            Narrow::Ignored => value,
            Narrow::Sign => sext,
            Narrow::ByType if signed => sext,
            Narrow::ByType => low,
        }
    }

    /// Every register it names exists in `lang`.
    pub fn fits(&self, lang: &Lang) -> bool {
        let named = self
            .args
            .iter()
            .chain([&self.ret, &self.sp])
            .chain(self.entry_regs);
        let ra_ok = match self.ra {
            ReturnAddress::Stack => true,
            ReturnAddress::Register(r) => lang.register(r).is_some(),
        };
        ra_ok && named.into_iter().all(|r| lang.register(r).is_some())
    }
}

/// Where calls start their stack, and the address a call returns to.
pub fn layout(pointer_size: usize) -> (u64, u64) {
    if pointer_size >= 8 {
        (0x7ffe_0000_0000, 0x7fff_f000_0000)
    } else {
        (0x7ff0_0000, 0x7fff_f000)
    }
}

/// What calling a function sets: registers, bytes on the stack, and the
/// address it returns to.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct Setup {
    pub entry: u64,
    pub exit: u64,
    pub regs: Vec<(&'static str, u64)>,
    /// Bytes of the code space, in memory order.
    pub mem: Vec<(u64, Vec<u8>)>,
}

/// How to call `entry` with `args` under `conv`, returning to a sentinel.
pub fn setup(lang: &Lang, conv: &Convention, entry: u64, args: &[u64]) -> Setup {
    let ptr = lang.pointer_size();
    let (stack, exit) = layout(ptr);
    let word = ptr as u64;
    let bytes = |v: u64| {
        let mut b = vec![0u8; ptr];
        super::memstate::deconstruct(v, &mut b, lang.big_endian);
        b
    };
    let mut s = Setup {
        entry,
        exit,
        ..Setup::default()
    };
    // From the stack pointer up: the reserved area, then the arguments that
    // don't fit in registers; 16-byte aligned before any return address is
    // pushed, as every ABI here wants.
    let on_stack = args.get(conv.args.len()..).unwrap_or(&[]);
    let mut sp = (stack - conv.reserve - on_stack.len() as u64 * word) & !15;
    for (k, v) in on_stack.iter().enumerate() {
        s.mem.push((sp + conv.reserve + k as u64 * word, bytes(*v)));
    }
    s.regs
        .extend(conv.args.iter().copied().zip(args.iter().copied()));
    s.regs.extend(conv.entry_regs.iter().map(|r| (*r, entry)));
    match conv.ra {
        ReturnAddress::Stack => {
            sp -= word;
            s.mem.push((sp, bytes(exit)));
        }
        ReturnAddress::Register(r) => s.regs.push((r, exit)),
    }
    s.regs.push((conv.sp, sp));
    s
}

/// Set the machine up as `setup` says; it stops with [`Stop::Reached`] when
/// the function returns.
pub fn apply(m: &mut Machine, s: &Setup) -> Result<(), String> {
    for (at, b) in &s.mem {
        m.poke(*at, b);
    }
    for (r, v) in &s.regs {
        if !m.set_reg(r, *v) {
            return Err(format!("no register {r}"));
        }
    }
    m.stop_at(s.exit);
    m.jump(s.entry);
    Ok(())
}

/// Set the machine up to call `entry` with `args` and return to a sentinel
/// address, where it stops with [`Stop::Reached`].
pub fn prepare(
    m: &mut Machine,
    conv: &Convention,
    entry: u64,
    args: &[u64],
) -> Result<u64, String> {
    let s = setup(&m.lang, conv, entry, args);
    apply(m, &s)?;
    Ok(s.exit)
}

/// Call a function and run it to its return: the return register's value,
/// or why it stopped elsewhere.
pub fn call(
    m: &mut Machine,
    conv: &Convention,
    entry: u64,
    args: &[u64],
    limit: u64,
) -> Result<u64, Stop> {
    let exit = prepare(m, conv, entry, args).map_err(|e| {
        Stop::Error(super::machine::Fault {
            addr: entry,
            op: None,
            what: e,
        })
    })?;
    match m.run(limit) {
        Stop::Reached(a) if a == exit => Ok(m.reg(conv.ret).unwrap_or(0)),
        s => Err(s),
    }
}
