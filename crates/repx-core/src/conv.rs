//! Calling conventions of 32-bit x86 functions, from their code, as IDA
//! and Ghidra work them out: who pops the arguments (`ret N`), and which of
//! ECX and EDX the function reads before it writes them.
//!
//! - cdecl: the caller pops; no arguments in registers.
//! - stdcall: the function pops N bytes; none in registers.
//! - fastcall: the first two arguments in ECX and EDX, the rest on the
//!   stack, popped by the function.
//! - thiscall: `this` in ECX, the arguments on the stack, popped by the
//!   function.

use crate::analysis::{Analysis, Function};
use crate::disasm::{Flow, Insn, Operand, Reg, RegClass};
use crate::Arch;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Conv {
    pub name: &'static str,
    /// Arguments on the stack, where the function says (by what it pops).
    pub stack: Option<u32>,
    /// Arguments in registers.
    pub regs: Vec<&'static str>,
}

/// ECX is 1 and EDX is 2 in every width of the general registers.
fn gp(r: &Reg) -> Option<u8> {
    matches!(
        r.class,
        RegClass::Gp8 | RegClass::Gp8High | RegClass::Gp16 | RegClass::Gp32 | RegClass::Gp64
    )
    .then_some(r.num)
}

/// What an instruction reads and writes of the general registers.
fn uses(i: &Insn) -> (Vec<u8>, Vec<u8>) {
    let m = i.mnemonic.as_ref();
    let mut reads = Vec::new();
    let mut writes = Vec::new();
    for o in &i.ops {
        if let Operand::Mem(x) = o {
            reads.extend(x.base.as_ref().and_then(gp));
            reads.extend(x.index.as_ref().and_then(|(r, _)| gp(r)));
        }
    }
    let regs: Vec<Option<u8>> = i
        .ops
        .iter()
        .map(|o| if let Operand::Reg(r) = o { gp(r) } else { None })
        .collect();
    // xor/sub of a register with itself only writes it.
    let zeroing =
        matches!(m, "xor" | "sub") && regs.len() == 2 && regs[0].is_some() && regs[0] == regs[1];
    let write_only = matches!(
        m,
        "mov"
            | "movzx"
            | "movsx"
            | "movsxd"
            | "lea"
            | "pop"
            | "setz"
            | "sete"
            | "setne"
            | "setnz"
            | "setl"
            | "setg"
            | "setle"
            | "setge"
            | "seta"
            | "setb"
            | "setae"
            | "setbe"
    ) || m.starts_with("set")
        || zeroing;
    let read_only = matches!(m, "cmp" | "test" | "push" | "bt");
    for (k, r) in regs.iter().enumerate() {
        let Some(r) = r else { continue };
        if k == 0 && !read_only {
            writes.push(*r);
            if !write_only {
                reads.push(*r);
            }
        } else {
            reads.push(*r);
        }
    }
    (reads, writes)
}

/// The convention of a 32-bit x86 function; `None` elsewhere, or when its
/// code doesn't say.
pub fn detect(a: &Analysis, f: &Function) -> Option<Conv> {
    if a.image.arch() != Arch::X86 || f.blocks.is_empty() || f.thunk.is_some() {
        return None;
    }
    // ECX and EDX read before written, along the code from the entry until
    // the first call (which clobbers them).
    let (mut read_first, mut written) = ([false; 3], [false; 3]);
    let mut blocks: Vec<_> = f.blocks.iter().collect();
    blocks.sort_by_key(|b| b.start);
    'walk: for b in blocks.iter().filter(|b| b.start >= f.addr) {
        for i in a.insns(b) {
            if i.flow == Flow::Call {
                break 'walk;
            }
            let (r, w) = uses(&i);
            for x in r.into_iter().filter(|&x| x == 1 || x == 2) {
                if !written[x as usize] {
                    read_first[x as usize] = true;
                }
            }
            for x in w.into_iter().filter(|&x| x == 1 || x == 2) {
                written[x as usize] = true;
            }
        }
        // Only the straight line from the entry: a branch ends the walk.
        if b.succ.len() != 1 {
            break;
        }
    }
    // What its returns pop: `ret N`.
    let mut pops: Option<u32> = None;
    for b in &f.blocks {
        for i in a.insns(b).into_iter().filter(|i| i.flow == Flow::Return) {
            let n = match i.ops.first() {
                Some(Operand::Imm(n)) => *n as u32,
                _ => 0,
            };
            pops = Some(pops.map_or(n, |p| p.max(n)));
        }
    }
    let pops = pops?;
    let (ecx, edx) = (read_first[1], read_first[2]);
    Some(match (ecx, edx, pops) {
        (true, true, n) => Conv {
            name: "__fastcall",
            stack: Some(n / 4),
            regs: vec!["ecx", "edx"],
        },
        (true, false, n) if n > 0 => Conv {
            name: "__thiscall",
            stack: Some(n / 4),
            regs: vec!["ecx"],
        },
        (false, _, n) if n > 0 => Conv {
            name: "__stdcall",
            stack: Some(n / 4),
            regs: vec![],
        },
        (false, _, 0) => Conv {
            name: "__cdecl",
            stack: None,
            regs: vec![],
        },
        // ECX alone and nothing popped: fastcall with one argument and
        // thiscall with none read the same.
        _ => return None,
    })
}
