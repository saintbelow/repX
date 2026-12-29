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
//!
//! The registers fastcall and thiscall pass arguments in are those of the
//! `__fastcall` and `__thiscall` prototype models of Ghidra's `.cspec` for
//! the program (x86win.cspec, x86gcc.cspec), where they are bundled.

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

/// x86's 32-bit general registers by repX's number.
const NAMES: [&str; 8] = ["eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi"];

/// The integer registers a prototype model of the program's `.cspec` passes
/// arguments in; `fallback` where none is bundled, or where the model passes
/// none in registers (gcc's `__thiscall`: repX still looks for Microsoft's).
fn model_regs(a: &Analysis, model: &str, fallback: &[u8]) -> Vec<u8> {
    let from_spec = crate::spec::abi::target(Arch::X86, a.image.program.format)
        .and_then(|(l, c)| crate::spec::abi::cspec(l, c))
        .and_then(|c| c.model(model))
        .map(|m| crate::spec::abi::int_args(Arch::X86, m))
        .filter(|r| !r.is_empty() && r.iter().all(|&x| x < 8));
    from_spec.unwrap_or_else(|| fallback.to_vec())
}

/// The convention of a 32-bit x86 function; `None` elsewhere, or when its
/// code doesn't say.
pub fn detect(a: &Analysis, f: &Function) -> Option<Conv> {
    if a.image.arch() != Arch::X86 || f.blocks.is_empty() || f.thunk.is_some() {
        return None;
    }
    // ECX and EDX read before written, along the code from the entry until
    // the first call (which clobbers them).
    let fast = model_regs(a, "__fastcall", &[1, 2]);
    let this = model_regs(a, "__thiscall", &[1]);
    let tracked = |x: u8| fast.contains(&x) || this.contains(&x);
    let (mut read_first, mut written) = ([false; 8], [false; 8]);
    let mut blocks: Vec<_> = f.blocks.iter().collect();
    blocks.sort_by_key(|b| b.start);
    'walk: for b in blocks.iter().filter(|b| b.start >= f.addr) {
        for i in a.insns(b) {
            if i.flow == Flow::Call {
                break 'walk;
            }
            let (r, w) = uses(&i);
            for x in r.into_iter().filter(|&x| x < 8 && tracked(x)) {
                if !written[x as usize] {
                    read_first[x as usize] = true;
                }
            }
            for x in w.into_iter().filter(|&x| x < 8 && tracked(x)) {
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
    // The first register both models use (ECX), and fastcall's second (EDX).
    let ecx = this.first().is_some_and(|&r| read_first[r as usize]);
    let edx = fast.get(1).is_some_and(|&r| read_first[r as usize]);
    let names = |r: &[u8]| r.iter().map(|&x| NAMES[x as usize]).collect::<Vec<_>>();
    Some(match (ecx, edx, pops) {
        (true, true, n) => Conv {
            name: "__fastcall",
            stack: Some(n / 4),
            regs: names(&fast),
        },
        (true, false, n) if n > 0 => Conv {
            name: "__thiscall",
            stack: Some(n / 4),
            regs: names(&this),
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
