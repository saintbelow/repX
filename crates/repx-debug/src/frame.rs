//! Where a function's frame is: how far the stack pointer has moved since
//! the function was entered, at any instruction in it.
//!
//! The decompiler names stack variables by their distance from the stack
//! pointer on entry (`var_14`, `arg_8`). To show their values while
//! debugging, this follows the function's lifted instructions from its start
//! to the instruction asked about, tracking only registers that hold the
//! entry stack pointer plus a constant. Anything else is unknown, and an
//! unknown answer is `None`, never a guess.

use repx_core::analysis::{Analysis, Function};
use repx_core::lift::{Expr, Kind, Lifter, Loc, Op};
use repx_core::Arch;
use std::collections::{HashMap, HashSet};

type State = HashMap<u8, i64>;

fn value(st: &State, e: &Expr) -> Option<i64> {
    match e {
        Expr::Loc(Loc::Gpr(r)) => st.get(r).copied(),
        Expr::Bin(Op::Add, a, b, _) => match (&**a, &**b) {
            (x, Expr::Const(c)) | (Expr::Const(c), x) => {
                Some(value(st, x)?.wrapping_add(*c as i64))
            }
            _ => None,
        },
        Expr::Bin(Op::Sub, a, b, _) => match &**b {
            Expr::Const(c) => Some(value(st, a)?.wrapping_sub(*c as i64)),
            _ => None,
        },
        _ => None,
    }
}

/// The stack pointer at `pc` minus the stack pointer when `f` was entered;
/// negative once the function has pushed or reserved anything.
pub fn entry_offset(a: &Analysis, f: &Function, pc: u64) -> Option<i64> {
    let arch = a.image.arch();
    let (sp, word) = match arch {
        Arch::AArch64 => (31u8, 8u8),
        Arch::X86 => (4, 4),
        _ => (4, 8),
    };
    let lifter = Lifter { arch };
    let mut work: Vec<(u64, State)> = vec![(f.addr, State::from([(sp, 0)]))];
    let mut seen = HashSet::new();
    while let Some((start, mut st)) = work.pop() {
        if !seen.insert(start) || seen.len() > 10_000 {
            continue;
        }
        let Some(block) = f.blocks.iter().find(|b| b.start == start) else {
            continue;
        };
        for i in a.insns(block) {
            if i.addr == pc {
                return st.get(&sp).copied();
            }
            for s in lifter.lift(&i, &[], None) {
                match &s.kind {
                    Kind::Set(Loc::Gpr(r), size, e) => {
                        match value(&st, e).filter(|_| *size >= word) {
                            Some(v) => st.insert(*r, v),
                            None => st.remove(r),
                        };
                    }
                    Kind::Call { .. } => {
                        // The callee keeps the stack balanced; scratch
                        // registers are lost.
                        st.retain(|r, _| *r == sp || is_saved(arch, *r));
                    }
                    _ => {}
                }
            }
        }
        if !st.contains_key(&sp) {
            continue;
        }
        for (to, _) in &block.succ {
            if f.blocks.iter().any(|b| b.start == *to) {
                work.push((*to, st.clone()));
            }
        }
    }
    None
}

/// Registers a call leaves as they were.
fn is_saved(arch: Arch, r: u8) -> bool {
    match arch {
        Arch::AArch64 => (19..=31).contains(&r),
        Arch::X86 => matches!(r, 3..=7),
        _ => matches!(r, 3 | 4 | 5 | 12..=15),
    }
}
