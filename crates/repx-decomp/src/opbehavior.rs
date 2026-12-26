// Ported from Ghidra 12.0.3's opbehavior.hh and opbehavior.cc (Apache-2.0);
// see third_party/ghidra/NOTICE.
//! What each p-code operation computes on constants (`OpBehavior`), as the
//! decompiler's rules fold them. The arithmetic itself is
//! `repx_core::pemu::behavior`, which matches Ghidra's C++ on every opcode
//! and size; this adds the two behaviors only the decompiler has
//! (`OpBehaviorPtradd`, `OpBehaviorPtrsub`) and the decompiler's sizes.

use repx_core::pcode::Opcode;
use repx_core::pemu::behavior as be;

/// Why an operation can't be evaluated (`EvaluationError`, or a behavior
/// Ghidra doesn't implement).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EvalError {
    DivideByZero,
    Unimplemented,
}

impl From<be::EvalError> for EvalError {
    fn from(e: be::EvalError) -> EvalError {
        match e {
            be::EvalError::DivideByZero | be::EvalError::DivideOverflow => EvalError::DivideByZero,
            _ => EvalError::Unimplemented,
        }
    }
}

/// Is the operation evaluated with one input (`OpBehavior::isUnary`)?
pub fn is_unary(opc: Opcode) -> bool {
    be::kind(opc) == be::Kind::Unary
}

/// Is the operation one the emulator doesn't evaluate (`isSpecial`)?
pub fn is_special(opc: Opcode) -> bool {
    !matches!(opc, Opcode::PtrAdd | Opcode::PtrSub) && be::kind(opc) == be::Kind::Special
}

fn size(s: i32) -> usize {
    s.max(0) as usize
}

fn calc_mask(size: i32) -> u64 {
    be::calc_mask(self::size(size))
}

/// As `OpBehavior::evaluateUnary`.
pub fn evaluate_unary(opc: Opcode, sizeout: i32, sizein: i32, in1: u64) -> Result<u64, EvalError> {
    Ok(be::evaluate_unary(opc, size(sizeout), size(sizein), in1)?)
}

/// As `OpBehavior::evaluateBinary`.
pub fn evaluate_binary(
    opc: Opcode,
    sizeout: i32,
    sizein: i32,
    in1: u64,
    in2: u64,
) -> Result<u64, EvalError> {
    if opc == Opcode::PtrSub {
        // OpBehaviorPtrsub::evaluateBinary
        return Ok(in1.wrapping_add(in2) & calc_mask(sizeout));
    }
    Ok(be::evaluate_binary(
        opc,
        size(sizeout),
        size(sizein),
        in1,
        in2,
    )?)
}

/// As `OpBehavior::evaluateTernary` (PTRADD only: `OpBehaviorPtradd`).
pub fn evaluate_ternary(
    opc: Opcode,
    sizeout: i32,
    in1: u64,
    in2: u64,
    in3: u64,
) -> Result<u64, EvalError> {
    match opc {
        Opcode::PtrAdd => Ok(in1.wrapping_add(in2.wrapping_mul(in3)) & calc_mask(sizeout)),
        _ => Err(EvalError::Unimplemented),
    }
}

/// As `OpBehavior::recoverInputBinary`: the input in `slot` that gives
/// `out`, the other input being `known`.
pub fn recover_input_binary(
    opc: Opcode,
    slot: usize,
    sizeout: i32,
    out: u64,
    sizein: i32,
    known: u64,
) -> Result<u64, EvalError> {
    let lossy = Err(EvalError::Unimplemented);
    // x86-64's shifts take the amount modulo 64, as Ghidra's build does.
    let shl = |v: u64, n: i64| v.wrapping_shl(n as u32);
    let shr = |v: u64, n: i64| v.wrapping_shr(n as u32);
    match opc {
        Opcode::IntAdd => Ok(out.wrapping_sub(known) & calc_mask(sizeout)),
        Opcode::IntSub => {
            let res = if slot == 0 {
                known.wrapping_add(out)
            } else {
                known.wrapping_sub(out)
            };
            Ok(res & calc_mask(sizeout))
        }
        Opcode::IntLeft => {
            if slot != 0 || known >= (sizeout as i64 * 8) as u64 {
                return lossy;
            }
            let sa = known as i64;
            if shl(out, 8 * sizeout as i64 - sa) & calc_mask(sizeout) != 0 {
                return lossy;
            }
            Ok(shr(out, sa))
        }
        Opcode::IntRight => {
            if slot != 0 || known >= (sizeout as i64 * 8) as u64 {
                return lossy;
            }
            let sa = known as i64;
            if shr(out, 8 * sizein as i64 - sa) != 0 {
                return lossy;
            }
            Ok(shl(out, sa))
        }
        Opcode::IntSRight => {
            if slot != 0 || known >= (sizeout as i64 * 8) as u64 {
                return lossy;
            }
            let sa = known as i64;
            let mut testval = shr(out, sizein as i64 * 8 - sa - 1);
            let mut count = 0;
            for _ in 0..=sa {
                if testval & 1 != 0 {
                    count += 1;
                }
                testval >>= 1;
            }
            if count != sa + 1 {
                return lossy;
            }
            Ok(shl(out, sa))
        }
        _ => lossy,
    }
}

/// As `OpBehavior::recoverInputUnary`.
pub fn recover_input_unary(
    opc: Opcode,
    sizeout: i32,
    out: u64,
    sizein: i32,
) -> Result<u64, EvalError> {
    let lossy = Err(EvalError::Unimplemented);
    match opc {
        Opcode::Copy => Ok(out),
        Opcode::IntZext => {
            if calc_mask(sizein) & out != out {
                return lossy;
            }
            Ok(out)
        }
        Opcode::IntSext => {
            let masklong = calc_mask(sizeout);
            let maskshort = calc_mask(sizein);
            if out & (maskshort ^ (maskshort >> 1)) == 0 {
                if out & maskshort != out {
                    return lossy;
                }
            } else if out & (masklong ^ maskshort) != masklong ^ maskshort {
                return lossy;
            }
            Ok(out & maskshort)
        }
        Opcode::Int2Comp => Ok(!out.wrapping_sub(1) & calc_mask(sizein)),
        Opcode::IntNegate => Ok(!out & calc_mask(sizein)),
        _ => lossy,
    }
}
