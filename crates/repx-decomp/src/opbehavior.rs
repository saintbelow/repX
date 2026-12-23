// Ported from Ghidra 12.0.3's opbehavior.hh and opbehavior.cc (Apache-2.0);
// see third_party/ghidra/NOTICE.
//! What each p-code operation computes on constants (`OpBehavior`), as the
//! decompiler's rules fold them. Integer and boolean operations so far;
//! floating point needs float.cc's formats and comes later.

use crate::address::*;
use repx_core::pcode::Opcode;

/// Why an operation can't be evaluated (`EvaluationError`, or a behavior
/// Ghidra doesn't implement).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EvalError {
    DivideByZero,
    Unimplemented,
}

/// Is the operation evaluated with one input (`OpBehavior::isUnary`)?
pub fn is_unary(opc: Opcode) -> bool {
    use Opcode::*;
    matches!(
        opc,
        Copy | IntZext
            | IntSext
            | Int2Comp
            | IntNegate
            | BoolNegate
            | FloatNan
            | FloatNeg
            | FloatAbs
            | FloatSqrt
            | FloatInt2Float
            | FloatFloat2Float
            | FloatTrunc
            | FloatCeil
            | FloatFloor
            | FloatRound
            | PopCount
            | LzCount
    )
}

/// As `OpBehavior::evaluateUnary`.
pub fn evaluate_unary(opc: Opcode, sizeout: i32, sizein: i32, in1: u64) -> Result<u64, EvalError> {
    use Opcode::*;
    Ok(match opc {
        Copy | IntZext => in1,
        IntSext => sign_extend(in1, sizein, sizeout),
        Int2Comp => uintb_negate(in1.wrapping_sub(1), sizein),
        IntNegate => uintb_negate(in1, sizein),
        BoolNegate => in1 ^ 1,
        PopCount => popcount(in1) as u64,
        LzCount => (count_leading_zeros(in1) - 8 * (8 - sizein)) as i64 as u64,
        _ => return Err(EvalError::Unimplemented),
    })
}

fn sign_bit(v: u64, size: i32) -> u64 {
    (v >> (size * 8 - 1)) & 1
}

/// As `OpBehavior::evaluateBinary`.
pub fn evaluate_binary(
    opc: Opcode,
    sizeout: i32,
    sizein: i32,
    in1: u64,
    in2: u64,
) -> Result<u64, EvalError> {
    use Opcode::*;
    Ok(match opc {
        IntEqual => u64::from(in1 == in2),
        IntNotEqual => u64::from(in1 != in2),
        IntSLess | IntSLessEqual => {
            if sizein <= 0 {
                0
            } else {
                let mask = 0x80u64 << (8 * (sizein - 1));
                let (b1, b2) = (in1 & mask, in2 & mask);
                if b1 != b2 {
                    u64::from(b1 != 0)
                } else if opc == IntSLess {
                    u64::from(in1 < in2)
                } else {
                    u64::from(in1 <= in2)
                }
            }
        }
        IntLess => u64::from(in1 < in2),
        IntLessEqual => u64::from(in1 <= in2),
        IntAdd => in1.wrapping_add(in2) & calc_mask(sizeout),
        IntSub => in1.wrapping_sub(in2) & calc_mask(sizeout),
        IntCarry => u64::from(in1 > (in1.wrapping_add(in2) & calc_mask(sizein))),
        IntSCarry => {
            let res = in1.wrapping_add(in2);
            let mut a = sign_bit(in1, sizein);
            let b = sign_bit(in2, sizein);
            let mut r = sign_bit(res, sizein);
            r ^= a;
            a ^= b;
            a ^= 1;
            r &= a;
            r
        }
        IntSBorrow => {
            let res = in1.wrapping_sub(in2);
            let mut a = sign_bit(in1, sizein);
            let b = sign_bit(in2, sizein);
            let mut r = sign_bit(res, sizein);
            a ^= r;
            r ^= b;
            r ^= 1;
            a &= r;
            a
        }
        IntXor | BoolXor => in1 ^ in2,
        IntAnd | BoolAnd => in1 & in2,
        IntOr | BoolOr => in1 | in2,
        IntLeft => {
            if in2 >= (sizeout * 8) as u64 {
                0
            } else {
                (in1 << in2) & calc_mask(sizeout)
            }
        }
        IntRight => {
            if in2 >= (sizeout * 8) as u64 {
                0
            } else {
                (in1 & calc_mask(sizeout)) >> in2
            }
        }
        IntSRight => {
            if in2 >= (8 * sizeout) as u64 {
                if signbit_negative(in1, sizein) {
                    calc_mask(sizeout)
                } else {
                    0
                }
            } else if signbit_negative(in1, sizein) {
                let mut res = in1 >> in2;
                let mask = calc_mask(sizein);
                res |= (mask >> in2) ^ mask;
                res
            } else {
                in1 >> in2
            }
        }
        IntMult => in1.wrapping_mul(in2) & calc_mask(sizeout),
        IntDiv => {
            if in2 == 0 {
                return Err(EvalError::DivideByZero);
            }
            in1 / in2
        }
        IntSDiv | IntSRem => {
            if in2 == 0 {
                return Err(EvalError::DivideByZero);
            }
            let num = sign_extend_bit(in1 as i64, 8 * sizein - 1);
            let den = sign_extend_bit(in2 as i64, 8 * sizein - 1);
            let s = if opc == IntSDiv {
                num.wrapping_div(den)
            } else {
                num.wrapping_rem(den)
            };
            zero_extend_bit(s, 8 * sizeout - 1) as u64
        }
        IntRem => {
            if in2 == 0 {
                return Err(EvalError::DivideByZero);
            }
            in1 % in2
        }
        Piece => {
            let sh = (sizeout - sizein) * 8;
            (if sh >= 64 { 0 } else { in1 << sh }) | in2
        }
        SubPiece => {
            if in2 >= 8 {
                0
            } else {
                (in1 >> (in2 * 8)) & calc_mask(sizeout)
            }
        }
        PtrSub => in1.wrapping_add(in2) & calc_mask(sizeout),
        _ => return Err(EvalError::Unimplemented),
    })
}

/// As `OpBehavior::evaluateTernary` (PTRADD only).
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
