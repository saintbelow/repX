//! Ported from the `BigInteger` methods of Ghidra 12.0.3's OpBehavior*.java
//! (ghidra.pcode.opbehavior) and from BytesPcodeArithmetic.java and
//! Utils.java (Apache-2.0; see third_party/ghidra/NOTICE).
//!
//! What each p-code operation computes on values wider than 8 bytes (SSE
//! and AVX registers, x87 and quad floats), which Ghidra's C++ can't hold
//! and its Java emulator computes with `BigInteger`. Inputs are unsigned;
//! the output is the result's low `sizeout` bytes in two's complement, as
//! `BytesPcodeArithmetic` stores it.
//!
//! One deliberate difference: Java's `PIECE` shifts the high part by the
//! size of the *first* input, which is wrong whenever the two inputs differ
//! in size; this shifts by the second's, as the C++ (opbehavior.cc) and the
//! p-code reference define it. The opcode tests leave those rows out.

use super::behavior::EvalError;
use super::bigfloat::to_signed;
use super::bigint::Big;
use super::float::FloatFormat;
use crate::pcode::Opcode;
use std::cmp::Ordering;

fn format(size: usize) -> Result<FloatFormat, EvalError> {
    FloatFormat::new(size).ok_or_else(|| EvalError::Float(format!("unsupported float size {size}")))
}

fn fl(r: Result<Big, String>) -> Result<Big, EvalError> {
    r.map_err(EvalError::Float)
}

fn mask(size: usize) -> Big {
    Big::one().shl(size as u64 * 8).sub(&Big::one())
}

/// A left shift whose result only matters modulo `2^(8*sizeout)`.
fn shl_out(v: &Big, n: i64, sizeout: usize) -> Big {
    if n >= 8 * sizeout as i64 + 64 {
        Big::zero()
    } else {
        v.shift_left(n)
    }
}

/// The unary operations, `UnaryOpBehavior.evaluateUnary(BigInteger)`.
pub fn unary(op: Opcode, sizeout: usize, sizein: usize, in1: &Big) -> Result<Big, EvalError> {
    use Opcode::*;
    Ok(match op {
        Copy | IntZext => in1.clone(),
        IntSext => to_signed(in1, sizein),
        Int2Comp => in1.negate(),
        IntNegate => in1.not(),
        BoolNegate => in1.xor(&Big::one()),
        PopCount => Big::from_u64(in1.bit_count()),
        LzCount => {
            let mut count = 0u64;
            let mut bit = sizein as i64 * 8 - 1;
            while bit >= 0 && !in1.test_bit(bit as u64) {
                count += 1;
                bit -= 1;
            }
            match sizeout {
                1 => count &= 0xff,
                2 => count &= 0xffff,
                _ => {}
            }
            Big::from_u64(count)
        }
        FloatNan => format(sizein)?.big_op_nan(in1),
        FloatNeg => format(sizein)?.big_op_neg(in1),
        FloatAbs => format(sizein)?.big_op_abs(in1),
        FloatSqrt => fl(format(sizein)?.big_op_sqrt(in1))?,
        FloatInt2Float => fl(format(sizeout)?.big_op_int2float(in1, sizein))?,
        FloatFloat2Float => {
            let out = format(sizeout)?;
            format(sizein)?.big_op_float2float(in1, &out)
        }
        FloatTrunc => format(sizein)?.big_op_trunc(in1),
        FloatCeil => format(sizein)?.big_op_ceil(in1),
        FloatFloor => format(sizein)?.big_op_floor(in1),
        FloatRound => fl(format(sizein)?.big_op_round(in1))?,
        _ => return Err(EvalError::Unimplemented(op)),
    })
}

fn bool_big(b: bool) -> Big {
    Big::from_u64(b as u64)
}

/// The binary operations, `BinaryOpBehavior.evaluateBinary(BigInteger)`.
/// `sizein` is the first input's size, `sizein2` the second's.
pub fn binary(
    op: Opcode,
    sizeout: usize,
    sizein: usize,
    sizein2: usize,
    in1: &Big,
    in2: &Big,
) -> Result<Big, EvalError> {
    use Opcode::*;
    let bits = sizein as u64 * 8;
    let top = bits.wrapping_sub(1);
    Ok(match op {
        IntEqual => bool_big(in1 == in2),
        IntNotEqual => bool_big(in1 != in2),
        IntSLess | IntSLessEqual => {
            if sizein == 0 {
                Big::zero()
            } else {
                let c = to_signed(in1, sizein).cmp_big(&to_signed(in2, sizein));
                bool_big(c == Ordering::Less || (op == IntSLessEqual && c == Ordering::Equal))
            }
        }
        IntLess => bool_big(in1.cmp_big(in2) == Ordering::Less),
        IntLessEqual => bool_big(in1.cmp_big(in2) != Ordering::Greater),
        IntAdd => in1.add(in2),
        IntSub => in1.sub(in2),
        IntMult => in1.mul(in2),
        IntCarry => bool_big(in1.cmp_big(&in1.add(in2).and(&mask(sizein))) == Ordering::Greater),
        IntSCarry => {
            let res = in1.add(in2);
            let (a, b, r) = (in1.test_bit(top), in2.test_bit(top), res.test_bit(top));
            bool_big((r ^ a) & (a ^ b ^ true))
        }
        IntSBorrow => {
            let res = in1.sub(in2);
            let (a, b, r) = (in1.test_bit(top), in2.test_bit(top), res.test_bit(top));
            bool_big((a ^ r) & (r ^ b ^ true))
        }
        IntXor | BoolXor => in1.xor(in2),
        IntAnd | BoolAnd => in1.and(in2),
        IntOr | BoolOr => in1.or(in2),
        IntLeft => {
            if in2.cmp_big(&Big::from_u64(bits)) != Ordering::Less {
                Big::zero()
            } else {
                shl_out(in1, in2.int_value() as i64, sizeout)
            }
        }
        IntRight => {
            if in2.cmp_big(&Big::from_u64(bits)) != Ordering::Less {
                Big::zero()
            } else {
                in1.shift_left(-(in2.int_value() as i64))
            }
        }
        IntSRight => {
            let max = Big::from_u64(top);
            let n = if in2.cmp_big(&max) == Ordering::Greater {
                top as i64
            } else {
                in2.int_value() as i64
            };
            let v = if in1.test_bit(top) {
                to_signed(in1, sizein)
            } else {
                in1.clone()
            };
            v.shift_left(-n)
        }
        IntDiv => {
            if sizein == 0 || in2.is_zero() {
                Big::zero()
            } else {
                in1.div_rem(in2).map(|q| q.0).unwrap_or_default()
            }
        }
        IntRem => in1.div_rem(in2).ok_or(EvalError::DivideByZero)?.1,
        IntSDiv => {
            let (a, b) = (to_signed(in1, sizein), to_signed(in2, sizein));
            a.div_rem(&b).ok_or(EvalError::DivideByZero)?.0
        }
        IntSRem => {
            let (a, b) = (to_signed(in1, sizein), to_signed(in2, sizein));
            a.div_rem(&b).ok_or(EvalError::DivideByZero)?.1
        }
        Piece => shl_out(in1, sizein2 as i64 * 8, sizeout).or(in2),
        SubPiece => {
            let shift = (in2.int_value() as i64).wrapping_mul(8) as i32 as i64;
            shl_out(in1, -shift, sizeout)
        }
        FloatEqual => format(sizein)?.big_op_equal(in1, in2),
        FloatNotEqual => format(sizein)?.big_op_not_equal(in1, in2),
        FloatLess => format(sizein)?.big_op_less(in1, in2),
        FloatLessEqual => format(sizein)?.big_op_less_equal(in1, in2),
        FloatAdd => fl(format(sizein)?.big_op_add(in1, in2))?,
        FloatSub => fl(format(sizein)?.big_op_sub(in1, in2))?,
        FloatMult => fl(format(sizein)?.big_op_mult(in1, in2))?,
        FloatDiv => fl(format(sizein)?.big_op_div(in1, in2))?,
        _ => return Err(EvalError::Unimplemented(op)),
    })
}
