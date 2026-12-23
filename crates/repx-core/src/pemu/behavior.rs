//! Ported from Ghidra 12.0.3's opbehavior.cc and opbehavior.hh, with the
//! helpers it uses from address.cc and address.hh (Apache-2.0; see
//! third_party/ghidra/NOTICE).
//!
//! What each p-code operation computes on values of up to 8 bytes, exactly
//! as Ghidra's C++ does it (its emulator, and the decompiler when it folds
//! constants). Values are `u64`s, as Ghidra's `uintb`; results are what the
//! C++ returns, bits above the output size included, so callers can mask as
//! Ghidra's own callers do.
//!
//! Where the C++ is undefined (shifts by 64 or more, or a negative amount;
//! dividing the most negative number by -1), this follows what Ghidra's
//! x86-64 build does: shift amounts are taken modulo 64, and the division
//! is an error, as the processor traps. `tools/ghidra_oracle/opbehavior_dump.cc`
//! runs Ghidra's own code on every opcode and size; `tests/pemu.rs` holds
//! this to every row of its output.

use super::float::FloatFormat;
use crate::pcode::Opcode;
use std::fmt;

/// Why an operation has no value.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum EvalError {
    /// Ghidra doesn't evaluate this opcode at this size ("Unary emulation
    /// unimplemented for ...", or a float of a size it has no format for).
    Unimplemented(Opcode),
    /// `INT_DIV`, `INT_SDIV`, `INT_REM` or `INT_SREM` by zero.
    DivideByZero,
    /// The most negative value divided by -1, which traps on x86.
    DivideOverflow,
    /// Something that isn't a valid floating-point operand or result.
    Float(String),
}

impl fmt::Display for EvalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            EvalError::Unimplemented(o) => write!(f, "emulation unimplemented for {o}"),
            EvalError::DivideByZero => f.write_str("divide by 0"),
            EvalError::DivideOverflow => f.write_str("divide overflow"),
            EvalError::Float(s) => f.write_str(s),
        }
    }
}

/// How the emulator treats an opcode (Ghidra's `isSpecial` and `isUnary`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    /// Control flow, memory and the decompiler's own operations.
    Special,
    Unary,
    Binary,
}

pub fn kind(op: Opcode) -> Kind {
    use Opcode::*;
    match op {
        Load | Store | Branch | CBranch | BranchInd | Call | CallInd | CallOther | Return
        | MultiEqual | Indirect | Cast | SegmentOp | CPoolRef | New => Kind::Special,
        Copy | IntZext | IntSext | Int2Comp | IntNegate | BoolNegate | FloatNan | FloatNeg
        | FloatAbs | FloatSqrt | FloatInt2Float | FloatFloat2Float | FloatTrunc | FloatCeil
        | FloatFloor | FloatRound | PopCount | LzCount => Kind::Unary,
        _ => Kind::Binary,
    }
}

/// `calc_mask`: the low `size` bytes.
pub fn calc_mask(size: usize) -> u64 {
    if size >= 8 {
        u64::MAX
    } else {
        (1u64 << (8 * size)) - 1
    }
}

/// x86-64's shifts: the amount is taken modulo 64.
fn shl(v: u64, n: i64) -> u64 {
    v.wrapping_shl(n as u32)
}

fn shr(v: u64, n: i64) -> u64 {
    v.wrapping_shr(n as u32)
}

fn sar(v: i64, n: i64) -> i64 {
    v.wrapping_shr(n as u32)
}

fn signbit_negative(val: u64, size: usize) -> bool {
    let mask = shl(0x80, (size as i64).wrapping_sub(1).wrapping_mul(8));
    val & mask != 0
}

fn uintb_negate(v: u64, size: usize) -> u64 {
    !v & calc_mask(size)
}

/// `sign_extend(uintb in, int4 sizein, int4 sizeout)`.
fn sign_extend_sized(v: u64, sizein: usize, sizeout: usize) -> u64 {
    let sizein = sizein.min(8) as i64;
    let sizeout = sizeout.min(8) as i64;
    let sval = shl(v, (8 - sizein) * 8) as i64;
    let res = sar(sval, (sizeout - sizein) * 8) as u64;
    shr(res, (8 - sizeout) * 8)
}

/// `sign_extend(intb val, int4 bit)`: extend from bit `bit`.
fn sign_extend_bit(v: u64, bit: i64) -> i64 {
    let sa = 63i64.wrapping_sub(bit);
    sar(shl(v, sa) as i64, sa)
}

/// `zero_extend(intb val, int4 bit)`: clear the bits above `bit`.
fn zero_extend_bit(v: i64, bit: i64) -> u64 {
    let sa = 63i64.wrapping_sub(bit);
    shr(shl(v as u64, sa), sa)
}

/// `count_leading_zeros`.
fn count_leading_zeros(v: u64) -> i64 {
    v.leading_zeros() as i64
}

fn format(size: usize, op: Opcode) -> Result<FloatFormat, EvalError> {
    match size {
        4 | 8 => FloatFormat::new(size).ok_or(EvalError::Unimplemented(op)),
        _ => Err(EvalError::Unimplemented(op)),
    }
}

/// `OpBehavior::evaluateUnary`.
pub fn evaluate_unary(
    op: Opcode,
    sizeout: usize,
    sizein: usize,
    in1: u64,
) -> Result<u64, EvalError> {
    use Opcode::*;
    Ok(match op {
        Copy => in1,
        IntZext => in1,
        IntSext => sign_extend_sized(in1, sizein, sizeout),
        Int2Comp => uintb_negate(in1.wrapping_sub(1), sizein),
        IntNegate => uintb_negate(in1, sizein),
        BoolNegate => in1 ^ 1,
        PopCount => in1.count_ones() as u64,
        LzCount => count_leading_zeros(in1)
            .wrapping_sub(8i64.wrapping_mul(8i64.wrapping_sub(sizein as i64)))
            as u64,
        FloatNan => format(sizein, op)?.op_nan(in1),
        FloatNeg => format(sizein, op)?.op_neg(in1),
        FloatAbs => format(sizein, op)?.op_abs(in1),
        FloatSqrt => format(sizein, op)?.op_sqrt(in1),
        FloatInt2Float => format(sizeout, op)?.op_int2float(in1, sizein),
        FloatFloat2Float => {
            let out = format(sizeout, op)?;
            format(sizein, op)?.op_float2float(in1, &out)
        }
        FloatTrunc => format(sizein, op)?.op_trunc(in1, sizeout),
        FloatCeil => format(sizein, op)?.op_ceil(in1),
        FloatFloor => format(sizein, op)?.op_floor(in1),
        FloatRound => format(sizein, op)?.op_round(in1),
        _ => return Err(EvalError::Unimplemented(op)),
    })
}

/// `OpBehavior::evaluateBinary`. `sizein` is the size of the first input.
pub fn evaluate_binary(
    op: Opcode,
    sizeout: usize,
    sizein: usize,
    in1: u64,
    in2: u64,
) -> Result<u64, EvalError> {
    use Opcode::*;
    let (so, si) = (sizeout as i64, sizein as i64);
    // Bits in the output, and the first input's sign bit.
    let bits_out = so.wrapping_mul(8);
    let top = si.wrapping_mul(8).wrapping_sub(1);
    Ok(match op {
        IntEqual => (in1 == in2) as u64,
        IntNotEqual => (in1 != in2) as u64,
        IntSLess | IntSLessEqual => {
            if sizein == 0 {
                0
            } else {
                let mask = shl(0x80, si.wrapping_sub(1).wrapping_mul(8));
                let (b1, b2) = (in1 & mask, in2 & mask);
                if b1 != b2 {
                    (b1 != 0) as u64
                } else if op == IntSLess {
                    (in1 < in2) as u64
                } else {
                    (in1 <= in2) as u64
                }
            }
        }
        IntLess => (in1 < in2) as u64,
        IntLessEqual => (in1 <= in2) as u64,
        IntAdd => in1.wrapping_add(in2) & calc_mask(sizeout),
        IntSub => in1.wrapping_sub(in2) & calc_mask(sizeout),
        IntCarry => (in1 > (in1.wrapping_add(in2) & calc_mask(sizein))) as u64,
        IntSCarry => {
            let res = in1.wrapping_add(in2);
            let a = shr(in1, top) & 1;
            let b = shr(in2, top) & 1;
            let r = shr(res, top) & 1;
            (r ^ a) & (a ^ b ^ 1)
        }
        IntSBorrow => {
            let res = in1.wrapping_sub(in2);
            let a = shr(in1, top) & 1;
            let b = shr(in2, top) & 1;
            let r = shr(res, top) & 1;
            (a ^ r) & (r ^ b ^ 1)
        }
        IntXor | BoolXor => in1 ^ in2,
        IntAnd | BoolAnd => in1 & in2,
        IntOr | BoolOr => in1 | in2,
        IntLeft => {
            if in2 >= bits_out as u64 {
                0
            } else {
                shl(in1, in2 as i64) & calc_mask(sizeout)
            }
        }
        IntRight => {
            if in2 >= bits_out as u64 {
                0
            } else {
                shr(in1 & calc_mask(sizeout), in2 as i64)
            }
        }
        IntSRight => {
            if in2 >= bits_out as u64 {
                if signbit_negative(in1, sizein) {
                    calc_mask(sizeout)
                } else {
                    0
                }
            } else if signbit_negative(in1, sizein) {
                let res = shr(in1, in2 as i64);
                let mask = calc_mask(sizein);
                res | (shr(mask, in2 as i64) ^ mask)
            } else {
                shr(in1, in2 as i64)
            }
        }
        IntMult => in1.wrapping_mul(in2) & calc_mask(sizeout),
        IntDiv => {
            if in2 == 0 {
                return Err(EvalError::DivideByZero);
            }
            in1 / in2
        }
        IntRem => {
            if in2 == 0 {
                return Err(EvalError::DivideByZero);
            }
            in1 % in2
        }
        IntSDiv | IntSRem => {
            if in2 == 0 {
                return Err(EvalError::DivideByZero);
            }
            let num = sign_extend_bit(in1, top);
            let den = sign_extend_bit(in2, top);
            let r = if op == IntSDiv {
                num.checked_div(den)
            } else {
                num.checked_rem(den)
            };
            let r = r.ok_or(EvalError::DivideOverflow)?;
            zero_extend_bit(r, bits_out.wrapping_sub(1))
        }
        Piece => shl(in1, so.wrapping_sub(si).wrapping_mul(8)) | in2,
        SubPiece => {
            if in2 >= 8 {
                0
            } else {
                shr(in1, (in2 as i64).wrapping_mul(8)) & calc_mask(sizeout)
            }
        }
        FloatEqual => format(sizein, op)?.op_equal(in1, in2),
        FloatNotEqual => format(sizein, op)?.op_not_equal(in1, in2),
        FloatLess => format(sizein, op)?.op_less(in1, in2),
        FloatLessEqual => format(sizein, op)?.op_less_equal(in1, in2),
        FloatAdd => format(sizein, op)?.op_add(in1, in2),
        FloatDiv => format(sizein, op)?.op_div(in1, in2),
        FloatMult => format(sizein, op)?.op_mult(in1, in2),
        FloatSub => format(sizein, op)?.op_sub(in1, in2),
        _ => return Err(EvalError::Unimplemented(op)),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use Opcode::*;

    #[test]
    fn integer_operations_follow_the_cpp() {
        assert_eq!(evaluate_binary(IntAdd, 1, 1, 0xff, 1), Ok(0));
        assert_eq!(evaluate_binary(IntCarry, 1, 1, 0xff, 1), Ok(1));
        assert_eq!(evaluate_binary(IntSCarry, 1, 1, 0x7f, 1), Ok(1));
        assert_eq!(evaluate_binary(IntSBorrow, 1, 1, 0x80, 1), Ok(1));
        assert_eq!(evaluate_binary(IntSLess, 1, 4, 0xffff_ffff, 0), Ok(1));
        assert_eq!(
            evaluate_binary(IntSRight, 4, 4, 0x8000_0000, 4),
            Ok(0xf800_0000)
        );
        assert_eq!(
            evaluate_binary(IntSRight, 4, 4, 0x8000_0000, 40),
            Ok(0xffff_ffff)
        );
        assert_eq!(evaluate_binary(IntLeft, 4, 4, 1, 32), Ok(0));
        assert_eq!(
            evaluate_binary(IntSDiv, 4, 4, 0xffff_fff9, 2),
            Ok(0xffff_fffd)
        );
        assert_eq!(
            evaluate_binary(IntSRem, 4, 4, 0xffff_fff9, 2),
            Ok(0xffff_ffff)
        );
        assert_eq!(
            evaluate_binary(IntDiv, 4, 4, 1, 0),
            Err(EvalError::DivideByZero)
        );
        assert_eq!(
            evaluate_binary(IntSDiv, 8, 8, 1 << 63, u64::MAX),
            Err(EvalError::DivideOverflow)
        );
        assert_eq!(
            evaluate_binary(Piece, 8, 4, 0x1234, 0x5678),
            Ok(0x1234_0000_5678)
        );
        assert_eq!(
            evaluate_binary(SubPiece, 2, 8, 0x1122_3344_5566_7788, 2),
            Ok(0x5566)
        );
        assert_eq!(
            evaluate_unary(IntSext, 8, 1, 0x80),
            Ok(0xffff_ffff_ffff_ff80)
        );
        assert_eq!(evaluate_unary(Int2Comp, 4, 4, 1), Ok(0xffff_ffff));
        assert_eq!(evaluate_unary(LzCount, 1, 2, 1), Ok(15));
        assert_eq!(evaluate_unary(PopCount, 1, 8, u64::MAX), Ok(64));
        assert_eq!(
            evaluate_binary(PtrAdd, 8, 8, 1, 2),
            Err(EvalError::Unimplemented(PtrAdd))
        );
        // Hostile sizes never panic.
        for op in [
            IntSLess, IntSCarry, IntSBorrow, IntSRight, IntSDiv, Piece, SubPiece, IntLeft,
        ] {
            for (so, si) in [(0, 0), (0, 9), (100, 1), (1, 100), (usize::MAX, usize::MAX)] {
                let _ = evaluate_binary(op, so, si, u64::MAX, 3);
            }
        }
        for op in [IntSext, LzCount, Int2Comp, FloatInt2Float, FloatTrunc] {
            for (so, si) in [(0, 0), (0, 9), (100, 1), (1, 100)] {
                let _ = evaluate_unary(op, so, si, u64::MAX);
            }
        }
    }
}
