//! Ported from Ghidra 12.0.3's emulate.cc (`EmulateMemory::executeUnary`
//! and `executeBinary`) and BytesPcodeArithmetic.java (Apache-2.0; see
//! third_party/ghidra/NOTICE): which of Ghidra's implementations computes
//! an operation.
//!
//! - Every size 8 bytes or less, and any float format involved is single or
//!   double: Ghidra's C++ ([`behavior`](super::behavior)), as its emulator
//!   and decompiler compute it.
//! - Every size 8 bytes or less, with a half-precision float involved: the
//!   Java emulator's `long` path ([`FloatFormat`]'s `j_*` methods), since the
//!   C++ has no such format.
//! - Any size over 8 bytes: the Java emulator's `BigInteger` path
//!   ([`wide`](super::wide), [`bigfloat`](super::bigfloat)).
//!
//! Results are masked to the output's size, as storing them does.

use super::behavior::{self, calc_mask, EvalError};
use super::bigint::Big;
use super::float::FloatFormat;
use super::wide;
use crate::pcode::Opcode;

/// The float formats an operation reads and writes, by size.
fn float_sizes(op: Opcode, sizeout: usize, sizein: usize) -> Option<(usize, usize)> {
    use Opcode::*;
    match op {
        FloatEqual | FloatNotEqual | FloatLess | FloatLessEqual | FloatNan | FloatAdd
        | FloatDiv | FloatMult | FloatSub | FloatNeg | FloatAbs | FloatSqrt | FloatTrunc
        | FloatCeil | FloatFloor | FloatRound => Some((sizein, sizein)),
        FloatInt2Float => Some((sizeout, sizeout)),
        FloatFloat2Float => Some((sizein, sizeout)),
        _ => None,
    }
}

fn cpp_format(size: usize) -> bool {
    size == 4 || size == 8
}

fn java_format(size: usize) -> Result<FloatFormat, EvalError> {
    FloatFormat::new(size)
        .filter(|f| f.size <= 8)
        .ok_or_else(|| EvalError::Float(format!("unsupported float size {size}")))
}

/// The Java emulator's `long` path for a float operation.
fn java_small(op: Opcode, sizeout: usize, sizein: usize, a: u64, b: u64) -> Result<u64, EvalError> {
    use Opcode::*;
    if op == FloatInt2Float {
        return Ok(java_format(sizeout)?.j_op_int2float(a, sizein));
    }
    let f = java_format(sizein)?;
    Ok(match op {
        FloatEqual => f.j_op_equal(a, b),
        FloatNotEqual => f.j_op_not_equal(a, b),
        FloatLess => f.j_op_less(a, b),
        FloatLessEqual => f.j_op_less_equal(a, b),
        FloatNan => f.j_op_nan(a),
        FloatAdd => f.j_op_add(a, b),
        FloatSub => f.j_op_sub(a, b),
        FloatMult => f.j_op_mult(a, b),
        FloatDiv => f.j_op_div(a, b),
        FloatNeg => f.j_op_neg(a),
        FloatAbs => f.j_op_abs(a),
        FloatSqrt => f.j_op_sqrt(a),
        FloatFloat2Float => f.j_op_float2float(a, &java_format(sizeout)?),
        FloatTrunc => f.j_op_trunc(a, sizeout),
        FloatCeil => f.j_op_ceil(a),
        FloatFloor => f.j_op_floor(a),
        FloatRound => f.j_op_round(a),
        _ => return Err(EvalError::Unimplemented(op)),
    })
}

fn uses_java_small(op: Opcode, sizeout: usize, sizein: usize) -> bool {
    float_sizes(op, sizeout, sizein).is_some_and(|(i, o)| !(cpp_format(i) && cpp_format(o)))
}

/// A unary operation on values of at most 8 bytes, masked to `sizeout`.
pub fn unary64(op: Opcode, sizeout: usize, sizein: usize, in1: u64) -> Result<u64, EvalError> {
    let r = if uses_java_small(op, sizeout, sizein) {
        java_small(op, sizeout, sizein, in1, 0)?
    } else {
        behavior::evaluate_unary(op, sizeout, sizein, in1)?
    };
    Ok(r & calc_mask(sizeout))
}

/// A binary operation on values of at most 8 bytes, masked to `sizeout`.
pub fn binary64(
    op: Opcode,
    sizeout: usize,
    sizein: usize,
    in1: u64,
    in2: u64,
) -> Result<u64, EvalError> {
    let r = if uses_java_small(op, sizeout, sizein) {
        java_small(op, sizeout, sizein, in1, in2)?
    } else {
        behavior::evaluate_binary(op, sizeout, sizein, in1, in2)?
    };
    Ok(r & calc_mask(sizeout))
}

fn le64(b: &[u8]) -> u64 {
    let mut v = [0u8; 8];
    let n = b.len().min(8);
    v[..n].copy_from_slice(&b[..n]);
    u64::from_le_bytes(v)
}

fn out64(v: u64, size: usize) -> Vec<u8> {
    v.to_le_bytes()[..size.min(8)].to_vec()
}

/// A unary operation on little-endian values of any size; the result has
/// `sizeout` bytes.
pub fn unary(op: Opcode, sizeout: usize, sizein: usize, in1: &[u8]) -> Result<Vec<u8>, EvalError> {
    if sizeout <= 8 && sizein <= 8 {
        return Ok(out64(unary64(op, sizeout, sizein, le64(in1))?, sizeout));
    }
    Ok(wide::unary(op, sizeout, sizein, &Big::from_le(in1))?.to_le(sizeout))
}

/// A binary operation on little-endian values of any size; the result has
/// `sizeout` bytes.
pub fn binary(
    op: Opcode,
    sizeout: usize,
    sizein1: usize,
    in1: &[u8],
    sizein2: usize,
    in2: &[u8],
) -> Result<Vec<u8>, EvalError> {
    if sizeout <= 8 && sizein1 <= 8 && sizein2 <= 8 {
        return Ok(out64(
            binary64(op, sizeout, sizein1, le64(in1), le64(in2))?,
            sizeout,
        ));
    }
    let (a, b) = (Big::from_le(in1), Big::from_le(in2));
    Ok(wide::binary(op, sizeout, sizein1, sizein2, &a, &b)?.to_le(sizeout))
}
