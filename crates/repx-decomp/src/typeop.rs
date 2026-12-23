// Ported from Ghidra 12.0.3's typeop.hh and typeop.cc (Apache-2.0); see
// third_party/ghidra/NOTICE.
//! What each p-code opcode is to the decompiler (Ghidra's `TypeOp`): its
//! flags, its operator name, and how it prints in raw listings. Data-type
//! behavior (`getInputLocal`, `propagateType`, casts) comes with type.cc.

use crate::funcdata::Funcdata;
use crate::ir::{of, OpId};
use repx_core::pcode::Opcode;

/// The op flags a TypeOp sets (`TypeOp::opflags`); `opSetOpcode` replaces
/// exactly these.
pub const OPFLAGS_MASK: u32 = of::UNARY
    | of::BINARY
    | of::SPECIAL
    | of::TERNARY
    | of::MARKER
    | of::BRANCH
    | of::CALL
    | of::RETURNS
    | of::NOCOLLAPSE
    | of::BOOLOUTPUT
    | of::COMMUTATIVE
    | of::CODEREF
    | of::HAS_CALLSPEC
    | of::RETURN_COPY;

/// Ghidra's `TypeOp` additional flags.
pub mod tf {
    pub const INHERITS_SIGN: u32 = 1;
    pub const INHERITS_SIGN_ZERO: u32 = 2;
    pub const SHIFT_OP: u32 = 4;
    pub const ARITHMETIC_OP: u32 = 8;
    pub const LOGICAL_OP: u32 = 0x10;
    pub const FLOATINGPOINT_OP: u32 = 0x20;
}

/// The flags each opcode gives its ops.
pub fn opflags(opc: Opcode) -> u32 {
    use Opcode::*;
    let sp_nc = of::SPECIAL | of::NOCOLLAPSE;
    match opc {
        Copy => of::UNARY | of::NOCOLLAPSE,
        Load | Store => sp_nc,
        Branch | CBranch => of::SPECIAL | of::BRANCH | of::CODEREF | of::NOCOLLAPSE,
        BranchInd => of::SPECIAL | of::BRANCH | of::NOCOLLAPSE,
        Call => of::SPECIAL | of::CALL | of::HAS_CALLSPEC | of::CODEREF | of::NOCOLLAPSE,
        CallInd => of::SPECIAL | of::CALL | of::HAS_CALLSPEC | of::NOCOLLAPSE,
        CallOther => of::SPECIAL | of::CALL | of::NOCOLLAPSE,
        Return => of::SPECIAL | of::RETURNS | of::NOCOLLAPSE | of::RETURN_COPY,
        IntEqual | IntNotEqual => of::BINARY | of::BOOLOUTPUT | of::COMMUTATIVE,
        IntSLess | IntSLessEqual | IntLess | IntLessEqual => of::BINARY | of::BOOLOUTPUT,
        IntZext | IntSext => of::UNARY,
        IntAdd => of::BINARY | of::COMMUTATIVE,
        IntSub => of::BINARY,
        IntCarry | IntSCarry => of::BINARY | of::COMMUTATIVE | of::BOOLOUTPUT,
        IntSBorrow => of::BINARY | of::BOOLOUTPUT,
        Int2Comp | IntNegate => of::UNARY,
        IntXor | IntAnd | IntOr => of::BINARY | of::COMMUTATIVE,
        IntLeft | IntRight | IntSRight => of::BINARY,
        IntMult => of::BINARY | of::COMMUTATIVE,
        IntDiv | IntSDiv | IntRem | IntSRem => of::BINARY,
        BoolNegate => of::UNARY | of::BOOLOUTPUT,
        BoolXor | BoolAnd | BoolOr => of::BINARY | of::COMMUTATIVE | of::BOOLOUTPUT,
        FloatEqual | FloatNotEqual => of::BINARY | of::BOOLOUTPUT | of::COMMUTATIVE,
        FloatLess | FloatLessEqual => of::BINARY | of::BOOLOUTPUT,
        FloatNan => of::UNARY | of::BOOLOUTPUT,
        FloatAdd | FloatMult => of::BINARY | of::COMMUTATIVE,
        FloatDiv | FloatSub => of::BINARY,
        FloatNeg | FloatAbs | FloatSqrt | FloatInt2Float | FloatFloat2Float | FloatTrunc
        | FloatCeil | FloatFloor | FloatRound => of::UNARY,
        MultiEqual | Indirect => of::SPECIAL | of::MARKER | of::NOCOLLAPSE,
        Piece | SubPiece => of::BINARY,
        Cast => of::UNARY | of::SPECIAL | of::NOCOLLAPSE,
        PtrAdd => of::TERNARY | of::NOCOLLAPSE,
        PtrSub => of::BINARY | of::NOCOLLAPSE,
        SegmentOp | CPoolRef => sp_nc,
        New => of::SPECIAL | of::CALL | of::NOCOLLAPSE,
        Insert | Extract => of::TERNARY,
        PopCount | LzCount => of::UNARY,
    }
}

/// Ghidra's `TypeOp::addlflags`.
pub fn addlflags(opc: Opcode) -> u32 {
    use tf::*;
    use Opcode::*;
    match opc {
        IntEqual | IntNotEqual | IntSLess | IntSLessEqual | IntLess | IntLessEqual => INHERITS_SIGN,
        IntAdd | IntSub | Int2Comp | IntMult | IntDiv | IntSDiv => ARITHMETIC_OP | INHERITS_SIGN,
        IntRem | IntSRem => ARITHMETIC_OP | INHERITS_SIGN | INHERITS_SIGN_ZERO,
        IntCarry | IntSCarry | IntSBorrow | PtrAdd | PtrSub => ARITHMETIC_OP,
        IntNegate | IntXor | IntAnd | IntOr => LOGICAL_OP | INHERITS_SIGN,
        IntLeft | IntRight | IntSRight => INHERITS_SIGN | INHERITS_SIGN_ZERO | SHIFT_OP,
        BoolNegate | BoolXor | BoolAnd | BoolOr => LOGICAL_OP,
        FloatEqual | FloatNotEqual | FloatLess | FloatLessEqual | FloatNan | FloatAdd
        | FloatDiv | FloatMult | FloatSub | FloatNeg | FloatAbs | FloatSqrt | FloatInt2Float
        | FloatFloat2Float | FloatTrunc | FloatCeil | FloatFloor | FloatRound => FLOATINGPOINT_OP,
        _ => 0,
    }
}

/// The name each TypeOp is constructed with.
pub fn name(opc: Opcode) -> &'static str {
    use Opcode::*;
    match opc {
        Copy => "copy",
        Load => "load",
        Store => "store",
        Branch | CBranch => "goto",
        BranchInd => "switch",
        Call => "call",
        CallInd => "callind",
        CallOther => "syscall",
        Return => "return",
        IntEqual | FloatEqual => "==",
        IntNotEqual | FloatNotEqual => "!=",
        IntSLess | IntLess | FloatLess => "<",
        IntSLessEqual | IntLessEqual | FloatLessEqual => "<=",
        IntZext => "ZEXT",
        IntSext => "SEXT",
        IntAdd | FloatAdd | PtrAdd => "+",
        IntSub | Int2Comp | FloatSub | FloatNeg => "-",
        IntCarry => "CARRY",
        IntSCarry => "SCARRY",
        IntSBorrow => "SBORROW",
        IntNegate => "~",
        IntXor => "^",
        IntAnd => "&",
        IntOr => "|",
        IntLeft => "<<",
        IntRight | IntSRight => ">>",
        IntMult | FloatMult => "*",
        IntDiv | IntSDiv | FloatDiv => "/",
        IntRem | IntSRem => "%",
        BoolNegate => "!",
        BoolXor => "^^",
        BoolAnd => "&&",
        BoolOr => "||",
        FloatNan => "NAN",
        FloatAbs => "ABS",
        FloatSqrt => "SQRT",
        FloatInt2Float => "INT2FLOAT",
        FloatFloat2Float => "FLOAT2FLOAT",
        FloatTrunc => "TRUNC",
        FloatCeil => "CEIL",
        FloatFloor => "FLOOR",
        FloatRound => "ROUND",
        MultiEqual => "?",
        Indirect => "[]",
        Piece => "CONCAT",
        SubPiece => "SUB",
        Cast => "(cast)",
        PtrSub => "->",
        SegmentOp => "segmentop",
        CPoolRef => "cpoolref",
        New => "new",
        Insert => "INSERT",
        Extract => "EXTRACT",
        PopCount => "POPCOUNT",
        LzCount => "LZCOUNT",
    }
}

/// How an op prints: Ghidra's TypeOp subclasses.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Shape {
    Binary,
    Unary,
    Func,
    Special,
}

fn shape(opc: Opcode) -> Shape {
    use Opcode::*;
    match opc {
        IntEqual | IntNotEqual | IntSLess | IntSLessEqual | IntLess | IntLessEqual | IntAdd
        | IntSub | IntXor | IntAnd | IntOr | IntLeft | IntRight | IntSRight | IntMult | IntDiv
        | IntSDiv | IntRem | IntSRem | BoolXor | BoolAnd | BoolOr | FloatEqual | FloatNotEqual
        | FloatLess | FloatLessEqual | FloatAdd | FloatDiv | FloatMult | FloatSub => Shape::Binary,
        Int2Comp | IntNegate | BoolNegate | FloatNeg => Shape::Unary,
        IntZext | IntSext | IntCarry | IntSCarry | IntSBorrow | FloatNan | FloatAbs | FloatSqrt
        | FloatInt2Float | FloatFloat2Float | FloatTrunc | FloatCeil | FloatFloor | FloatRound
        | Piece | SubPiece | Insert | Extract | PopCount | LzCount => Shape::Func,
        _ => Shape::Special,
    }
}

/// As `TypeOp::getOperatorName` and its overrides.
pub fn operator_name(fd: &Funcdata, op: OpId) -> String {
    use Opcode::*;
    let o = fd.op(op);
    let insz = |i: usize| o.get_in(i).map_or(0, |v| fd.vn(v).size);
    let outsz = || o.output.map_or(0, |v| fd.vn(v).size);
    let n = name(o.opcode);
    match o.opcode {
        IntZext | IntSext | SubPiece => format!("{n}{}{}", insz(0), outsz()),
        IntCarry | IntSCarry | IntSBorrow => format!("{n}{}", insz(0)),
        Piece => format!("{n}{}{}", insz(0), insz(1)),
        CallOther => {
            let idx = o.get_in(0).map_or(0, |v| fd.vn(v).loc.offset) as usize;
            if o.parent.is_some() {
                if let Some(nm) = fd.glb.userops.get(idx) {
                    return nm.clone();
                }
            }
            let mut s = format!("{n}[");
            if let Some(v) = o.get_in(0) {
                fd.print_vn(&mut s, Some(v));
            }
            s.push(']');
            s
        }
        _ => n.to_string(),
    }
}

/// As each TypeOp's `printRaw`.
pub fn print_raw(fd: &Funcdata, s: &mut String, op: OpId) {
    use Opcode::*;
    let o = fd.op(op);
    let inp = |i: usize| o.get_in(i);
    let space_of_const = |v: Option<u32>| -> String {
        v.map(|v| fd.glb.spaces.get(fd.vn(v).loc.offset as u16).name.clone())
            .unwrap_or_default()
    };
    if o.opcode == IntSRight {
        // TypeOpIntSright::printRaw.
        fd.print_vn(s, o.output);
        s.push_str(" = ");
        fd.print_vn(s, inp(0));
        s.push_str(" s>> ");
        fd.print_vn(s, inp(1));
        return;
    }
    match shape(o.opcode) {
        Shape::Binary => {
            fd.print_vn(s, o.output);
            s.push_str(" = ");
            fd.print_vn(s, inp(0));
            s.push(' ');
            s.push_str(&operator_name(fd, op));
            s.push(' ');
            fd.print_vn(s, inp(1));
            return;
        }
        Shape::Unary => {
            fd.print_vn(s, o.output);
            s.push_str(" = ");
            s.push_str(&operator_name(fd, op));
            s.push(' ');
            fd.print_vn(s, inp(0));
            return;
        }
        Shape::Func => {
            fd.print_vn(s, o.output);
            s.push_str(" = ");
            s.push_str(&operator_name(fd, op));
            s.push('(');
            fd.print_vn(s, inp(0));
            for i in 1..o.num_input() {
                s.push(',');
                fd.print_vn(s, inp(i));
            }
            s.push(')');
            return;
        }
        Shape::Special => {}
    }
    match o.opcode {
        Copy => {
            fd.print_vn(s, o.output);
            s.push_str(" = ");
            fd.print_vn(s, inp(0));
        }
        Load => {
            fd.print_vn(s, o.output);
            s.push_str(" = *(");
            s.push_str(&space_of_const(inp(0)));
            s.push(',');
            fd.print_vn(s, inp(1));
            s.push(')');
        }
        Store => {
            s.push_str("*(");
            s.push_str(&space_of_const(inp(0)));
            s.push(',');
            fd.print_vn(s, inp(1));
            s.push_str(") = ");
            fd.print_vn(s, inp(2));
        }
        Branch => {
            s.push_str("goto ");
            match o.parent {
                Some(p) if fd.bl(p).size_out() == 1 => {
                    fd.print_short_header(s, fd.bl(p).get_out(0));
                }
                _ => fd.print_vn(s, inp(0)),
            }
        }
        CBranch => {
            s.push_str("goto ");
            let mut false_out = None;
            match o.parent {
                Some(p) if fd.bl(p).size_out() == 2 => {
                    fd.print_short_header(s, fd.bl(p).get_true_out());
                    false_out = Some(fd.bl(p).get_false_out());
                }
                _ => fd.print_vn(s, inp(0)),
            }
            s.push_str(" if (");
            fd.print_vn(s, inp(1));
            if o.is_boolean_flip() {
                s.push_str(" == 0)");
            } else {
                s.push_str(" != 0)");
            }
            if let Some(f) = false_out {
                s.push_str(" else ");
                fd.print_short_header(s, f);
            }
        }
        BranchInd => {
            s.push_str("switch ");
            fd.print_vn(s, inp(0));
        }
        Call | CallInd => {
            if o.output.is_some() {
                fd.print_vn(s, o.output);
                s.push_str(" = ");
            }
            s.push_str(name(o.opcode));
            if o.opcode == Call {
                s.push(' ');
            }
            fd.print_vn(s, inp(0));
            if o.num_input() > 1 {
                s.push('(');
                fd.print_vn(s, inp(1));
                for i in 2..o.num_input() {
                    s.push(',');
                    fd.print_vn(s, inp(i));
                }
                s.push(')');
            }
        }
        CallOther => {
            if o.output.is_some() {
                fd.print_vn(s, o.output);
                s.push_str(" = ");
            }
            s.push_str(&operator_name(fd, op));
            if o.num_input() > 1 {
                s.push('(');
                fd.print_vn(s, inp(1));
                for i in 2..o.num_input() {
                    s.push(',');
                    fd.print_vn(s, inp(i));
                }
                s.push(')');
            }
        }
        Return => {
            s.push_str("return");
            if o.num_input() >= 1 {
                s.push('(');
                fd.print_vn(s, inp(0));
                s.push(')');
            }
            if o.num_input() > 1 {
                s.push(' ');
                fd.print_vn(s, inp(1));
                for i in 2..o.num_input() {
                    s.push(',');
                    fd.print_vn(s, inp(i));
                }
            }
        }
        MultiEqual => {
            fd.print_vn(s, o.output);
            s.push_str(" = ");
            fd.print_vn(s, inp(0));
            if o.num_input() == 1 {
                s.push_str(" ?");
            }
            for i in 1..o.num_input() {
                s.push_str(" ? ");
                fd.print_vn(s, inp(i));
            }
        }
        Indirect => {
            fd.print_vn(s, o.output);
            s.push_str(" = ");
            if o.is_indirect_creation() {
                s.push_str("[create] ");
            } else {
                fd.print_vn(s, inp(0));
                s.push_str(" [] ");
            }
            fd.print_vn(s, inp(1));
        }
        Cast => {
            fd.print_vn(s, o.output);
            s.push_str(" = (cast) ");
            fd.print_vn(s, inp(0));
        }
        PtrAdd => {
            fd.print_vn(s, o.output);
            s.push_str(" = ");
            fd.print_vn(s, inp(0));
            s.push_str(" + ");
            fd.print_vn(s, inp(1));
            s.push_str("(*");
            fd.print_vn(s, inp(2));
            s.push(')');
        }
        PtrSub => {
            fd.print_vn(s, o.output);
            s.push_str(" = ");
            fd.print_vn(s, inp(0));
            s.push_str(" -> ");
            fd.print_vn(s, inp(1));
        }
        SegmentOp => {
            if o.output.is_some() {
                fd.print_vn(s, o.output);
                s.push_str(" = ");
            }
            s.push_str("segmentop(");
            s.push_str(&space_of_const(inp(0)));
            s.push(',');
            fd.print_vn(s, inp(1));
            s.push(',');
            fd.print_vn(s, inp(2));
            s.push(')');
        }
        _ => {
            // CPOOLREF and NEW print as generic function calls.
            if o.output.is_some() {
                fd.print_vn(s, o.output);
                s.push_str(" = ");
            }
            s.push_str(name(o.opcode));
            s.push('(');
            for i in 0..o.num_input() {
                if i > 0 {
                    s.push(',');
                }
                fd.print_vn(s, inp(i));
            }
            s.push(')');
        }
    }
}
