// Ported from Ghidra 12.0.3's ruleaction.hh and ruleaction.cc, with
// opcodes.cc's get_booleanflip and the Funcdata and Varnode helpers rules
// call (replaceLessequal, copySymbol, copySymbolIfValid,
// collapseConstantSymbol) (Apache-2.0); see third_party/ghidra/NOTICE.
//! Rules: small rewrites of the data flow, each registered for the opcodes
//! it looks at and applied by an action pool to every op.
//!
//! The rules of Ghidra's pools are listed in `coreaction::universal_action`
//! by name and group; each is ported here as it is reached. A rule not yet
//! ported is recorded with [`RuleKind::NotPorted`], never applies, and is
//! listed by `Rule::ported`, so what is missing is plain.

use crate::address::*;
use crate::database::SymKind;
use crate::funcdata::{Funcdata, Result};
use crate::ir::*;
use repx_core::pcode::Opcode;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RuleKind {
    NotPorted,
    EarlyRemoval,
    Piece2Zext,
    Piece2Sext,
    Bxor2NotEqual,
    OrMask,
    AndMask,
    OrConsume,
    OrCollapse,
    AndOrLump,
    NegateIdentity,
    ShiftBitops,
    RightShiftAnd,
    IntLessEqual,
    TermOrder,
    TrivialArith,
    TrivialBool,
    ZextEliminate,
    SlessToLess,
    TrivialShift,
    SignShift,
    TestSign,
    IdentityEl,
    Shift2Mult,
    ShiftPiece,
    CollapseConstants,
    PropagateCopy,
    TwoComp2Mult,
    CarryElim,
    Sub2Add,
    XorCollapse,
    BoolNegate,
    Less2Zero,
    LessEqual2Zero,
    SLess2Zero,
    Equal2Zero,
}

pub struct Rule {
    pub name: &'static str,
    group: &'static str,
    pub kind: RuleKind,
    ops: Vec<Opcode>,
}

/// Every opcode (`Rule::getOpList`'s default).
fn all_ops() -> Vec<Opcode> {
    (0..=255u8).filter_map(Opcode::from_number).collect()
}

/// The ported rule called `name` and the opcodes it is registered for.
fn lookup(name: &str) -> Option<(RuleKind, Vec<Opcode>)> {
    use Opcode::*;
    use RuleKind as K;
    Some(match name {
        "earlyremoval" => (K::EarlyRemoval, all_ops()),
        "piece2zext" => (K::Piece2Zext, vec![Piece]),
        "piece2sext" => (K::Piece2Sext, vec![Piece]),
        "bxor2notequal" => (K::Bxor2NotEqual, vec![BoolXor]),
        "ormask" => (K::OrMask, vec![IntOr]),
        "andmask" => (K::AndMask, vec![IntAnd]),
        "orconsume" => (K::OrConsume, vec![IntOr, IntXor]),
        "orcollapse" => (K::OrCollapse, vec![IntOr]),
        "andorlump" => (K::AndOrLump, vec![IntAnd, IntOr, IntXor]),
        "negateidentity" => (K::NegateIdentity, vec![IntNegate]),
        "shiftbitops" => (K::ShiftBitops, vec![IntLeft, IntRight, SubPiece, IntMult]),
        "rightshiftand" => (K::RightShiftAnd, vec![IntRight, IntSRight]),
        "intlessequal" => (K::IntLessEqual, vec![IntLessEqual, IntSLessEqual]),
        "termorder" => (
            K::TermOrder,
            vec![
                IntEqual,
                IntNotEqual,
                IntAdd,
                IntCarry,
                IntSCarry,
                IntXor,
                IntAnd,
                IntOr,
                IntMult,
                BoolXor,
                BoolAnd,
                BoolOr,
                FloatEqual,
                FloatNotEqual,
                FloatAdd,
                FloatMult,
            ],
        ),
        "trivialarith" => (
            K::TrivialArith,
            vec![
                IntNotEqual,
                IntSLess,
                IntLess,
                BoolXor,
                BoolAnd,
                BoolOr,
                IntEqual,
                IntSLessEqual,
                IntLessEqual,
                IntXor,
                IntAnd,
                IntOr,
                FloatEqual,
                FloatNotEqual,
                FloatLess,
                FloatLessEqual,
            ],
        ),
        "trivialbool" => (K::TrivialBool, vec![BoolAnd, BoolOr, BoolXor]),
        "zexteliminate" => (
            K::ZextEliminate,
            vec![IntEqual, IntNotEqual, IntLess, IntLessEqual],
        ),
        "slesstoless" => (K::SlessToLess, vec![IntSLess, IntSLessEqual]),
        "trivialshift" => (K::TrivialShift, vec![IntLeft, IntRight, IntSRight]),
        "signshift" => (K::SignShift, vec![IntRight]),
        "testsign" => (K::TestSign, vec![IntSRight]),
        "identityel" => (
            K::IdentityEl,
            vec![IntAdd, IntXor, IntOr, BoolXor, BoolOr, IntMult],
        ),
        "shift2mult" => (K::Shift2Mult, vec![IntLeft]),
        "shiftpiece" => (K::ShiftPiece, vec![IntOr, IntXor, IntAdd]),
        "collapseconstants" => (K::CollapseConstants, all_ops()),
        "propagatecopy" => (K::PropagateCopy, all_ops()),
        "2comp2mult" => (K::TwoComp2Mult, vec![Int2Comp]),
        "carryelim" => (K::CarryElim, vec![IntCarry]),
        "sub2add" => (K::Sub2Add, vec![IntSub]),
        "xorcollapse" => (K::XorCollapse, vec![IntEqual, IntNotEqual]),
        "boolnegate" => (K::BoolNegate, vec![BoolNegate]),
        "less2zero" => (K::Less2Zero, vec![IntLess]),
        "lessequal2zero" => (K::LessEqual2Zero, vec![IntLessEqual]),
        "sless2zero" => (K::SLess2Zero, vec![IntSLess]),
        "equal2zero" => (K::Equal2Zero, vec![IntEqual, IntNotEqual]),
        _ => return None,
    })
}

impl Rule {
    pub fn new(name: &'static str, group: &'static str) -> Rule {
        let (kind, ops) = lookup(name).unwrap_or((RuleKind::NotPorted, Vec::new()));
        Rule {
            name,
            group,
            kind,
            ops,
        }
    }
    pub fn group(&self) -> &str {
        self.group
    }
    pub fn ops(&self) -> &[Opcode] {
        &self.ops
    }
    pub fn ported(&self) -> bool {
        self.kind != RuleKind::NotPorted
    }
    pub fn reset(&mut self, _fd: &mut Funcdata) {}
    pub fn apply_op(&mut self, op: OpId, fd: &mut Funcdata) -> Result<i32> {
        use RuleKind as K;
        match self.kind {
            K::NotPorted => Ok(0),
            K::EarlyRemoval => early_removal(fd, op),
            K::Piece2Zext => piece2zext(fd, op),
            K::Piece2Sext => piece2sext(fd, op),
            K::Bxor2NotEqual => {
                fd.op_set_opcode(op, Opcode::IntNotEqual);
                Ok(1)
            }
            K::OrMask => or_mask(fd, op),
            K::AndMask => and_mask(fd, op),
            K::OrConsume => or_consume(fd, op),
            K::OrCollapse => or_collapse(fd, op),
            K::AndOrLump => and_or_lump(fd, op),
            K::NegateIdentity => negate_identity(fd, op),
            K::ShiftBitops => shift_bitops(fd, op),
            K::RightShiftAnd => right_shift_and(fd, op),
            K::IntLessEqual => Ok(fd.replace_lessequal(op) as i32),
            K::TermOrder => term_order(fd, op),
            K::TrivialArith => trivial_arith(fd, op),
            K::TrivialBool => trivial_bool(fd, op),
            K::ZextEliminate => zext_eliminate(fd, op),
            K::SlessToLess => sless_to_less(fd, op),
            K::TrivialShift => trivial_shift(fd, op),
            K::SignShift => sign_shift(fd, op),
            K::TestSign => test_sign(fd, op),
            K::IdentityEl => identity_el(fd, op),
            K::Shift2Mult => shift2mult(fd, op),
            K::ShiftPiece => shift_piece(fd, op),
            K::CollapseConstants => collapse_constants(fd, op),
            K::PropagateCopy => propagate_copy(fd, op),
            K::TwoComp2Mult => two_comp2mult(fd, op),
            K::CarryElim => carry_elim(fd, op),
            K::Sub2Add => sub2add(fd, op),
            K::XorCollapse => xor_collapse(fd, op),
            K::BoolNegate => bool_negate(fd, op),
            K::Less2Zero => less2zero(fd, op),
            K::LessEqual2Zero => lessequal2zero(fd, op),
            K::SLess2Zero => sless2zero(fd, op),
            K::Equal2Zero => equal2zero(fd, op),
        }
    }
}

/// As `get_booleanflip`: the opcode computing the negation, and whether
/// the inputs swap.
pub fn get_booleanflip(opc: Opcode) -> Option<(Opcode, bool)> {
    use Opcode::*;
    Some(match opc {
        IntEqual => (IntNotEqual, false),
        IntNotEqual => (IntEqual, false),
        IntSLess => (IntSLessEqual, true),
        IntSLessEqual => (IntSLess, true),
        IntLess => (IntLessEqual, true),
        IntLessEqual => (IntLess, true),
        BoolNegate => (Copy, false),
        FloatEqual => (FloatNotEqual, false),
        FloatNotEqual => (FloatEqual, false),
        FloatLess => (FloatLessEqual, true),
        FloatLessEqual => (FloatLess, true),
        _ => return None,
    })
}

impl Funcdata {
    /// As `Varnode::copySymbol`.
    pub fn copy_symbol(&mut self, this: VarnodeId, vn: VarnodeId) {
        let (ty, me, fl) = {
            let v = self.vn(vn);
            (v.ty, v.mapentry, v.flags)
        };
        let t = self.vn_mut(this);
        t.ty = ty;
        t.mapentry = me;
        t.flags &= !(vf::TYPELOCK | vf::NAMELOCK);
        t.flags |= (vf::TYPELOCK | vf::NAMELOCK) & fl;
        self.high_type_dirty(this);
        if me.is_some() {
            self.high_set_symbol(this);
        }
    }

    /// As `Varnode::copySymbolIfValid`: copy an equate's markup when the
    /// new constant is close to its value.
    pub fn copy_symbol_if_valid(&mut self, this: VarnodeId, vn: VarnodeId) {
        let Some(e) = self.vn(vn).mapentry else {
            return;
        };
        let value = {
            let db = self.glb.symboltab.borrow();
            let sym = db.entry(e).symbol;
            match db.sym(sym).kind {
                SymKind::Equate { value } => value,
                _ => return,
            }
        };
        let (off, size) = (self.off(this), self.size(this));
        if is_value_close(value, off, size) {
            self.copy_symbol(this, vn);
        }
    }

    /// As `Funcdata::replaceLessequal`.
    pub fn replace_lessequal(&mut self, op: OpId) -> bool {
        let (vn, diff, i) = if self.is_const(self.inp(op, 0)) {
            (self.inp(op, 0), -1i64, 0)
        } else if self.is_const(self.inp(op, 1)) {
            (self.inp(op, 1), 1i64, 1)
        } else {
            return false;
        };
        let val = sign_extend_bit(self.off(vn) as i64, 8 * self.size(vn) - 1);
        if self.code(op) == Opcode::IntSLessEqual {
            if val < 0 && val.wrapping_add(diff) > 0 {
                return false;
            }
            if val > 0 && val.wrapping_add(diff) < 0 {
                return false;
            }
            self.op_set_opcode(op, Opcode::IntSLess);
        } else {
            if diff == -1 && val == 0 {
                return false;
            }
            if diff == 1 && val == -1 {
                return false;
            }
            self.op_set_opcode(op, Opcode::IntLess);
        }
        let res = (val.wrapping_add(diff) as u64) & calc_mask(self.size(vn));
        let newvn = self.new_constant(self.size(vn), res);
        self.copy_symbol(newvn, vn);
        self.op_set_input(op, newvn, i);
        true
    }

    /// As `PcodeOp::collapseConstantSymbol`.
    fn collapse_constant_symbol(&mut self, op: OpId, new_const: VarnodeId) {
        let copy_vn = match self.code(op) {
            Opcode::SubPiece => {
                if self.off(self.inp(op, 1)) != 0 {
                    return;
                }
                self.inp(op, 0)
            }
            Opcode::Copy
            | Opcode::IntZext
            | Opcode::IntNegate
            | Opcode::Int2Comp
            | Opcode::IntLeft
            | Opcode::IntRight
            | Opcode::IntSRight => self.inp(op, 0),
            Opcode::IntAdd | Opcode::IntMult | Opcode::IntAnd | Opcode::IntOr | Opcode::IntXor => {
                let c = self.inp(op, 0);
                if self.vn(c).mapentry.is_none() {
                    self.inp(op, 1)
                } else {
                    c
                }
            }
            _ => return,
        };
        if self.vn(copy_vn).mapentry.is_none() {
            return;
        }
        self.copy_symbol_if_valid(new_const, copy_vn);
    }
}

/// As `EquateSymbol::isValueClose`.
fn is_value_close(value: u64, op2: u64, size: i32) -> bool {
    if value == op2 {
        return true;
    }
    let mask = calc_mask(size);
    let mv = value & mask;
    if mv != value && value != sign_extend(mv, size, 8) {
        return false;
    }
    mv == op2 & mask
        || mv == !op2 & mask
        || mv == op2.wrapping_neg() & mask
        || mv == op2.wrapping_add(1) & mask
        || mv == op2.wrapping_sub(1) & mask
}

fn early_removal(fd: &mut Funcdata, op: OpId) -> Result<i32> {
    let o = fd.op(op);
    if o.is_call() || o.is_indirect_source() {
        return Ok(0);
    }
    let Some(vn) = o.output else { return Ok(0) };
    let v = fd.vn(vn);
    if !v.has_no_descend() || v.is_auto_live() {
        return Ok(0);
    }
    let spc = v.loc.space;
    if fd.space(spc).does_deadcode() && !fd.heritage.dead_removal_allowed_seen(spc) {
        return Ok(0);
    }
    fd.op_destroy(op);
    Ok(1)
}

fn piece2zext(fd: &mut Funcdata, op: OpId) -> Result<i32> {
    let c = fd.inp(op, 0);
    if !fd.is_const(c) || fd.off(c) != 0 {
        return Ok(0);
    }
    fd.op_remove_input(op, 0);
    fd.op_set_opcode(op, Opcode::IntZext);
    Ok(1)
}

fn piece2sext(fd: &mut Funcdata, op: OpId) -> Result<i32> {
    let Some(shiftop) = fd.def(fd.inp(op, 0)) else {
        return Ok(0);
    };
    if fd.code(shiftop) != Opcode::IntSRight || !fd.is_const(fd.inp(shiftop, 1)) {
        return Ok(0);
    }
    let n = fd.off(fd.inp(shiftop, 1)) as i32;
    let x = fd.inp(shiftop, 0);
    if x != fd.inp(op, 1) || n != 8 * fd.size(x) - 1 {
        return Ok(0);
    }
    fd.op_remove_input(op, 0);
    fd.op_set_opcode(op, Opcode::IntSext);
    Ok(1)
}

fn or_mask(fd: &mut Funcdata, op: OpId) -> Result<i32> {
    let size = fd.size(fd.outp(op));
    if size > 8 {
        return Ok(0);
    }
    let c = fd.inp(op, 1);
    if !fd.is_const(c) {
        return Ok(0);
    }
    let mask = calc_mask(size);
    if fd.off(c) & mask != mask {
        return Ok(0);
    }
    fd.op_set_opcode(op, Opcode::Copy);
    fd.op_set_input(op, c, 0);
    fd.op_remove_input(op, 1);
    Ok(1)
}

fn and_mask(fd: &mut Funcdata, op: OpId) -> Result<i32> {
    let size = fd.size(fd.outp(op));
    if size > 8 {
        return Ok(0);
    }
    let mask1 = fd.nzm(fd.inp(op, 0));
    let andmask = if mask1 == 0 {
        0
    } else {
        mask1 & fd.nzm(fd.inp(op, 1))
    };
    let vn = if andmask == 0 || andmask & fd.vn(fd.outp(op)).consumed == 0 {
        fd.new_constant(size, 0)
    } else if andmask == mask1 {
        if !fd.is_const(fd.inp(op, 1)) {
            return Ok(0);
        }
        fd.inp(op, 0)
    } else {
        return Ok(0);
    };
    if !fd.vn(vn).is_heritage_known() {
        return Ok(0);
    }
    fd.op_set_opcode(op, Opcode::Copy);
    fd.op_remove_input(op, 1);
    fd.op_set_input(op, vn, 0);
    Ok(1)
}

fn or_consume(fd: &mut Funcdata, op: OpId) -> Result<i32> {
    let outvn = fd.outp(op);
    if fd.size(outvn) > 8 {
        return Ok(0);
    }
    let consume = fd.vn(outvn).consumed;
    if consume & fd.nzm(fd.inp(op, 0)) == 0 {
        fd.op_remove_input(op, 0);
        fd.op_set_opcode(op, Opcode::Copy);
        return Ok(1);
    } else if consume & fd.nzm(fd.inp(op, 1)) == 0 {
        fd.op_remove_input(op, 1);
        fd.op_set_opcode(op, Opcode::Copy);
        return Ok(1);
    }
    Ok(0)
}

fn or_collapse(fd: &mut Funcdata, op: OpId) -> Result<i32> {
    let size = fd.size(fd.outp(op));
    let vn = fd.inp(op, 1);
    if !fd.is_const(vn) || size > 8 {
        return Ok(0);
    }
    let mask = fd.nzm(fd.inp(op, 0));
    let val = fd.off(vn);
    if mask | val != val {
        return Ok(0);
    }
    fd.op_set_opcode(op, Opcode::Copy);
    fd.op_remove_input(op, 0);
    Ok(1)
}

fn and_or_lump(fd: &mut Funcdata, op: OpId) -> Result<i32> {
    let opc = fd.code(op);
    if !fd.is_const(fd.inp(op, 1)) {
        return Ok(0);
    }
    let Some(op2) = fd.def(fd.inp(op, 0)) else {
        return Ok(0);
    };
    if fd.code(op2) != opc || !fd.is_const(fd.inp(op2, 1)) {
        return Ok(0);
    }
    let basevn = fd.inp(op2, 0);
    if fd.vn(basevn).is_free() {
        return Ok(0);
    }
    let mut val = fd.off(fd.inp(op, 1));
    let val2 = fd.off(fd.inp(op2, 1));
    match opc {
        Opcode::IntAnd => val &= val2,
        Opcode::IntOr => val |= val2,
        Opcode::IntXor => val ^= val2,
        _ => {}
    }
    fd.op_set_input(op, basevn, 0);
    let c = fd.new_constant(fd.size(basevn), val);
    fd.op_set_input(op, c, 1);
    Ok(1)
}

fn negate_identity(fd: &mut Funcdata, op: OpId) -> Result<i32> {
    let vn = fd.inp(op, 0);
    let out = fd.outp(op);
    for logic in fd.vn(out).descend.clone() {
        let opc = fd.code(logic);
        if !matches!(opc, Opcode::IntAnd | Opcode::IntOr | Opcode::IntXor) {
            continue;
        }
        let slot = fd.op(logic).slot(out).unwrap();
        if fd.inp(logic, 1 - slot) != vn {
            continue;
        }
        let value = if opc != Opcode::IntAnd {
            calc_mask(fd.size(vn))
        } else {
            0
        };
        let c = fd.new_constant(fd.size(vn), value);
        fd.op_set_input(logic, c, 0);
        fd.op_remove_input(logic, 1);
        fd.op_set_opcode(logic, Opcode::Copy);
        return Ok(1);
    }
    Ok(0)
}

fn shift_bitops(fd: &mut Funcdata, op: OpId) -> Result<i32> {
    let constvn = fd.inp(op, 1);
    if !fd.is_const(constvn) {
        return Ok(0);
    }
    let vn = fd.inp(op, 0);
    let Some(bitop) = fd.def(vn) else {
        return Ok(0);
    };
    if fd.size(vn) > 8 {
        return Ok(0);
    }
    let (sa, leftshift) = match fd.code(op) {
        Opcode::IntLeft => (fd.off(constvn) as i32, true),
        Opcode::IntRight => (fd.off(constvn) as i32, false),
        Opcode::SubPiece => ((fd.off(constvn) as i32).wrapping_mul(8), false),
        Opcode::IntMult => {
            let sa = leastsigbit_set(fd.off(constvn));
            if sa == -1 {
                return Ok(0);
            }
            (sa, true)
        }
        _ => return Ok(0),
    };
    match fd.code(bitop) {
        Opcode::IntAnd | Opcode::IntOr | Opcode::IntXor => {}
        Opcode::IntMult | Opcode::IntAdd => {
            if !leftshift {
                return Ok(0);
            }
        }
        _ => return Ok(0),
    }
    let mask = calc_mask(fd.size(fd.outp(op)));
    let n = fd.op(bitop).num_input();
    let mut i = 0;
    while i < n {
        let mut nzm = fd.nzm(fd.inp(bitop, i));
        nzm = if leftshift {
            pcode_left(nzm, sa as i64)
        } else {
            pcode_right(nzm, sa as i64)
        };
        if nzm & mask == 0 {
            break;
        }
        i += 1;
    }
    if i == n {
        return Ok(0);
    }
    match fd.code(bitop) {
        Opcode::IntMult | Opcode::IntAnd => {
            let c = fd.new_constant(fd.size(vn), 0);
            fd.op_set_input(op, c, 0);
        }
        Opcode::IntAdd | Opcode::IntXor | Opcode::IntOr => {
            let other = fd.inp(bitop, 1 - i);
            if !fd.vn(other).is_heritage_known() {
                return Ok(0);
            }
            fd.op_set_input(op, other, 0);
        }
        _ => {}
    }
    Ok(1)
}

fn right_shift_and(fd: &mut Funcdata, op: OpId) -> Result<i32> {
    let cvn = fd.inp(op, 1);
    if !fd.is_const(cvn) {
        return Ok(0);
    }
    let Some(andop) = fd.def(fd.inp(op, 0)) else {
        return Ok(0);
    };
    if fd.code(andop) != Opcode::IntAnd {
        return Ok(0);
    }
    let maskvn = fd.inp(andop, 1);
    if !fd.is_const(maskvn) {
        return Ok(0);
    }
    let sa = fd.off(cvn) as i32;
    let mask = fd.off(maskvn).wrapping_shr(sa as u32);
    let root = fd.inp(andop, 0);
    let full = calc_mask(fd.size(root)).wrapping_shr(sa as u32);
    if full != mask || fd.vn(root).is_free() {
        return Ok(0);
    }
    fd.op_set_input(op, root, 0);
    Ok(1)
}

fn term_order(fd: &mut Funcdata, op: OpId) -> Result<i32> {
    let (v1, v2) = (fd.inp(op, 0), fd.inp(op, 1));
    if fd.is_const(v1) && !fd.is_const(v2) {
        fd.op_swap_input(op, 0, 1);
        return Ok(1);
    }
    Ok(0)
}

fn trivial_arith(fd: &mut Funcdata, op: OpId) -> Result<i32> {
    use Opcode::*;
    if fd.op(op).num_input() != 2 {
        return Ok(0);
    }
    let (in0, in1) = (fd.inp(op, 0), fd.inp(op, 1));
    if in0 != in1 {
        let (Some(d0), Some(d1)) = (fd.def(in0), fd.def(in1)) else {
            return Ok(0);
        };
        if !fd.is_cse_match(d0, d1) {
            return Ok(0);
        }
    }
    let vn = match fd.code(op) {
        IntNotEqual | IntSLess | IntLess | BoolXor | FloatNotEqual | FloatLess => {
            Some(fd.new_constant(1, 0))
        }
        IntEqual | IntSLessEqual | IntLessEqual | FloatEqual | FloatLessEqual => {
            Some(fd.new_constant(1, 1))
        }
        IntXor => Some(fd.new_constant(fd.size(fd.outp(op)), 0)),
        BoolAnd | BoolOr | IntAnd | IntOr => None,
        _ => return Ok(0),
    };
    fd.op_remove_input(op, 1);
    fd.op_set_opcode(op, Copy);
    if let Some(v) = vn {
        fd.op_set_input(op, v, 0);
    }
    Ok(1)
}

fn trivial_bool(fd: &mut Funcdata, op: OpId) -> Result<i32> {
    let c = fd.inp(op, 1);
    if !fd.is_const(c) {
        return Ok(0);
    }
    let val = fd.off(c);
    let (vn, opc) = match fd.code(op) {
        Opcode::BoolXor => (
            fd.inp(op, 0),
            if val == 1 {
                Opcode::BoolNegate
            } else {
                Opcode::Copy
            },
        ),
        Opcode::BoolAnd => (
            if val == 1 {
                fd.inp(op, 0)
            } else {
                fd.new_constant(1, 0)
            },
            Opcode::Copy,
        ),
        Opcode::BoolOr => (
            if val == 1 {
                fd.new_constant(1, 1)
            } else {
                fd.inp(op, 0)
            },
            Opcode::Copy,
        ),
        _ => return Ok(0),
    };
    fd.op_remove_input(op, 1);
    fd.op_set_opcode(op, opc);
    fd.op_set_input(op, vn, 0);
    Ok(1)
}

fn zext_eliminate(fd: &mut Funcdata, op: OpId) -> Result<i32> {
    let (mut vn1, mut vn2) = (fd.inp(op, 0), fd.inp(op, 1));
    let (mut zextslot, mut otherslot) = (0, 1);
    if fd.def_code(vn2, Opcode::IntZext).is_some() {
        std::mem::swap(&mut vn1, &mut vn2);
        zextslot = 1;
        otherslot = 0;
    } else if fd.def_code(vn1, Opcode::IntZext).is_none() {
        return Ok(0);
    }
    if !fd.is_const(vn2) {
        return Ok(0);
    }
    let zext = fd.def(vn1).unwrap();
    let small = fd.inp(zext, 0);
    if !fd.vn(small).is_heritage_known() {
        return Ok(0);
    }
    if fd.vn(vn1).lone_descend() != Some(op) {
        return Ok(0);
    }
    let smallsize = fd.size(small);
    let val = fd.off(vn2);
    if val.wrapping_shr((8 * smallsize) as u32) == 0 {
        let newvn = fd.new_constant(smallsize, val);
        fd.copy_symbol_if_valid(newvn, vn2);
        fd.op_set_input(op, small, zextslot);
        fd.op_set_input(op, newvn, otherslot);
        return Ok(1);
    }
    Ok(0)
}

fn sless_to_less(fd: &mut Funcdata, op: OpId) -> Result<i32> {
    let vn = fd.inp(op, 0);
    let sz = fd.size(vn);
    if signbit_negative(fd.nzm(vn), sz) || signbit_negative(fd.nzm(fd.inp(op, 1)), sz) {
        return Ok(0);
    }
    if fd.code(op) == Opcode::IntSLess {
        fd.op_set_opcode(op, Opcode::IntLess);
    } else {
        fd.op_set_opcode(op, Opcode::IntLessEqual);
    }
    Ok(1)
}

fn trivial_shift(fd: &mut Funcdata, op: OpId) -> Result<i32> {
    let c = fd.inp(op, 1);
    if !fd.is_const(c) {
        return Ok(0);
    }
    let val = fd.off(c);
    if val != 0 {
        if val < 8 * fd.size(fd.inp(op, 0)) as u64 {
            return Ok(0);
        }
        if fd.code(op) == Opcode::IntSRight {
            return Ok(0);
        }
        let r = fd.new_constant(fd.size(fd.inp(op, 0)), 0);
        fd.op_set_input(op, r, 0);
    }
    fd.op_remove_input(op, 1);
    fd.op_set_opcode(op, Opcode::Copy);
    Ok(1)
}

fn sign_shift(fd: &mut Funcdata, op: OpId) -> Result<i32> {
    let cvn = fd.inp(op, 1);
    if !fd.is_const(cvn) {
        return Ok(0);
    }
    let invn = fd.inp(op, 0);
    if fd.off(cvn) != (8 * fd.size(invn) - 1) as u64 || fd.vn(invn).is_free() {
        return Ok(0);
    }
    let out = fd.outp(op);
    let mut doit = false;
    for &a in &fd.vn(out).descend {
        match fd.code(a) {
            Opcode::IntEqual | Opcode::IntNotEqual => {
                if fd.is_const(fd.inp(a, 1)) {
                    doit = true;
                }
            }
            Opcode::IntAdd | Opcode::IntMult => doit = true,
            _ => {}
        }
        if doit {
            break;
        }
    }
    if !doit {
        return Ok(0);
    }
    let pc = fd.op(op).addr();
    let shiftop = fd.new_op(2, pc);
    fd.op_set_opcode(shiftop, Opcode::IntSRight);
    let uniq = fd.new_unique_out(fd.size(invn), shiftop);
    fd.op_set_input(op, uniq, 0);
    let c = fd.new_constant(fd.size(invn), calc_mask(fd.size(invn)));
    fd.op_set_input(op, c, 1);
    fd.op_set_opcode(op, Opcode::IntMult);
    fd.op_set_input(shiftop, invn, 0);
    fd.op_set_input(shiftop, cvn, 1);
    fd.op_insert_before(shiftop, op);
    Ok(1)
}

fn test_sign(fd: &mut Funcdata, op: OpId) -> Result<i32> {
    let cvn = fd.inp(op, 1);
    if !fd.is_const(cvn) {
        return Ok(0);
    }
    let invn = fd.inp(op, 0);
    if fd.off(cvn) != (8 * fd.size(invn) - 1) as u64 {
        return Ok(0);
    }
    let out = fd.outp(op);
    if fd.vn(invn).is_free() {
        return Ok(0);
    }
    let compare_ops: Vec<OpId> = fd
        .vn(out)
        .descend
        .iter()
        .copied()
        .filter(|&o| {
            matches!(fd.code(o), Opcode::IntEqual | Opcode::IntNotEqual)
                && fd.is_const(fd.inp(o, 1))
        })
        .collect();
    let mut result = 0;
    for cop in compare_ops {
        let comp = fd.inp(cop, 0);
        let off = fd.off(fd.inp(cop, 1));
        let mut sgn = if off == 0 {
            1
        } else if off == calc_mask(fd.size(comp)) {
            -1
        } else {
            continue;
        };
        if fd.code(cop) == Opcode::IntNotEqual {
            sgn = -sgn;
        }
        let zero = fd.new_constant(fd.size(invn), 0);
        if sgn == 1 {
            fd.op_set_input(cop, invn, 1);
            fd.op_set_input(cop, zero, 0);
            fd.op_set_opcode(cop, Opcode::IntSLessEqual);
        } else {
            fd.op_set_input(cop, invn, 0);
            fd.op_set_input(cop, zero, 1);
            fd.op_set_opcode(cop, Opcode::IntSLess);
        }
        result = 1;
    }
    Ok(result)
}

fn identity_el(fd: &mut Funcdata, op: OpId) -> Result<i32> {
    let c = fd.inp(op, 1);
    if !fd.is_const(c) {
        return Ok(0);
    }
    let val = fd.off(c);
    let mult = fd.code(op) == Opcode::IntMult;
    if val == 0 && !mult {
        fd.op_set_opcode(op, Opcode::Copy);
        fd.op_remove_input(op, 1);
        return Ok(1);
    }
    if !mult {
        return Ok(0);
    }
    if val == 1 {
        fd.op_set_opcode(op, Opcode::Copy);
        fd.op_remove_input(op, 1);
        return Ok(1);
    }
    if val == 0 {
        fd.op_set_opcode(op, Opcode::Copy);
        fd.op_remove_input(op, 0);
        return Ok(1);
    }
    Ok(0)
}

fn shift2mult(fd: &mut Funcdata, op: OpId) -> Result<i32> {
    let vn = fd.outp(op);
    let cvn = fd.inp(op, 1);
    if !fd.is_const(cvn) {
        return Ok(0);
    }
    let val = fd.off(cvn) as i32;
    if val >= 32 {
        return Ok(0);
    }
    let mut arith = fd.vn(fd.inp(op, 0)).def;
    let desc = fd.vn(vn).descend.clone();
    let mut k = 0;
    let mut flag = false;
    loop {
        if let Some(a) = arith {
            if matches!(
                fd.code(a),
                Opcode::IntAdd | Opcode::IntSub | Opcode::IntMult
            ) {
                flag = true;
                break;
            }
        }
        if k == desc.len() {
            break;
        }
        arith = Some(desc[k]);
        k += 1;
    }
    if !flag {
        return Ok(0);
    }
    let c = fd.new_constant(fd.size(vn), 1u64.wrapping_shl(val as u32));
    fd.op_set_input(op, c, 1);
    fd.op_set_opcode(op, Opcode::IntMult);
    Ok(1)
}

fn shift_piece(fd: &mut Funcdata, op: OpId) -> Result<i32> {
    let (Some(mut shiftop), Some(mut zextloop)) = (fd.def(fd.inp(op, 0)), fd.def(fd.inp(op, 1)))
    else {
        return Ok(0);
    };
    if fd.code(shiftop) != Opcode::IntLeft {
        if fd.code(zextloop) != Opcode::IntLeft {
            return Ok(0);
        }
        std::mem::swap(&mut shiftop, &mut zextloop);
    }
    if !fd.is_const(fd.inp(shiftop, 1)) {
        return Ok(0);
    }
    let Some(zexthiop) = fd.def(fd.inp(shiftop, 0)) else {
        return Ok(0);
    };
    if !matches!(fd.code(zexthiop), Opcode::IntZext | Opcode::IntSext) {
        return Ok(0);
    }
    let vn1 = fd.inp(zexthiop, 0);
    if fd.is_const(vn1) {
        if fd.size(vn1) < 8 {
            return Ok(0);
        }
    } else if fd.vn(vn1).is_free() {
        return Ok(0);
    }
    let sa = fd.off(fd.inp(shiftop, 1)) as i32;
    let concatsize = sa + 8 * fd.size(vn1);
    let outsize = fd.size(fd.outp(op));
    if outsize * 8 < concatsize {
        return Ok(0);
    }
    if fd.code(zextloop) != Opcode::IntZext {
        let Some(rshift) = fd.def(vn1) else {
            return Ok(0);
        };
        if fd.code(rshift) != Opcode::IntSRight || !fd.is_const(fd.inp(rshift, 1)) {
            return Ok(0);
        }
        let vn2 = fd.inp(rshift, 0);
        let Some(subop) = fd.def(vn2) else {
            return Ok(0);
        };
        if fd.code(subop) != Opcode::SubPiece || fd.off(fd.inp(subop, 1)) != 0 {
            return Ok(0);
        }
        let big = fd.outp(zextloop);
        if fd.inp(subop, 0) != big {
            return Ok(0);
        }
        let rsa = fd.off(fd.inp(rshift, 1)) as i32;
        if rsa != fd.size(vn2) * 8 - 1 {
            return Ok(0);
        }
        if fd.nzm(big).wrapping_shr(sa as u32) != 0 {
            return Ok(0);
        }
        if sa != 8 * fd.size(vn2) {
            return Ok(0);
        }
        fd.op_set_opcode(op, Opcode::IntSext);
        fd.op_set_input(op, vn2, 0);
        fd.op_remove_input(op, 1);
        return Ok(1);
    }
    let vn2 = fd.inp(zextloop, 0);
    if fd.vn(vn2).is_free() || sa != 8 * fd.size(vn2) {
        return Ok(0);
    }
    if concatsize == outsize * 8 {
        fd.op_set_opcode(op, Opcode::Piece);
        fd.op_set_input(op, vn1, 0);
        fd.op_set_input(op, vn2, 1);
    } else {
        let pc = fd.op(op).addr();
        let newop = fd.new_op(2, pc);
        let nout = fd.new_unique_out(concatsize / 8, newop);
        fd.op_set_opcode(newop, Opcode::Piece);
        fd.op_set_input(newop, vn1, 0);
        fd.op_set_input(newop, vn2, 1);
        fd.op_insert_before(newop, op);
        let ext = fd.code(zexthiop);
        fd.op_set_opcode(op, ext);
        fd.op_remove_input(op, 1);
        fd.op_set_input(op, nout, 0);
    }
    Ok(1)
}

fn collapse_constants(fd: &mut Funcdata, op: OpId) -> Result<i32> {
    if !fd.is_collapsible(op) {
        return Ok(0);
    }
    let (val, marked) = match fd.collapse(op) {
        Ok(v) => v,
        Err(_) => {
            fd.op_mut(op).flags |= of::NOCOLLAPSE;
            return Ok(0);
        }
    };
    let size = fd.size(fd.outp(op));
    let addr = Address::new(fd.glb.spaces.constant, val);
    let vn = fd.new_varnode(size, addr);
    if marked {
        fd.collapse_constant_symbol(op, vn);
    }
    let n = fd.op(op).num_input();
    for i in (1..n).rev() {
        fd.op_remove_input(op, i);
    }
    fd.op_set_input(op, vn, 0);
    fd.op_set_opcode(op, Opcode::Copy);
    Ok(1)
}

fn propagate_copy(fd: &mut Funcdata, op: OpId) -> Result<i32> {
    if fd.op(op).is_return_copy() {
        return Ok(0);
    }
    for i in 0..fd.op(op).num_input() {
        let vn = fd.inp(op, i);
        let Some(copyop) = fd.def(vn) else { continue };
        if fd.code(copyop) != Opcode::Copy {
            continue;
        }
        let invn = fd.inp(copyop, 0);
        if !fd.vn(invn).is_heritage_known() {
            continue;
        }
        if invn == vn {
            return Err("Self-defined varnode".into());
        }
        if fd.op(op).is_marker() {
            if fd.is_const(invn) || fd.vn(vn).is_addr_force() {
                continue;
            }
            let out = fd.outp(op);
            if fd.vn(invn).is_addr_tied()
                && fd.vn(out).is_addr_tied()
                && fd.vn(out).loc != fd.vn(invn).loc
            {
                continue;
            }
        }
        fd.op_set_input(op, invn, i);
        return Ok(1);
    }
    Ok(0)
}

fn two_comp2mult(fd: &mut Funcdata, op: OpId) -> Result<i32> {
    fd.op_set_opcode(op, Opcode::IntMult);
    let size = fd.size(fd.inp(op, 0));
    let negone = fd.new_constant(size, calc_mask(size));
    fd.op_insert_input(op, negone, 1);
    Ok(1)
}

fn carry_elim(fd: &mut Funcdata, op: OpId) -> Result<i32> {
    let vn2 = fd.inp(op, 1);
    if !fd.is_const(vn2) {
        return Ok(0);
    }
    let vn1 = fd.inp(op, 0);
    if fd.vn(vn1).is_free() {
        return Ok(0);
    }
    let mut off = fd.off(vn2);
    if off == 0 {
        fd.op_remove_input(op, 1);
        let c = fd.new_constant(1, 0);
        fd.op_set_input(op, c, 0);
        fd.op_set_opcode(op, Opcode::Copy);
        return Ok(1);
    }
    off = off.wrapping_neg() & calc_mask(fd.size(vn2));
    fd.op_set_opcode(op, Opcode::IntLessEqual);
    fd.op_set_input(op, vn1, 1);
    let c = fd.new_constant(fd.size(vn1), off);
    fd.op_set_input(op, c, 0);
    Ok(1)
}

fn sub2add(fd: &mut Funcdata, op: OpId) -> Result<i32> {
    let vn = fd.inp(op, 1);
    let pc = fd.op(op).addr();
    let newop = fd.new_op(2, pc);
    fd.op_set_opcode(newop, Opcode::IntMult);
    let newvn = fd.new_unique_out(fd.size(vn), newop);
    fd.op_set_input(op, newvn, 1);
    fd.op_set_input(newop, vn, 0);
    let c = fd.new_constant(fd.size(vn), calc_mask(fd.size(vn)));
    fd.op_set_input(newop, c, 1);
    fd.op_set_opcode(op, Opcode::IntAdd);
    fd.op_insert_before(newop, op);
    Ok(1)
}

fn xor_collapse(fd: &mut Funcdata, op: OpId) -> Result<i32> {
    if !fd.is_const(fd.inp(op, 1)) {
        return Ok(0);
    }
    let in0 = fd.inp(op, 0);
    let Some(xorop) = fd.vn(in0).def else {
        return Ok(0);
    };
    if fd.code(xorop) != Opcode::IntXor || fd.vn(in0).lone_descend().is_none() {
        return Ok(0);
    }
    let coeff1 = fd.off(fd.inp(op, 1));
    let xorvn = fd.inp(xorop, 1);
    if fd.vn(fd.inp(xorop, 0)).is_free() {
        return Ok(0);
    }
    if !fd.is_const(xorvn) {
        if coeff1 != 0 || fd.vn(xorvn).is_free() {
            return Ok(0);
        }
        fd.op_set_input(op, xorvn, 1);
        let x0 = fd.inp(xorop, 0);
        fd.op_set_input(op, x0, 0);
        return Ok(1);
    }
    let coeff2 = fd.off(xorvn);
    if coeff2 == 0 {
        return Ok(0);
    }
    let constvn = fd.new_constant(fd.size(fd.inp(op, 1)), coeff1 ^ coeff2);
    fd.copy_symbol_if_valid(constvn, xorvn);
    fd.op_set_input(op, constvn, 1);
    let x0 = fd.inp(xorop, 0);
    fd.op_set_input(op, x0, 0);
    Ok(1)
}

fn bool_negate(fd: &mut Funcdata, op: OpId) -> Result<i32> {
    let vn = fd.inp(op, 0);
    let Some(flip) = fd.def(vn) else { return Ok(0) };
    if fd
        .vn(vn)
        .descend
        .iter()
        .any(|&d| fd.code(d) != Opcode::BoolNegate)
    {
        return Ok(0);
    }
    let Some((opc, flipyes)) = get_booleanflip(fd.code(flip)) else {
        return Ok(0);
    };
    fd.op_set_opcode(flip, opc);
    if flipyes {
        fd.op_swap_input(flip, 0, 1);
    }
    for d in fd.vn(vn).descend.clone() {
        fd.op_set_opcode(d, Opcode::Copy);
    }
    Ok(1)
}

fn set_bool_const(fd: &mut Funcdata, op: OpId, val: u64) {
    fd.op_set_opcode(op, Opcode::Copy);
    fd.op_remove_input(op, 1);
    let c = fd.new_constant(1, val);
    fd.op_set_input(op, c, 0);
}

fn less2zero(fd: &mut Funcdata, op: OpId) -> Result<i32> {
    let (l, r) = (fd.inp(op, 0), fd.inp(op, 1));
    if fd.is_const(l) {
        if fd.off(l) == 0 {
            fd.op_set_opcode(op, Opcode::IntNotEqual);
            return Ok(1);
        } else if fd.off(l) == calc_mask(fd.size(l)) {
            set_bool_const(fd, op, 0);
            return Ok(1);
        }
    } else if fd.is_const(r) {
        if fd.off(r) == 0 {
            set_bool_const(fd, op, 0);
            return Ok(1);
        } else if fd.off(r) == calc_mask(fd.size(r)) {
            fd.op_set_opcode(op, Opcode::IntNotEqual);
            return Ok(1);
        }
    }
    Ok(0)
}

fn lessequal2zero(fd: &mut Funcdata, op: OpId) -> Result<i32> {
    let (l, r) = (fd.inp(op, 0), fd.inp(op, 1));
    if fd.is_const(l) {
        if fd.off(l) == 0 {
            set_bool_const(fd, op, 1);
            return Ok(1);
        } else if fd.off(l) == calc_mask(fd.size(l)) {
            fd.op_set_opcode(op, Opcode::IntEqual);
            return Ok(1);
        }
    } else if fd.is_const(r) {
        if fd.off(r) == 0 {
            fd.op_set_opcode(op, Opcode::IntEqual);
            return Ok(1);
        } else if fd.off(r) == calc_mask(fd.size(r)) {
            set_bool_const(fd, op, 1);
            return Ok(1);
        }
    }
    Ok(0)
}

/// `RuleSLess2Zero::getHiBit`.
fn get_hi_bit(fd: &Funcdata, op: OpId) -> Option<VarnodeId> {
    if !matches!(fd.code(op), Opcode::IntAdd | Opcode::IntOr | Opcode::IntXor) {
        return None;
    }
    let (v1, v2) = (fd.inp(op, 0), fd.inp(op, 1));
    let mut mask = calc_mask(fd.size(v1));
    mask ^= mask >> 1;
    let n1 = fd.nzm(v1);
    if n1 != mask && n1 & mask != 0 {
        return None;
    }
    let n2 = fd.nzm(v2);
    if n2 != mask && n2 & mask != 0 {
        return None;
    }
    if n1 == mask {
        return Some(v1);
    }
    if n2 == mask {
        return Some(v2);
    }
    None
}

fn sless2zero(fd: &mut Funcdata, op: OpId) -> Result<i32> {
    let (l, r) = (fd.inp(op, 0), fd.inp(op, 1));
    if fd.is_const(l) {
        let Some(feed) = fd.def(r) else { return Ok(0) };
        if fd.off(l) != calc_mask(fd.size(l)) {
            return Ok(0);
        }
        let fopc = fd.code(feed);
        if let Some(hibit) = get_hi_bit(fd, feed) {
            if fd.is_const(hibit) {
                let c = fd.new_constant(fd.size(hibit), fd.off(hibit));
                fd.op_set_input(op, c, 1);
            } else {
                fd.op_set_input(op, hibit, 1);
            }
            fd.op_set_opcode(op, Opcode::IntEqual);
            let z = fd.new_constant(fd.size(hibit), 0);
            fd.op_set_input(op, z, 0);
            return Ok(1);
        }
        match fopc {
            Opcode::SubPiece => {
                let avn = fd.inp(feed, 0);
                if fd.vn(avn).is_free() || fd.size(avn) > 8 {
                    return Ok(0);
                }
                if fd.size(r) + fd.off(fd.inp(feed, 1)) as i32 == fd.size(avn) {
                    fd.op_set_input(op, avn, 1);
                    let c = fd.new_constant(fd.size(avn), calc_mask(fd.size(avn)));
                    fd.op_set_input(op, c, 0);
                    return Ok(1);
                }
            }
            Opcode::IntNegate => {
                let avn = fd.inp(feed, 0);
                if fd.vn(avn).is_free() {
                    return Ok(0);
                }
                fd.op_set_input(op, avn, 0);
                let z = fd.new_constant(fd.size(avn), 0);
                fd.op_set_input(op, z, 1);
                return Ok(1);
            }
            Opcode::IntAnd => {
                let avn = fd.inp(feed, 0);
                if fd.vn(avn).is_free() || fd.vn(r).lone_descend().is_none() {
                    return Ok(0);
                }
                let maskvn = fd.inp(feed, 1);
                if fd.is_const(maskvn) {
                    let mask = fd.off(maskvn).wrapping_shr((8 * fd.size(avn) - 1) as u32);
                    if mask & 1 != 0 {
                        fd.op_set_input(op, avn, 1);
                        return Ok(1);
                    }
                }
            }
            Opcode::Piece => {
                let avn = fd.inp(feed, 0);
                if fd.vn(avn).is_free() {
                    return Ok(0);
                }
                fd.op_set_input(op, avn, 1);
                let c = fd.new_constant(fd.size(avn), calc_mask(fd.size(avn)));
                fd.op_set_input(op, c, 0);
                return Ok(1);
            }
            Opcode::IntLeft => {
                let coeff = fd.inp(feed, 1);
                if !fd.is_const(coeff) || fd.off(coeff) != (fd.size(l) * 8 - 1) as u64 {
                    return Ok(0);
                }
                let avn = fd.inp(feed, 0);
                match fd.def(avn) {
                    Some(d) if fd.op(d).is_bool_output() => {}
                    _ => return Ok(0),
                }
                fd.op_set_opcode(op, Opcode::BoolNegate);
                fd.op_remove_input(op, 1);
                fd.op_set_input(op, avn, 0);
                return Ok(1);
            }
            _ => {}
        }
    } else if fd.is_const(r) {
        let Some(feed) = fd.def(l) else { return Ok(0) };
        if fd.off(r) != 0 {
            return Ok(0);
        }
        let fopc = fd.code(feed);
        if let Some(hibit) = get_hi_bit(fd, feed) {
            if fd.is_const(hibit) {
                let c = fd.new_constant(fd.size(hibit), fd.off(hibit));
                fd.op_set_input(op, c, 0);
            } else {
                fd.op_set_input(op, hibit, 0);
            }
            fd.op_set_opcode(op, Opcode::IntNotEqual);
            return Ok(1);
        }
        match fopc {
            Opcode::SubPiece => {
                let avn = fd.inp(feed, 0);
                if fd.vn(avn).is_free() || fd.size(avn) > 8 {
                    return Ok(0);
                }
                if fd.size(l) + fd.off(fd.inp(feed, 1)) as i32 == fd.size(avn) {
                    fd.op_set_input(op, avn, 0);
                    let z = fd.new_constant(fd.size(avn), 0);
                    fd.op_set_input(op, z, 1);
                    return Ok(1);
                }
            }
            Opcode::IntNegate => {
                let avn = fd.inp(feed, 0);
                if fd.vn(avn).is_free() {
                    return Ok(0);
                }
                fd.op_set_input(op, avn, 1);
                let c = fd.new_constant(fd.size(avn), calc_mask(fd.size(avn)));
                fd.op_set_input(op, c, 0);
                return Ok(1);
            }
            Opcode::IntAnd => {
                let avn = fd.inp(feed, 0);
                if fd.vn(avn).is_free() || fd.vn(l).lone_descend().is_none() {
                    return Ok(0);
                }
                let maskvn = fd.inp(feed, 1);
                if fd.is_const(maskvn) {
                    let mask = fd.off(maskvn).wrapping_shr((8 * fd.size(avn) - 1) as u32);
                    if mask & 1 != 0 {
                        fd.op_set_input(op, avn, 0);
                        return Ok(1);
                    }
                }
            }
            Opcode::Piece => {
                let avn = fd.inp(feed, 0);
                if fd.vn(avn).is_free() {
                    return Ok(0);
                }
                fd.op_set_input(op, avn, 0);
                let z = fd.new_constant(fd.size(avn), 0);
                fd.op_set_input(op, z, 1);
                return Ok(1);
            }
            _ => {}
        }
    }
    Ok(0)
}

fn equal2zero(fd: &mut Funcdata, op: OpId) -> Result<i32> {
    let mut vn = fd.inp(op, 0);
    let addvn;
    if fd.is_const(vn) && fd.off(vn) == 0 {
        addvn = fd.inp(op, 1);
    } else {
        addvn = vn;
        vn = fd.inp(op, 1);
        if !fd.is_const(vn) || fd.off(vn) != 0 {
            return Ok(0);
        }
    }
    if fd
        .vn(addvn)
        .descend
        .iter()
        .any(|&b| !fd.op(b).is_bool_output())
    {
        return Ok(0);
    }
    let Some(addop) = fd.vn(addvn).def else {
        return Ok(0);
    };
    if fd.code(addop) != Opcode::IntAdd {
        return Ok(0);
    }
    let (v, v2) = (fd.inp(addop, 0), fd.inp(addop, 1));
    let (posvn, unnegvn);
    if fd.is_const(v2) {
        let val = uintb_negate(fd.off(v2).wrapping_sub(1), fd.size(v2));
        let a = Address::new(fd.vn(v2).loc.space, val);
        let u = fd.new_varnode(fd.size(v2), a);
        fd.copy_symbol_if_valid(u, v2);
        unnegvn = u;
        posvn = v;
    } else {
        let negvn;
        if fd.def_code(v, Opcode::IntMult).is_some() {
            negvn = v;
            posvn = v2;
        } else if fd.def_code(v2, Opcode::IntMult).is_some() {
            negvn = v2;
            posvn = v;
        } else {
            return Ok(0);
        }
        let nd = fd.def(negvn).unwrap();
        if !fd.is_const(fd.inp(nd, 1)) {
            return Ok(0);
        }
        unnegvn = fd.inp(nd, 0);
        if fd.off(fd.inp(nd, 1)) != calc_mask(fd.size(unnegvn)) {
            return Ok(0);
        }
    }
    if !fd.vn(posvn).is_heritage_known() || !fd.vn(unnegvn).is_heritage_known() {
        return Ok(0);
    }
    fd.op_set_input(op, posvn, 0);
    fd.op_set_input(op, unnegvn, 1);
    Ok(1)
}
