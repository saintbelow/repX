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
    NotDistribute,
    HighOrderAnd,
    AndDistribute,
    LessOne,
    AndCommute,
    AndPiece,
    AndZext,
    AndCompare,
    DoubleSub,
    DoubleShift,
    DoubleArithShift,
    ConcatShift,
    LeftRight,
    ShiftCompare,
    LessEqual,
    LessNotEqual,
    CollectTerms,
    SelectCse,
    AddMultCollapse,
    SubZext,
    SubCancel,
    ShiftSub,
    HumptyDumpty,
    DumptyHump,
    SubExtComm,
    SubCommute,
    IndirectCollapse,
    MultiCollapse,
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
        "notdistribute" => (K::NotDistribute, vec![BoolNegate]),
        "highorderand" => (K::HighOrderAnd, vec![IntAnd]),
        "anddistribute" => (K::AndDistribute, vec![IntAnd]),
        "lessone" => (K::LessOne, vec![IntLess, IntLessEqual]),
        "andcommute" => (K::AndCommute, vec![IntAnd]),
        "andpiece" => (K::AndPiece, vec![IntAnd]),
        "andzext" => (K::AndZext, vec![IntAnd]),
        "andcompare" => (K::AndCompare, vec![IntEqual, IntNotEqual]),
        "doublesub" => (K::DoubleSub, vec![SubPiece]),
        "doubleshift" => (K::DoubleShift, vec![IntLeft, IntRight, IntMult]),
        "doublearithshift" => (K::DoubleArithShift, vec![IntSRight]),
        "concatshift" => (K::ConcatShift, vec![IntRight, IntSRight]),
        "leftright" => (K::LeftRight, vec![IntRight, IntSRight]),
        "shiftcompare" => (K::ShiftCompare, vec![IntEqual, IntNotEqual]),
        "lessequal" => (K::LessEqual, vec![BoolOr]),
        "lessnotequal" => (K::LessNotEqual, vec![BoolAnd]),
        "collect_terms" => (K::CollectTerms, vec![IntAdd]),
        "selectcse" => (K::SelectCse, vec![SubPiece, IntSRight]),
        "addmultcollapse" => (K::AddMultCollapse, vec![IntAdd, IntMult]),
        "subzext" => (K::SubZext, vec![IntZext]),
        "subcancel" => (K::SubCancel, vec![SubPiece]),
        "shiftsub" => (K::ShiftSub, vec![SubPiece]),
        "humptydumpty" => (K::HumptyDumpty, vec![Piece]),
        "dumptyhump" => (K::DumptyHump, vec![SubPiece]),
        "subextcomm" => (K::SubExtComm, vec![SubPiece]),
        "subcommute" => (K::SubCommute, vec![SubPiece]),
        "indirectcollapse" => (K::IndirectCollapse, vec![Indirect]),
        "multicollapse" => (K::MultiCollapse, vec![MultiEqual]),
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
            K::NotDistribute => not_distribute(fd, op),
            K::HighOrderAnd => high_order_and(fd, op),
            K::AndDistribute => and_distribute(fd, op),
            K::LessOne => less_one(fd, op),
            K::AndCommute => and_commute(fd, op),
            K::AndPiece => and_piece(fd, op),
            K::AndZext => and_zext(fd, op),
            K::AndCompare => and_compare(fd, op),
            K::DoubleSub => double_sub(fd, op),
            K::DoubleShift => double_shift(fd, op),
            K::DoubleArithShift => double_arith_shift(fd, op),
            K::ConcatShift => concat_shift(fd, op),
            K::LeftRight => left_right(fd, op),
            K::ShiftCompare => shift_compare(fd, op),
            K::LessEqual => less_equal(fd, op),
            K::LessNotEqual => less_not_equal(fd, op),
            K::CollectTerms => collect_terms(fd, op),
            K::SelectCse => select_cse(fd, op),
            K::AddMultCollapse => add_mult_collapse(fd, op),
            K::SubZext => sub_zext(fd, op),
            K::SubCancel => sub_cancel(fd, op),
            K::ShiftSub => shift_sub(fd, op),
            K::HumptyDumpty => humpty_dumpty(fd, op),
            K::DumptyHump => dumpty_hump(fd, op),
            K::SubExtComm => sub_ext_comm(fd, op),
            K::SubCommute => sub_commute(fd, op),
            K::IndirectCollapse => indirect_collapse(fd, op),
            K::MultiCollapse => multi_collapse(fd, op),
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

impl Funcdata {
    /// As `Varnode::operator==`: the same storage, size and definition.
    pub fn vn_eq(&self, a: VarnodeId, b: VarnodeId) -> bool {
        let (va, vb) = (self.vn(a), self.vn(b));
        if va.loc != vb.loc || va.size != vb.size {
            return false;
        }
        let f1 = va.flags & (vf::INPUT | vf::WRITTEN);
        let f2 = vb.flags & (vf::INPUT | vf::WRITTEN);
        if f1 != f2 {
            return false;
        }
        if f1 == vf::WRITTEN && self.op(va.def.unwrap()).start != self.op(vb.def.unwrap()).start {
            return false;
        }
        true
    }
}

fn not_distribute(fd: &mut Funcdata, op: OpId) -> Result<i32> {
    let Some(compop) = fd.def(fd.inp(op, 0)) else {
        return Ok(0);
    };
    let opc = match fd.code(compop) {
        Opcode::BoolAnd => Opcode::BoolOr,
        Opcode::BoolOr => Opcode::BoolAnd,
        _ => return Ok(0),
    };
    let pc = fd.op(op).addr();
    let n1 = fd.new_op(1, pc);
    let o1 = fd.new_unique_out(1, n1);
    fd.op_set_opcode(n1, Opcode::BoolNegate);
    let c0 = fd.inp(compop, 0);
    fd.op_set_input(n1, c0, 0);
    fd.op_insert_before(n1, op);
    let n2 = fd.new_op(1, pc);
    let o2 = fd.new_unique_out(1, n2);
    fd.op_set_opcode(n2, Opcode::BoolNegate);
    let c1 = fd.inp(compop, 1);
    fd.op_set_input(n2, c1, 0);
    fd.op_insert_before(n2, op);
    fd.op_set_opcode(op, opc);
    fd.op_set_input(op, o1, 0);
    fd.op_insert_input(op, o2, 1);
    Ok(1)
}

fn high_order_and(fd: &mut Funcdata, op: OpId) -> Result<i32> {
    let cvn1 = fd.inp(op, 1);
    if !fd.is_const(cvn1) {
        return Ok(0);
    }
    let Some(addop) = fd.def(fd.inp(op, 0)) else {
        return Ok(0);
    };
    if fd.code(addop) != Opcode::IntAdd {
        return Ok(0);
    }
    let mut val = fd.off(cvn1);
    let size = fd.size(cvn1);
    if (val.wrapping_sub(1) | val) != calc_mask(size) {
        return Ok(0);
    }
    let cvn2 = fd.inp(addop, 1);
    if fd.is_const(cvn2) {
        let xalign = fd.inp(addop, 0);
        if fd.vn(xalign).is_free() {
            return Ok(0);
        }
        let mask1 = fd.nzm(xalign);
        if mask1 & val != mask1 {
            return Ok(0);
        }
        fd.op_set_opcode(op, Opcode::IntAdd);
        fd.op_set_input(op, xalign, 0);
        val &= fd.off(cvn2);
        let c = fd.new_constant(size, val);
        fd.op_set_input(op, c, 1);
        return Ok(1);
    }
    if fd.vn(fd.outp(addop)).lone_descend() != Some(op) {
        return Ok(0);
    }
    for i in 0..2 {
        let zerovn = fd.inp(addop, i);
        let mask2 = fd.nzm(zerovn);
        if mask2 & val != mask2 {
            continue;
        }
        let nonzerovn = fd.inp(addop, 1 - i);
        let Some(addop2) = fd.def(nonzerovn) else {
            continue;
        };
        if fd.code(addop2) != Opcode::IntAdd || fd.vn(nonzerovn).lone_descend() != Some(addop) {
            continue;
        }
        let c2 = fd.inp(addop2, 1);
        if !fd.is_const(c2) {
            continue;
        }
        let xalign = fd.inp(addop2, 0);
        let m = fd.nzm(xalign);
        if m & val != m {
            continue;
        }
        let v = val & fd.off(c2);
        let c = fd.new_constant(size, v);
        fd.op_set_input(addop2, c, 1);
        fd.op_remove_input(op, 1);
        fd.op_set_opcode(op, Opcode::Copy);
        return Ok(1);
    }
    Ok(0)
}

fn and_distribute(fd: &mut Funcdata, op: OpId) -> Result<i32> {
    let size = fd.size(fd.outp(op));
    if size > 8 {
        return Ok(0);
    }
    let fullmask = calc_mask(size);
    let mut found = None;
    for i in 0..2 {
        let othervn = fd.inp(op, 1 - i);
        if !fd.vn(othervn).is_heritage_known() {
            continue;
        }
        let Some(orop) = fd.def(fd.inp(op, i)) else {
            continue;
        };
        if fd.code(orop) != Opcode::IntOr {
            continue;
        }
        let (o0, o1) = (fd.inp(orop, 0), fd.inp(orop, 1));
        if !fd.vn(o0).is_heritage_known() || !fd.vn(o1).is_heritage_known() {
            continue;
        }
        let othermask = fd.nzm(othervn);
        if othermask == 0 || othermask == fullmask {
            continue;
        }
        let m1 = fd.nzm(o0);
        if m1 & othermask == 0 {
            found = Some((orop, othervn));
            break;
        }
        let m2 = fd.nzm(o1);
        if m2 & othermask == 0 {
            found = Some((orop, othervn));
            break;
        }
        if fd.is_const(othervn) && (m1 & othermask == m1 || m2 & othermask == m2) {
            found = Some((orop, othervn));
            break;
        }
    }
    let Some((orop, othervn)) = found else {
        return Ok(0);
    };
    let pc = fd.op(op).addr();
    let n1 = fd.new_op(2, pc);
    let v1 = fd.new_unique_out(size, n1);
    fd.op_set_opcode(n1, Opcode::IntAnd);
    let o0 = fd.inp(orop, 0);
    fd.op_set_input(n1, o0, 0);
    fd.op_set_input(n1, othervn, 1);
    fd.op_insert_before(n1, op);
    let n2 = fd.new_op(2, pc);
    let v2 = fd.new_unique_out(size, n2);
    fd.op_set_opcode(n2, Opcode::IntAnd);
    let o1 = fd.inp(orop, 1);
    fd.op_set_input(n2, o1, 0);
    fd.op_set_input(n2, othervn, 1);
    fd.op_insert_before(n2, op);
    fd.op_set_input(op, v1, 0);
    fd.op_set_input(op, v2, 1);
    fd.op_set_opcode(op, Opcode::IntOr);
    Ok(1)
}

fn less_one(fd: &mut Funcdata, op: OpId) -> Result<i32> {
    let c = fd.inp(op, 1);
    if !fd.is_const(c) {
        return Ok(0);
    }
    let val = fd.off(c);
    if fd.code(op) == Opcode::IntLess && val != 1 {
        return Ok(0);
    }
    if fd.code(op) == Opcode::IntLessEqual && val != 0 {
        return Ok(0);
    }
    fd.op_set_opcode(op, Opcode::IntEqual);
    if val != 0 {
        let z = fd.new_constant(fd.size(c), 0);
        fd.op_set_input(op, z, 1);
    }
    Ok(1)
}

fn and_commute(fd: &mut Funcdata, op: OpId) -> Result<i32> {
    let size = fd.size(fd.outp(op));
    if size > 8 {
        return Ok(0);
    }
    let fullmask = calc_mask(size);
    let mut found = None;
    for i in 0..2 {
        let shiftvn = fd.inp(op, i);
        let Some(shiftop) = fd.def(shiftvn) else {
            continue;
        };
        let opc = fd.code(shiftop);
        if opc != Opcode::IntLeft && opc != Opcode::IntRight {
            continue;
        }
        let savn = fd.inp(shiftop, 1);
        if !fd.is_const(savn) {
            continue;
        }
        let sa = fd.off(savn) as i32;
        let othervn = fd.inp(op, 1 - i);
        if !fd.vn(othervn).is_heritage_known() {
            continue;
        }
        let mut othermask = fd.nzm(othervn);
        if opc == Opcode::IntRight {
            if fullmask.wrapping_shr(sa as u32) == othermask {
                continue;
            }
            othermask = othermask.wrapping_shl(sa as u32);
        } else {
            // Ghidra's test reads ((fullmask<<sa) && fullmask) == othermask.
            let t = (fullmask.wrapping_shl(sa as u32) != 0 && fullmask != 0) as u64;
            if t == othermask {
                continue;
            }
            othermask = othermask.wrapping_shr(sa as u32);
        }
        if othermask == 0 || othermask == fullmask {
            continue;
        }
        let orvn = fd.inp(shiftop, 0);
        if opc == Opcode::IntLeft
            && fd.is_const(othervn)
            && fd.vn(shiftvn).lone_descend() == Some(op)
        {
            found = Some((opc, orvn, othervn, savn));
            break;
        }
        let Some(orop) = fd.def(orvn) else { continue };
        match fd.code(orop) {
            Opcode::IntOr => {
                let m1 = fd.nzm(fd.inp(orop, 0));
                if m1 & othermask == 0 {
                    found = Some((opc, orvn, othervn, savn));
                    break;
                }
                let m2 = fd.nzm(fd.inp(orop, 1));
                if m2 & othermask == 0 {
                    found = Some((opc, orvn, othervn, savn));
                    break;
                }
                if fd.is_const(othervn) && (m1 & othermask == m1 || m2 & othermask == m2) {
                    found = Some((opc, orvn, othervn, savn));
                    break;
                }
            }
            Opcode::Piece => {
                let m1 = fd.nzm(fd.inp(orop, 1));
                if m1 & othermask == 0 {
                    found = Some((opc, orvn, othervn, savn));
                    break;
                }
                let m2 = fd
                    .nzm(fd.inp(orop, 0))
                    .wrapping_shl((fd.size(fd.inp(orop, 1)) * 8) as u32);
                if m2 & othermask == 0 {
                    found = Some((opc, orvn, othervn, savn));
                    break;
                }
            }
            _ => continue,
        }
    }
    let Some((opc, orvn, othervn, savn)) = found else {
        return Ok(0);
    };
    let pc = fd.op(op).addr();
    let n1 = fd.new_op(2, pc);
    let v1 = fd.new_unique_out(size, n1);
    fd.op_set_opcode(
        n1,
        if opc == Opcode::IntLeft {
            Opcode::IntRight
        } else {
            Opcode::IntLeft
        },
    );
    fd.op_set_input(n1, othervn, 0);
    fd.op_set_input(n1, savn, 1);
    fd.op_insert_before(n1, op);
    let n2 = fd.new_op(2, pc);
    let v2 = fd.new_unique_out(size, n2);
    fd.op_set_opcode(n2, Opcode::IntAnd);
    fd.op_set_input(n2, orvn, 0);
    fd.op_set_input(n2, v1, 1);
    fd.op_insert_before(n2, op);
    fd.op_set_input(op, v2, 0);
    fd.op_set_input(op, savn, 1);
    fd.op_set_opcode(op, opc);
    Ok(1)
}

fn and_piece(fd: &mut Funcdata, op: OpId) -> Result<i32> {
    let size = fd.size(fd.outp(op));
    let mut found = None;
    for i in 0..2 {
        let Some(pieceop) = fd.def(fd.inp(op, i)) else {
            continue;
        };
        if fd.code(pieceop) != Opcode::Piece {
            continue;
        }
        let othervn = fd.inp(op, 1 - i);
        let othermask = fd.nzm(othervn);
        if othermask == calc_mask(size) || othermask == 0 {
            continue;
        }
        let highvn = fd.inp(pieceop, 0);
        if !fd.vn(highvn).is_heritage_known() {
            continue;
        }
        let lowvn = fd.inp(pieceop, 1);
        if !fd.vn(lowvn).is_heritage_known() {
            continue;
        }
        let maskhigh = fd.nzm(highvn);
        let masklow = fd.nzm(lowvn);
        if maskhigh & othermask.wrapping_shr((fd.size(lowvn) * 8) as u32) == 0 {
            if maskhigh == 0 && fd.is_const(highvn) {
                continue;
            }
            found = Some((i, Opcode::IntZext, highvn, lowvn));
            break;
        } else if masklow & othermask == 0 {
            if fd.is_const(lowvn) {
                continue;
            }
            found = Some((i, Opcode::Piece, highvn, lowvn));
            break;
        }
    }
    let Some((i, opc, highvn, lowvn)) = found else {
        return Ok(0);
    };
    let pc = fd.op(op).addr();
    let newop = if opc == Opcode::IntZext {
        let n = fd.new_op(1, pc);
        fd.op_set_opcode(n, opc);
        fd.op_set_input(n, lowvn, 0);
        n
    } else {
        let z = fd.new_constant(fd.size(lowvn), 0);
        let n = fd.new_op(2, pc);
        fd.op_set_opcode(n, opc);
        fd.op_set_input(n, highvn, 0);
        fd.op_set_input(n, z, 1);
        n
    };
    let newvn = fd.new_unique_out(size, newop);
    fd.op_insert_before(newop, op);
    fd.op_set_input(op, newvn, i);
    Ok(1)
}

fn and_zext(fd: &mut Funcdata, op: OpId) -> Result<i32> {
    let cvn1 = fd.inp(op, 1);
    if !fd.is_const(cvn1) {
        return Ok(0);
    }
    let Some(other) = fd.def(fd.inp(op, 0)) else {
        return Ok(0);
    };
    let root = match fd.code(other) {
        Opcode::IntSext => fd.inp(other, 0),
        Opcode::Piece => fd.inp(other, 1),
        _ => return Ok(0),
    };
    if calc_mask(fd.size(root)) != fd.off(cvn1) || fd.vn(root).is_free() || fd.size(root) > 8 {
        return Ok(0);
    }
    fd.op_set_opcode(op, Opcode::IntZext);
    fd.op_remove_input(op, 1);
    fd.op_set_input(op, root, 0);
    Ok(1)
}

fn and_compare(fd: &mut Funcdata, op: OpId) -> Result<i32> {
    if !fd.is_const(fd.inp(op, 1)) || fd.off(fd.inp(op, 1)) != 0 {
        return Ok(0);
    }
    let andvn = fd.inp(op, 0);
    let Some(andop) = fd.def(andvn) else {
        return Ok(0);
    };
    if fd.code(andop) != Opcode::IntAnd || !fd.is_const(fd.inp(andop, 1)) {
        return Ok(0);
    }
    let Some(subop) = fd.def(fd.inp(andop, 0)) else {
        return Ok(0);
    };
    let (basevn, baseconst, andconst) = match fd.code(subop) {
        Opcode::SubPiece => {
            let b = fd.inp(subop, 0);
            if fd.size(b) > 8 {
                return Ok(0);
            }
            let bc = fd.off(fd.inp(andop, 1));
            (
                b,
                bc,
                bc.wrapping_shl((fd.off(fd.inp(subop, 1)) * 8) as u32),
            )
        }
        Opcode::IntZext => {
            let b = fd.inp(subop, 0);
            let bc = fd.off(fd.inp(andop, 1));
            (b, bc, bc & calc_mask(fd.size(b)))
        }
        _ => return Ok(0),
    };
    if baseconst == calc_mask(fd.size(andvn)) || fd.vn(basevn).is_free() {
        return Ok(0);
    }
    let constvn = fd.new_constant(fd.size(basevn), andconst);
    if baseconst == andconst {
        let a1 = fd.inp(andop, 1);
        fd.copy_symbol(constvn, a1);
    }
    let pc = fd.op(andop).addr();
    let newop = fd.new_op(2, pc);
    fd.op_set_opcode(newop, Opcode::IntAnd);
    let newout = fd.new_unique_out(fd.size(basevn), newop);
    fd.op_set_input(newop, basevn, 0);
    fd.op_set_input(newop, constvn, 1);
    fd.op_insert_before(newop, andop);
    fd.op_set_input(op, newout, 0);
    let z = fd.new_constant(fd.size(basevn), 0);
    fd.op_set_input(op, z, 1);
    Ok(1)
}

fn double_sub(fd: &mut Funcdata, op: OpId) -> Result<i32> {
    let Some(op2) = fd.def(fd.inp(op, 0)) else {
        return Ok(0);
    };
    if fd.code(op2) != Opcode::SubPiece {
        return Ok(0);
    }
    let o1 = fd.off(fd.inp(op, 1)) as i32;
    let o2 = fd.off(fd.inp(op2, 1)) as i32;
    let src = fd.inp(op2, 0);
    fd.op_set_input(op, src, 0);
    let c = fd.new_constant(4, (o1 + o2) as i64 as u64);
    fd.op_set_input(op, c, 1);
    Ok(1)
}

fn double_shift(fd: &mut Funcdata, op: OpId) -> Result<i32> {
    if !fd.is_const(fd.inp(op, 1)) {
        return Ok(0);
    }
    let secvn = fd.inp(op, 0);
    let Some(secop) = fd.def(secvn) else {
        return Ok(0);
    };
    let mut opc2 = fd.code(secop);
    if !matches!(opc2, Opcode::IntLeft | Opcode::IntRight | Opcode::IntMult)
        || !fd.is_const(fd.inp(secop, 1))
    {
        return Ok(0);
    }
    let mut opc1 = fd.code(op);
    let size = fd.size(secvn);
    let base = fd.inp(secop, 0);
    if !fd.vn(base).is_heritage_known() {
        return Ok(0);
    }
    let sa1 = if opc1 == Opcode::IntMult {
        let val = fd.off(fd.inp(op, 1));
        let s = leastsigbit_set(val);
        if val.wrapping_shr(s as u32) != 1 {
            return Ok(0);
        }
        opc1 = Opcode::IntLeft;
        s
    } else {
        fd.off(fd.inp(op, 1)) as i32
    };
    let sa2 = if opc2 == Opcode::IntMult {
        let val = fd.off(fd.inp(secop, 1));
        let s = leastsigbit_set(val);
        if val.wrapping_shr(s as u32) != 1 {
            return Ok(0);
        }
        opc2 = Opcode::IntLeft;
        s
    } else {
        fd.off(fd.inp(secop, 1)) as i32
    };
    if opc1 == opc2 {
        if sa1 + sa2 < 8 * size {
            let c = fd.new_constant(4, (sa1 + sa2) as u64);
            fd.op_set_opcode(op, opc1);
            fd.op_set_input(op, base, 0);
            fd.op_set_input(op, c, 1);
        } else {
            let c = fd.new_constant(size, 0);
            fd.op_set_opcode(op, Opcode::Copy);
            fd.op_set_input(op, c, 0);
            fd.op_remove_input(op, 1);
        }
    } else if sa1 == sa2 && size <= 8 {
        let mut mask = calc_mask(size);
        if opc1 == Opcode::IntLeft {
            if fd.vn(secvn).lone_descend().is_none() {
                return Ok(0);
            }
            mask = mask.wrapping_shl(sa1 as u32) & mask;
        } else {
            mask = mask.wrapping_shr(sa1 as u32) & mask;
        }
        let c = fd.new_constant(size, mask);
        fd.op_set_opcode(op, Opcode::IntAnd);
        fd.op_set_input(op, base, 0);
        fd.op_set_input(op, c, 1);
    } else {
        return Ok(0);
    }
    Ok(1)
}

fn double_arith_shift(fd: &mut Funcdata, op: OpId) -> Result<i32> {
    let d = fd.inp(op, 1);
    if !fd.is_const(d) {
        return Ok(0);
    }
    let Some(s2) = fd.def(fd.inp(op, 0)) else {
        return Ok(0);
    };
    if fd.code(s2) != Opcode::IntSRight {
        return Ok(0);
    }
    let c = fd.inp(s2, 1);
    if !fd.is_const(c) {
        return Ok(0);
    }
    let invn = fd.inp(s2, 0);
    if fd.vn(invn).is_free() {
        return Ok(0);
    }
    let max = fd.size(fd.outp(op)) * 8 - 1;
    let mut sa = (fd.off(c) as i32).wrapping_add(fd.off(d) as i32);
    if sa <= 0 {
        return Ok(0);
    }
    if sa > max {
        sa = max;
    }
    fd.op_set_input(op, invn, 0);
    let k = fd.new_constant(4, sa as u64);
    fd.op_set_input(op, k, 1);
    Ok(1)
}

fn concat_shift(fd: &mut Funcdata, op: OpId) -> Result<i32> {
    if !fd.is_const(fd.inp(op, 1)) {
        return Ok(0);
    }
    let shiftin = fd.inp(op, 0);
    let Some(concat) = fd.def(shiftin) else {
        return Ok(0);
    };
    if fd.code(concat) != Opcode::Piece {
        return Ok(0);
    }
    let mut sa = fd.off(fd.inp(op, 1)) as i32;
    let leastsize = fd.size(fd.inp(concat, 1)) * 8;
    if sa < leastsize {
        return Ok(0);
    }
    let mainin = fd.inp(concat, 0);
    if fd.vn(mainin).is_free() {
        return Ok(0);
    }
    sa -= leastsize;
    let ext = if fd.code(op) == Opcode::IntRight {
        Opcode::IntZext
    } else {
        Opcode::IntSext
    };
    if sa == 0 {
        fd.op_remove_input(op, 1);
        fd.op_set_opcode(op, ext);
        fd.op_set_input(op, mainin, 0);
    } else {
        let pc = fd.op(op).addr();
        let extop = fd.new_op(1, pc);
        fd.op_set_opcode(extop, ext);
        let newvn = fd.new_unique_out(fd.size(shiftin), extop);
        fd.op_set_input(extop, mainin, 0);
        fd.op_set_input(op, newvn, 0);
        let c = fd.new_constant(fd.size(fd.inp(op, 1)), sa as u64);
        fd.op_set_input(op, c, 1);
        fd.op_insert_before(extop, op);
    }
    Ok(1)
}

fn left_right(fd: &mut Funcdata, op: OpId) -> Result<i32> {
    if !fd.is_const(fd.inp(op, 1)) {
        return Ok(0);
    }
    let shiftin = fd.inp(op, 0);
    let Some(leftshift) = fd.def(shiftin) else {
        return Ok(0);
    };
    if fd.code(leftshift) != Opcode::IntLeft || !fd.is_const(fd.inp(leftshift, 1)) {
        return Ok(0);
    }
    let sa = fd.off(fd.inp(op, 1));
    if fd.off(fd.inp(leftshift, 1)) != sa || sa & 7 != 0 {
        return Ok(0);
    }
    let isa = (sa >> 3) as i32;
    let tsz = fd.size(shiftin) - isa;
    if !matches!(tsz, 1 | 2 | 4 | 8) || fd.vn(shiftin).lone_descend() != Some(op) {
        return Ok(0);
    }
    let mut addr = fd.vn(shiftin).loc;
    if fd.addr_is_big_endian(&addr) {
        addr = fd.glb.spaces.add(&addr, isa as i64);
    }
    fd.op_unset_input(op, 0);
    fd.op_unset_output(leftshift);
    let addr = fd.glb.renormalize(addr, tsz);
    let newvn = fd.new_varnode_out(tsz, addr, leftshift);
    fd.op_set_opcode(leftshift, Opcode::SubPiece);
    let c = fd.new_constant(fd.size(fd.inp(leftshift, 1)), 0);
    fd.op_set_input(leftshift, c, 1);
    fd.op_set_input(op, newvn, 0);
    fd.op_remove_input(op, 1);
    let ext = if fd.code(op) == Opcode::IntSRight {
        Opcode::IntSext
    } else {
        Opcode::IntZext
    };
    fd.op_set_opcode(op, ext);
    Ok(1)
}

fn shift_compare(fd: &mut Funcdata, op: OpId) -> Result<i32> {
    let shiftvn = fd.inp(op, 0);
    let constvn = fd.inp(op, 1);
    if !fd.is_const(constvn) {
        return Ok(0);
    }
    let Some(shiftop) = fd.def(shiftvn) else {
        return Ok(0);
    };
    let opc = fd.code(shiftop);
    if !matches!(
        opc,
        Opcode::IntLeft | Opcode::IntRight | Opcode::IntMult | Opcode::IntDiv
    ) {
        return Ok(0);
    }
    let savn = fd.inp(shiftop, 1);
    let (isleft, mut sa) = match opc {
        Opcode::IntLeft => {
            if !fd.is_const(savn) {
                return Ok(0);
            }
            (true, fd.off(savn) as i32)
        }
        Opcode::IntRight => {
            if !fd.is_const(savn) {
                return Ok(0);
            }
            if fd.vn(shiftvn).lone_descend() != Some(op) {
                return Ok(0);
            }
            (false, fd.off(savn) as i32)
        }
        Opcode::IntMult => {
            if !fd.is_const(savn) {
                return Ok(0);
            }
            let val = fd.off(savn);
            let s = leastsigbit_set(val);
            if val.wrapping_shr(s as u32) != 1 {
                return Ok(0);
            }
            (true, s)
        }
        Opcode::IntDiv => {
            if !fd.is_const(savn) {
                return Ok(0);
            }
            let val = fd.off(savn);
            let s = leastsigbit_set(val);
            if val.wrapping_shr(s as u32) != 1 {
                return Ok(0);
            }
            if fd.vn(shiftvn).lone_descend() != Some(op) {
                return Ok(0);
            }
            (false, s)
        }
        _ => return Ok(0),
    };
    if sa == 0 {
        return Ok(0);
    }
    let mainvn = fd.inp(shiftop, 0);
    if fd.vn(mainvn).is_free() || fd.size(mainvn) > 8 {
        return Ok(0);
    }
    let constval = fd.off(constvn);
    let nzmask = fd.nzm(mainvn);
    let newconst;
    if isleft {
        newconst = constval.wrapping_shr(sa as u32);
        if newconst.wrapping_shl(sa as u32) != constval {
            return Ok(0);
        }
        let tmp = nzmask.wrapping_shl(sa as u32) & calc_mask(fd.size(shiftvn));
        if tmp.wrapping_shr(sa as u32) != nzmask {
            if fd.vn(shiftvn).lone_descend() != Some(op) {
                return Ok(0);
            }
            sa = 8 * fd.size(shiftvn) - sa;
            let tmp = 1u64.wrapping_shl(sa as u32).wrapping_sub(1);
            let csize = fd.size(constvn);
            let newmask = fd.new_constant(csize, tmp);
            let pc = fd.op(op).addr();
            let newop = fd.new_op(2, pc);
            fd.op_set_opcode(newop, Opcode::IntAnd);
            let newtmp = fd.new_unique_out(csize, newop);
            fd.op_set_input(newop, mainvn, 0);
            fd.op_set_input(newop, newmask, 1);
            fd.op_insert_before(newop, shiftop);
            fd.op_set_input(op, newtmp, 0);
            let c = fd.new_constant(csize, newconst);
            fd.op_set_input(op, c, 1);
            return Ok(1);
        }
    } else {
        if nzmask.wrapping_shr(sa as u32).wrapping_shl(sa as u32) != nzmask {
            return Ok(0);
        }
        newconst = constval.wrapping_shl(sa as u32) & calc_mask(fd.size(shiftvn));
        if newconst.wrapping_shr(sa as u32) != constval {
            return Ok(0);
        }
    }
    let c = fd.new_constant(fd.size(constvn), newconst);
    fd.op_set_input(op, mainvn, 0);
    fd.op_set_input(op, c, 1);
    Ok(1)
}

/// The shared match of RuleLessEqual and RuleLessNotEqual.
fn less_and_equal(fd: &Funcdata, op: OpId, less: [Opcode; 2]) -> Option<(OpId, OpId)> {
    let (v1, v2) = (fd.inp(op, 0), fd.inp(op, 1));
    let d1 = fd.def(v1)?;
    let d2 = fd.def(v2)?;
    let (op_less, op_equal) = if less.contains(&fd.code(d1)) {
        (d1, d2)
    } else if less.contains(&fd.code(d2)) {
        (d2, d1)
    } else {
        return None;
    };
    Some((op_less, op_equal))
}

fn same_operands(fd: &Funcdata, a: OpId, b: OpId) -> bool {
    let (c1, c2) = (fd.inp(a, 0), fd.inp(a, 1));
    let (e0, e1) = (fd.inp(b, 0), fd.inp(b, 1));
    (fd.vn_eq(c1, e0) && fd.vn_eq(c2, e1)) || (fd.vn_eq(c1, e1) && fd.vn_eq(c2, e0))
}

fn less_equal(fd: &mut Funcdata, op: OpId) -> Result<i32> {
    let Some((op_less, op_equal)) = less_and_equal(fd, op, [Opcode::IntLess, Opcode::IntSLess])
    else {
        return Ok(0);
    };
    let opc = fd.code(op_less);
    let eq = fd.code(op_equal);
    if eq != Opcode::IntEqual && eq != Opcode::IntNotEqual {
        return Ok(0);
    }
    let (c1, c2) = (fd.inp(op_less, 0), fd.inp(op_less, 1));
    if !fd.vn(c1).is_heritage_known() || !fd.vn(c2).is_heritage_known() {
        return Ok(0);
    }
    if !same_operands(fd, op_less, op_equal) {
        return Ok(0);
    }
    if eq == Opcode::IntNotEqual {
        fd.op_set_opcode(op, Opcode::Copy);
        fd.op_remove_input(op, 1);
        let o = fd.outp(op_equal);
        fd.op_set_input(op, o, 0);
    } else {
        fd.op_set_input(op, c1, 0);
        fd.op_set_input(op, c2, 1);
        fd.op_set_opcode(
            op,
            if opc == Opcode::IntSLess {
                Opcode::IntSLessEqual
            } else {
                Opcode::IntLessEqual
            },
        );
    }
    Ok(1)
}

fn less_not_equal(fd: &mut Funcdata, op: OpId) -> Result<i32> {
    let Some((op_less, op_equal)) =
        less_and_equal(fd, op, [Opcode::IntLessEqual, Opcode::IntSLessEqual])
    else {
        return Ok(0);
    };
    let opc = fd.code(op_less);
    if fd.code(op_equal) != Opcode::IntNotEqual {
        return Ok(0);
    }
    let (c1, c2) = (fd.inp(op_less, 0), fd.inp(op_less, 1));
    if !fd.vn(c1).is_heritage_known() || !fd.vn(c2).is_heritage_known() {
        return Ok(0);
    }
    if !same_operands(fd, op_less, op_equal) {
        return Ok(0);
    }
    fd.op_set_input(op, c1, 0);
    fd.op_set_input(op, c2, 1);
    fd.op_set_opcode(
        op,
        if opc == Opcode::IntSLessEqual {
            Opcode::IntSLess
        } else {
            Opcode::IntLess
        },
    );
    Ok(1)
}

/// `RuleCollectTerms::getMultCoeff`.
fn get_mult_coeff(fd: &Funcdata, vn: VarnodeId) -> (VarnodeId, u64) {
    match fd.def(vn) {
        Some(t) if fd.code(t) == Opcode::IntMult && fd.is_const(fd.inp(t, 1)) => {
            (fd.inp(t, 0), fd.off(fd.inp(t, 1)))
        }
        _ => (vn, 1),
    }
}

fn collect_terms(fd: &mut Funcdata, op: OpId) -> Result<i32> {
    if let Some(next) = fd.vn(fd.outp(op)).lone_descend() {
        if fd.code(next) == Opcode::IntAdd {
            return Ok(0);
        }
    }
    let order = crate::expression::term_order(fd, op);
    if order.is_empty() {
        return Ok(0);
    }
    let mut i = 0;
    if !fd.is_const(order[0].vn) {
        i = 1;
        while i < order.len() {
            let (a, b) = (order[i - 1].vn, order[i].vn);
            if fd.is_const(b) {
                break;
            }
            let (vn1, coef1) = get_mult_coeff(fd, a);
            let (vn2, coef2) = get_mult_coeff(fd, b);
            if vn1 == vn2 {
                if let Some(m) = order[i - 1].mult {
                    return Ok(fd.distribute_int_mult_add(m) as i32);
                }
                if let Some(m) = order[i].mult {
                    return Ok(fd.distribute_int_mult_add(m) as i32);
                }
                let sz = fd.size(vn1);
                let coef = coef1.wrapping_add(coef2) & calc_mask(sz);
                let newcoeff = fd.new_constant(sz, coef);
                let zero = fd.new_constant(sz, 0);
                fd.op_set_input(order[i - 1].op, zero, order[i - 1].slot);
                if coef == 0 {
                    fd.op_set_input(order[i].op, newcoeff, order[i].slot);
                } else {
                    let pc = fd.op(order[i].op).addr();
                    let nextop = fd.new_op(2, pc);
                    let v2 = fd.new_unique_out(sz, nextop);
                    fd.op_set_opcode(nextop, Opcode::IntMult);
                    fd.op_set_input(nextop, vn1, 0);
                    fd.op_set_input(nextop, newcoeff, 1);
                    fd.op_insert_before(nextop, order[i].op);
                    fd.op_set_input(order[i].op, v2, order[i].slot);
                }
                return Ok(1);
            }
            i += 1;
        }
    }
    let mut coef: u64 = 0;
    let mut nonzero = 0;
    let mut lastconst = 0;
    let mut j = order.len();
    while j > i {
        j -= 1;
        if order[j].mult.is_some() {
            continue;
        }
        let val = fd.off(order[j].vn);
        if val != 0 {
            nonzero += 1;
            coef = coef.wrapping_add(val);
            lastconst = j;
        }
    }
    if nonzero <= 1 {
        return Ok(0);
    }
    let sz = fd.size(order[lastconst].vn);
    coef &= calc_mask(sz);
    for e in &order[lastconst + 1..] {
        if e.mult.is_none() {
            let z = fd.new_constant(sz, 0);
            fd.op_set_input(e.op, z, e.slot);
        }
    }
    let c = fd.new_constant(sz, coef);
    fd.op_set_input(order[lastconst].op, c, order[lastconst].slot);
    Ok(1)
}

fn select_cse(fd: &mut Funcdata, op: OpId) -> Result<i32> {
    let vn = fd.inp(op, 0);
    let opc = fd.code(op);
    let mut list = Vec::new();
    for &other in &fd.vn(vn).descend {
        if fd.code(other) != opc {
            continue;
        }
        let hash = fd.get_cse_hash(other);
        if hash == 0 {
            continue;
        }
        list.push((hash, other));
    }
    if list.len() <= 1 {
        return Ok(0);
    }
    let out = fd.cse_eliminate_list(&mut list);
    Ok(!out.is_empty() as i32)
}

/// The folded constant of `RuleAddMultCollapse`, keeping equate markup.
fn fold_constant(
    fd: &mut Funcdata,
    opc: Opcode,
    c0: VarnodeId,
    c1: VarnodeId,
) -> Result<VarnodeId> {
    let sz = fd.size(c0);
    let val = crate::opbehavior::evaluate_binary(opc, sz, sz, fd.off(c0), fd.off(c1))
        .map_err(|e| format!("{e:?}"))?;
    let newvn = fd.new_constant(sz, val);
    if fd.vn(c0).mapentry.is_some() {
        fd.copy_symbol_if_valid(newvn, c0);
    } else if fd.vn(c1).mapentry.is_some() {
        fd.copy_symbol_if_valid(newvn, c1);
    }
    Ok(newvn)
}

fn add_mult_collapse(fd: &mut Funcdata, op: OpId) -> Result<i32> {
    let opc = fd.code(op);
    let c0 = fd.inp(op, 1);
    if !fd.is_const(c0) {
        return Ok(0);
    }
    let Some(subop) = fd.def(fd.inp(op, 0)) else {
        return Ok(0);
    };
    if fd.code(subop) != opc {
        return Ok(0);
    }
    let c1 = fd.inp(subop, 1);
    if !fd.is_const(c1) {
        if opc != Opcode::IntAdd {
            return Ok(0);
        }
        for i in 0..2 {
            let othervn = fd.inp(subop, i);
            if fd.is_const(othervn) || fd.vn(othervn).is_free() {
                continue;
            }
            let sub2 = fd.inp(subop, 1 - i);
            let Some(baseop) = fd.def(sub2) else { continue };
            if fd.code(baseop) != Opcode::IntAdd {
                continue;
            }
            let c1 = fd.inp(baseop, 1);
            if !fd.is_const(c1) {
                continue;
            }
            let basevn = fd.inp(baseop, 0);
            if !fd.vn(basevn).is_spacebase() || !fd.vn(basevn).is_input() {
                continue;
            }
            let newvn = fold_constant(fd, opc, c0, c1)?;
            let pc = fd.op(op).addr();
            let newop = fd.new_op(2, pc);
            fd.op_set_opcode(newop, Opcode::IntAdd);
            let newout = fd.new_unique_out(fd.size(c0), newop);
            fd.op_set_input(newop, basevn, 0);
            fd.op_set_input(newop, newvn, 1);
            fd.op_insert_before(newop, op);
            fd.op_set_input(op, newout, 0);
            fd.op_set_input(op, othervn, 1);
            return Ok(1);
        }
        return Ok(0);
    }
    let sub2 = fd.inp(subop, 0);
    if fd.vn(sub2).is_free() {
        return Ok(0);
    }
    let newvn = fold_constant(fd, opc, c0, c1)?;
    fd.op_set_input(op, newvn, 1);
    fd.op_set_input(op, sub2, 0);
    Ok(1)
}

fn sub_zext(fd: &mut Funcdata, op: OpId) -> Result<i32> {
    let subvn = fd.inp(op, 0);
    let Some(subop) = fd.def(subvn) else {
        return Ok(0);
    };
    let outsize = fd.size(fd.outp(op));
    if fd.code(subop) == Opcode::SubPiece {
        let basevn = fd.inp(subop, 0);
        if fd.vn(basevn).is_free() || fd.size(basevn) != outsize || fd.size(basevn) > 8 {
            return Ok(0);
        }
        if fd.off(fd.inp(subop, 1)) != 0 {
            if fd.vn(subvn).lone_descend() != Some(op) {
                return Ok(0);
            }
            let newvn = fd.new_unique(fd.size(basevn));
            let constvn = fd.inp(subop, 1);
            let right = fd.off(constvn).wrapping_mul(8);
            fd.op_set_input(op, newvn, 0);
            fd.op_set_opcode(subop, Opcode::IntRight);
            let c = fd.new_constant(fd.size(constvn), right);
            fd.op_set_input(subop, c, 1);
            fd.op_set_output(subop, newvn)?;
        } else {
            fd.op_set_input(op, basevn, 0);
        }
        let val = calc_mask(fd.size(subvn));
        let c = fd.new_constant(fd.size(basevn), val);
        fd.op_set_opcode(op, Opcode::IntAnd);
        fd.op_insert_input(op, c, 1);
        return Ok(1);
    }
    if fd.code(subop) == Opcode::IntRight {
        let shiftop = subop;
        if !fd.is_const(fd.inp(shiftop, 1)) {
            return Ok(0);
        }
        let midvn = fd.inp(shiftop, 0);
        let Some(subop) = fd.def(midvn) else {
            return Ok(0);
        };
        if fd.code(subop) != Opcode::SubPiece {
            return Ok(0);
        }
        let basevn = fd.inp(subop, 0);
        if fd.vn(basevn).is_free() || fd.size(basevn) != outsize {
            return Ok(0);
        }
        if fd.vn(midvn).lone_descend() != Some(shiftop) || fd.vn(subvn).lone_descend() != Some(op) {
            return Ok(0);
        }
        let mut val = calc_mask(fd.size(midvn));
        let mut sa = fd.off(fd.inp(shiftop, 1));
        val = val.wrapping_shr(sa as u32);
        sa = sa.wrapping_add(fd.off(fd.inp(subop, 1)).wrapping_mul(8));
        let newvn = fd.new_unique(fd.size(basevn));
        fd.op_set_input(op, newvn, 0);
        fd.op_set_input(shiftop, basevn, 0);
        let c = fd.new_constant(fd.size(fd.inp(shiftop, 1)), sa);
        fd.op_set_input(shiftop, c, 1);
        fd.op_set_output(shiftop, newvn)?;
        let m = fd.new_constant(fd.size(basevn), val);
        fd.op_set_opcode(op, Opcode::IntAnd);
        fd.op_insert_input(op, m, 1);
        return Ok(1);
    }
    Ok(0)
}

fn sub_cancel(fd: &mut Funcdata, op: OpId) -> Result<i32> {
    let base = fd.inp(op, 0);
    let Some(extop) = fd.def(base) else {
        return Ok(0);
    };
    let mut opc = fd.code(extop);
    if !matches!(opc, Opcode::IntZext | Opcode::IntSext | Opcode::IntAnd) {
        return Ok(0);
    }
    let offset = fd.off(fd.inp(op, 1)) as i32;
    let outsize = fd.size(fd.outp(op));
    if opc == Opcode::IntAnd {
        let cvn = fd.inp(extop, 1);
        if offset == 0 && fd.is_const(cvn) && fd.off(cvn) == calc_mask(outsize) {
            let thru = fd.inp(extop, 0);
            if !fd.vn(thru).is_free() {
                fd.op_set_input(op, thru, 0);
                return Ok(1);
            }
        }
        return Ok(0);
    }
    let insize = fd.size(base);
    let farinsize = fd.size(fd.inp(extop, 0));
    let mut thru;
    if offset == 0 {
        thru = fd.inp(extop, 0);
        if fd.vn(thru).is_free() {
            if fd.is_const(thru) && insize > 8 && outsize == farinsize {
                opc = Opcode::Copy;
                thru = fd.new_constant(fd.size(thru), fd.off(thru));
            } else {
                return Ok(0);
            }
        } else if outsize == farinsize {
            opc = Opcode::Copy;
        } else if outsize < farinsize {
            opc = Opcode::SubPiece;
        }
    } else if opc == Opcode::IntZext && farinsize <= offset {
        opc = Opcode::Copy;
        thru = fd.new_constant(outsize, 0);
    } else {
        return Ok(0);
    }
    fd.op_set_opcode(op, opc);
    fd.op_set_input(op, thru, 0);
    if opc != Opcode::SubPiece {
        fd.op_remove_input(op, 1);
    }
    Ok(1)
}

fn shift_sub(fd: &mut Funcdata, op: OpId) -> Result<i32> {
    let Some(shiftop) = fd.def(fd.inp(op, 0)) else {
        return Ok(0);
    };
    if fd.code(shiftop) != Opcode::IntLeft {
        return Ok(0);
    }
    let sa = fd.inp(shiftop, 1);
    if !fd.is_const(sa) {
        return Ok(0);
    }
    let n = fd.off(sa) as i32;
    if n & 7 != 0 {
        return Ok(0);
    }
    let mut c = fd.off(fd.inp(op, 1)) as i32;
    let vn = fd.inp(shiftop, 0);
    if fd.vn(vn).is_free() {
        return Ok(0);
    }
    let insize = fd.size(vn);
    let outsize = fd.size(fd.outp(op));
    c -= n / 8;
    if c < 0 || c + outsize > insize {
        return Ok(0);
    }
    fd.op_set_input(op, vn, 0);
    let k = fd.new_constant(fd.size(fd.inp(op, 1)), c as u64);
    fd.op_set_input(op, k, 1);
    Ok(1)
}

fn humpty_dumpty(fd: &mut Funcdata, op: OpId) -> Result<i32> {
    let (vn1, vn2) = (fd.inp(op, 0), fd.inp(op, 1));
    let (Some(sub1), Some(sub2)) = (fd.def(vn1), fd.def(vn2)) else {
        return Ok(0);
    };
    if fd.code(sub1) != Opcode::SubPiece || fd.code(sub2) != Opcode::SubPiece {
        return Ok(0);
    }
    let root = fd.inp(sub1, 0);
    if root != fd.inp(sub2, 0) {
        return Ok(0);
    }
    let pos1 = fd.off(fd.inp(sub1, 1));
    let pos2 = fd.off(fd.inp(sub2, 1));
    let (size1, size2) = (fd.size(vn1), fd.size(vn2));
    if pos1 != pos2.wrapping_add(size2 as u64) {
        return Ok(0);
    }
    if pos2 == 0 && size1 + size2 == fd.size(root) {
        fd.op_remove_input(op, 1);
        fd.op_set_input(op, root, 0);
        fd.op_set_opcode(op, Opcode::Copy);
    } else {
        fd.op_set_input(op, root, 0);
        let c = fd.new_constant(fd.size(fd.inp(sub2, 1)), pos2);
        fd.op_set_input(op, c, 1);
        fd.op_set_opcode(op, Opcode::SubPiece);
    }
    Ok(1)
}

fn dumpty_hump(fd: &mut Funcdata, op: OpId) -> Result<i32> {
    let base = fd.inp(op, 0);
    let Some(pieceop) = fd.def(base) else {
        return Ok(0);
    };
    if fd.code(pieceop) != Opcode::Piece {
        return Ok(0);
    }
    let mut offset = fd.off(fd.inp(op, 1)) as i32;
    let outsize = fd.size(fd.outp(op));
    let (vn1, vn2) = (fd.inp(pieceop, 0), fd.inp(pieceop, 1));
    let vn = if offset < fd.size(vn2) {
        if offset + outsize > fd.size(vn2) {
            return Ok(0);
        }
        vn2
    } else {
        offset -= fd.size(vn2);
        vn1
    };
    if fd.vn(vn).is_free() && !fd.is_const(vn) {
        return Ok(0);
    }
    if offset == 0 && outsize == fd.size(vn) {
        fd.op_set_opcode(op, Opcode::Copy);
        fd.op_remove_input(op, 1);
        fd.op_set_input(op, vn, 0);
    } else {
        fd.op_set_input(op, vn, 0);
        let c = fd.new_constant(4, offset as u64);
        fd.op_set_input(op, c, 1);
    }
    Ok(1)
}

fn sub_ext_comm(fd: &mut Funcdata, op: OpId) -> Result<i32> {
    let Some(extop) = fd.def(fd.inp(op, 0)) else {
        return Ok(0);
    };
    let ext = fd.code(extop);
    if ext != Opcode::IntZext && ext != Opcode::IntSext {
        return Ok(0);
    }
    let invn = fd.inp(extop, 0);
    if fd.vn(invn).is_free() {
        return Ok(0);
    }
    let subcut = fd.off(fd.inp(op, 1)) as i32;
    let outsize = fd.size(fd.outp(op));
    if outsize + subcut <= fd.size(invn) {
        fd.op_set_input(op, invn, 0);
        if fd.size(invn) == outsize {
            fd.op_remove_input(op, 1);
            fd.op_set_opcode(op, Opcode::Copy);
        }
        return Ok(1);
    }
    if subcut >= fd.size(invn) {
        return Ok(0);
    }
    let newvn = if subcut != 0 {
        let pc = fd.op(op).addr();
        let newop = fd.new_op(2, pc);
        fd.op_set_opcode(newop, Opcode::SubPiece);
        let nv = fd.new_unique_out(fd.size(invn) - subcut, newop);
        let c = fd.new_constant(fd.size(fd.inp(op, 1)), subcut as u64);
        fd.op_set_input(newop, c, 1);
        fd.op_set_input(newop, invn, 0);
        fd.op_insert_before(newop, op);
        nv
    } else {
        invn
    };
    fd.op_remove_input(op, 1);
    fd.op_set_opcode(op, ext);
    fd.op_set_input(op, newvn, 0);
    Ok(1)
}

/// `RuleSubCommute::shortenExtension`.
fn shorten_extension(fd: &mut Funcdata, extop: OpId, max_size: i32) -> VarnodeId {
    let orig = fd.outp(extop);
    let mut addr = fd.vn(orig).loc;
    if fd.addr_is_big_endian(&addr) {
        addr = fd.glb.spaces.add(&addr, (fd.size(orig) - max_size) as i64);
    }
    fd.op_unset_output(extop);
    fd.new_varnode_out(max_size, addr, extop)
}

/// `RuleSubCommute::cancelExtensions`.
fn cancel_extensions(
    fd: &mut Funcdata,
    longform: OpId,
    subop: OpId,
    mut e0: VarnodeId,
    mut e1: VarnodeId,
) -> bool {
    let outvn = fd.outp(longform);
    if fd.vn(outvn).lone_descend() != Some(subop) {
        return false;
    }
    let max_size;
    if fd.size(e0) == fd.size(e1) {
        max_size = fd.size(e0);
        if fd.vn(e0).is_free() || fd.vn(e1).is_free() {
            return false;
        }
    } else if fd.size(e0) < fd.size(e1) {
        max_size = fd.size(e1);
        if fd.vn(e1).is_free() {
            return false;
        }
        let l0 = fd.inp(longform, 0);
        if fd.vn(l0).lone_descend() != Some(longform) {
            return false;
        }
        let d = fd.def(l0).unwrap();
        e0 = shorten_extension(fd, d, max_size);
    } else {
        max_size = fd.size(e0);
        if fd.vn(e0).is_free() {
            return false;
        }
        let l1 = fd.inp(longform, 1);
        if fd.vn(l1).lone_descend() != Some(longform) {
            return false;
        }
        let d = fd.def(l1).unwrap();
        e1 = shorten_extension(fd, d, max_size);
    }
    fd.op_unset_output(longform);
    let out = fd.new_unique_out(max_size, longform);
    fd.op_set_input(longform, e0, 0);
    fd.op_set_input(longform, e1, 1);
    fd.op_set_input(subop, out, 0);
    true
}

fn sub_commute(fd: &mut Funcdata, op: OpId) -> Result<i32> {
    let base = fd.inp(op, 0);
    let Some(longform) = fd.def(base) else {
        return Ok(0);
    };
    let offset = fd.off(fd.inp(op, 1)) as i32;
    let outvn = fd.outp(op);
    if fd.vn(outvn).is_precis_lo() || fd.vn(outvn).is_precis_hi() {
        return Ok(0);
    }
    let insize = fd.size(base);
    let outsize = fd.size(outvn);
    let mut j: i64 = -1;
    match fd.code(longform) {
        Opcode::IntLeft => {
            j = 1;
            if offset != 0 {
                return Ok(0);
            }
            match fd.def(fd.inp(longform, 0)) {
                Some(d) if matches!(fd.code(d), Opcode::IntZext | Opcode::Piece) => {}
                _ => return Ok(0),
            }
        }
        opc @ (Opcode::IntRem | Opcode::IntDiv | Opcode::IntSRem | Opcode::IntSDiv) => {
            let ext = if matches!(opc, Opcode::IntRem | Opcode::IntDiv) {
                Opcode::IntZext
            } else {
                Opcode::IntSext
            };
            if offset != 0 {
                return Ok(0);
            }
            let Some(ext0) = fd.def(fd.inp(longform, 0)) else {
                return Ok(0);
            };
            if fd.code(ext0) != ext {
                return Ok(0);
            }
            let e0in = fd.inp(ext0, 0);
            let l1 = fd.inp(longform, 1);
            if let Some(ext1) = fd.def(l1) {
                if fd.code(ext1) != ext {
                    return Ok(0);
                }
                let e1in = fd.inp(ext1, 0);
                if fd.size(e1in) > outsize || fd.size(e0in) > outsize {
                    return Ok(cancel_extensions(fd, longform, op, e0in, e1in) as i32);
                }
            } else if fd.is_const(l1) && fd.size(e0in) <= outsize {
                let val = fd.off(l1);
                let mut small = val & calc_mask(outsize);
                if ext == Opcode::IntSext {
                    small = sign_extend_size(small, outsize, insize);
                }
                if val != small {
                    return Ok(0);
                }
            } else {
                return Ok(0);
            }
        }
        Opcode::IntAdd => {
            if offset != 0 || fd.vn(fd.inp(longform, 0)).is_spacebase() {
                return Ok(0);
            }
        }
        Opcode::IntMult => {
            if offset != 0 {
                return Ok(0);
            }
        }
        Opcode::IntNegate | Opcode::IntXor | Opcode::IntAnd | Opcode::IntOr => {}
        _ => return Ok(0),
    }
    if fd.vn(base).lone_descend() != Some(op) {
        return Ok(0);
    }
    if offset == 0 {
        if let Some(next) = fd.vn(outvn).lone_descend() {
            if fd.code(next) == Opcode::IntZext && fd.size(fd.outp(next)) == insize {
                return Ok(0);
            }
        }
    }
    let mut last_in: Option<VarnodeId> = None;
    let mut new_vn: Option<VarnodeId> = None;
    let pc = fd.op(op).addr();
    for i in 0..fd.op(longform).num_input() {
        let vn = fd.inp(longform, i);
        if i as i64 != j {
            match new_vn {
                Some(nv) if last_in == Some(vn) => fd.op_set_input(longform, nv, i),
                _ => {
                    let newsub = fd.new_op(2, pc);
                    fd.op_set_opcode(newsub, Opcode::SubPiece);
                    let nv = fd.new_unique_out(outsize, newsub);
                    fd.op_set_input(longform, nv, i);
                    fd.op_set_input(newsub, vn, 0);
                    let c = fd.new_constant(4, offset as u64);
                    fd.op_set_input(newsub, c, 1);
                    fd.op_insert_before(newsub, longform);
                    new_vn = Some(nv);
                }
            }
        }
        last_in = Some(vn);
    }
    fd.op_set_output(longform, outvn)?;
    fd.op_destroy(op);
    Ok(1)
}

fn indirect_collapse(fd: &mut Funcdata, op: OpId) -> Result<i32> {
    let in1 = fd.inp(op, 1);
    if fd.space(fd.vn(in1).loc.space).kind != SpaceType::Iop {
        return Ok(0);
    }
    let Some(indop) = fd.iop_target(in1) else {
        return Ok(0);
    };
    if !fd.op(indop).is_dead() {
        let out = fd.outp(op);
        if fd.code(indop) == Opcode::Copy {
            let vn1 = fd.outp(indop);
            let res = fd.vn_characterize_overlap(vn1, out);
            if res > 0 {
                if res == 2 {
                    fd.op_uninsert(op);
                    fd.op_set_input(op, vn1, 0);
                    fd.op_remove_input(op, 1);
                    fd.op_set_opcode(op, Opcode::Copy);
                    fd.op_insert_after(op, indop);
                    return Ok(1);
                }
                if fd.vn_contains(vn1, out) == 0 {
                    let (a, b) = (fd.vn(vn1), fd.vn(out));
                    let trunc = if fd.space(a.loc.space).is_big_endian() {
                        a.loc
                            .offset
                            .wrapping_add(a.size as u64)
                            .wrapping_sub(b.loc.offset.wrapping_add(b.size as u64))
                    } else {
                        b.loc.offset.wrapping_sub(a.loc.offset)
                    };
                    fd.op_uninsert(op);
                    fd.op_set_input(op, vn1, 0);
                    let c = fd.new_constant(4, trunc);
                    fd.op_set_input(op, c, 1);
                    fd.op_set_opcode(op, Opcode::SubPiece);
                    fd.op_insert_after(op, indop);
                    return Ok(1);
                }
                let pc = fd.op(indop).addr();
                fd.warning("Ignoring partial resolution of indirect", pc);
                return Ok(0);
            }
        } else if fd.vn(out).flags & vf::NOLOCALALIAS != 0 {
            if fd.op(op).is_indirect_creation() || fd.op(op).no_indirect_collapse() {
                return Ok(0);
            }
        } else if fd.op(indop).flags & of::SPACEBASE_PTR != 0 {
            // Store guards are not ported, so no STORE has one and this
            // case keeps the INDIRECT, as Ghidra does without a guard.
            if fd.code(indop) == Opcode::Store {
                return Ok(0);
            }
        } else {
            return Ok(0);
        }
    }
    let (out, in0) = (fd.outp(op), fd.inp(op, 0));
    fd.total_replace(out, in0);
    fd.op_destroy(op);
    Ok(1)
}

fn multi_collapse(fd: &mut Funcdata, op: OpId) -> Result<i32> {
    let n = fd.op(op).num_input();
    for i in 0..n {
        if !fd.vn(fd.inp(op, i)).is_heritage_known() {
            return Ok(0);
        }
    }
    let mut func_eq = false;
    let mut nofunc = false;
    let mut defcopyr: Option<VarnodeId> = None;
    let mut matchlist: Vec<VarnodeId> = (0..n).map(|i| fd.inp(op, i)).collect();
    for &c in &matchlist {
        match fd.def(c) {
            Some(d) if fd.code(d) == Opcode::MultiEqual => {}
            _ => {
                defcopyr = Some(c);
                break;
            }
        }
    }
    let mut success = true;
    let out = fd.outp(op);
    let mut marked: std::collections::HashSet<VarnodeId> = std::collections::HashSet::new();
    marked.insert(out);
    let mut skiplist = vec![out];
    let mut j = 0;
    while j < matchlist.len() {
        let copyr = matchlist[j];
        j += 1;
        if marked.contains(&copyr) {
            continue;
        }
        match defcopyr {
            None => {
                defcopyr = Some(copyr);
                match fd.def(copyr) {
                    Some(d) => {
                        if fd.code(d) == Opcode::MultiEqual {
                            nofunc = true;
                        }
                    }
                    None => nofunc = true,
                }
            }
            Some(d) if d == copyr => continue,
            Some(d) => {
                if !nofunc && crate::expression::functional_equality(fd, d, copyr) {
                    func_eq = true;
                    continue;
                }
                match fd.def(copyr) {
                    Some(newop) if fd.code(newop) == Opcode::MultiEqual => {
                        skiplist.push(copyr);
                        marked.insert(copyr);
                        for i in 0..fd.op(newop).num_input() {
                            matchlist.push(fd.inp(newop, i));
                        }
                    }
                    _ => {
                        success = false;
                        break;
                    }
                }
            }
        }
        if matchlist.len() > 100000 {
            return Err("MULTIEQUAL collapse runs away".into());
        }
    }
    if !success {
        return Ok(0);
    }
    let defcopyr = defcopyr.unwrap();
    for &copyr in &skiplist {
        let op = fd.def(copyr).unwrap();
        if func_eq {
            let bl = fd.op(op).parent.unwrap();
            let earliest = fd.earliest_use(bl, fd.outp(op));
            let newop = fd.def(defcopyr).unwrap();
            let mut substitute = None;
            for i in 0..fd.op(newop).num_input() {
                let invn = fd.inp(newop, i);
                if !fd.is_const(invn) {
                    substitute = fd.cse_find_in_block(newop, invn, bl, earliest);
                    break;
                }
            }
            if let Some(sub) = substitute {
                let so = fd.outp(sub);
                fd.total_replace(copyr, so);
                fd.op_destroy(op);
            } else {
                let needs_reinsert = fd.code(op) == Opcode::MultiEqual;
                let parms: Vec<VarnodeId> = (0..fd.op(newop).num_input())
                    .map(|i| fd.inp(newop, i))
                    .collect();
                fd.op_set_all_input(op, &parms);
                let opc = fd.code(newop);
                fd.op_set_opcode(op, opc);
                if needs_reinsert {
                    fd.op_uninsert(op);
                    fd.op_insert_begin(op, bl);
                }
            }
        } else {
            fd.total_replace(copyr, defcopyr);
            fd.op_destroy(op);
        }
    }
    Ok(1)
}

/// `sign_extend(val, sizein, sizeout)` of address.cc: extend from
/// `sizein` bytes to `sizeout` bytes.
fn sign_extend_size(val: u64, sizein: i32, sizeout: i32) -> u64 {
    sign_extend(val, sizein, sizeout)
}
