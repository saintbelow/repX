// Ported from Ghidra 12.0.3's expression.hh and expression.cc, with
// funcdata_op.cc's CSE routines (cseFindInBlock, cseElimination,
// cseEliminateList, distributeIntMultAdd) and block.cc's
// BlockBasic::earliestUse (Apache-2.0); see third_party/ghidra/NOTICE.
//! Expressions: terms of additive expressions in their canonical order,
//! functional equality of two values, and common sub-expressions.

use crate::address::calc_mask;
use crate::funcdata::Funcdata;
use crate::ir::*;
use repx_core::pcode::Opcode;

/// A term of an additive expression (`AdditiveEdge`).
#[derive(Clone, Copy, Debug)]
pub struct AdditiveEdge {
    /// The op reading the term.
    pub op: OpId,
    pub slot: usize,
    pub vn: VarnodeId,
    /// The constant multiplier applied to the term, if any.
    pub mult: Option<OpId>,
}

/// The terms of the additive expression rooted at `root`, sorted as
/// `TermOrder::collect` then `sortTerms` leave them.
pub fn term_order(fd: &Funcdata, root: OpId) -> Vec<AdditiveEdge> {
    let mut terms = Vec::new();
    let mut opstack = vec![root];
    let mut multstack: Vec<Option<OpId>> = vec![None];
    while let Some(curop) = opstack.pop() {
        let multop = multstack.pop().flatten();
        for i in 0..fd.op(curop).num_input() {
            let curvn = fd.inp(curop, i);
            let edge = AdditiveEdge {
                op: curop,
                slot: i,
                vn: curvn,
                mult: multop,
            };
            let Some(subop) = fd.def(curvn) else {
                terms.push(edge);
                continue;
            };
            if fd.vn(curvn).lone_descend().is_none() {
                terms.push(edge);
                continue;
            }
            if fd.code(subop) != Opcode::IntAdd {
                if fd.code(subop) == Opcode::IntMult && fd.is_const(fd.inp(subop, 1)) {
                    if let Some(addop) = fd.def(fd.inp(subop, 0)) {
                        if fd.code(addop) == Opcode::IntAdd
                            && fd.vn(fd.outp(addop)).lone_descend().is_some()
                        {
                            opstack.push(addop);
                            multstack.push(Some(subop));
                            continue;
                        }
                    }
                }
                terms.push(edge);
                continue;
            }
            opstack.push(subop);
            multstack.push(multop);
        }
    }
    crate::cppsort::sort(&mut terms, |a, b| fd.term_order(a.vn, b.vn) == -1);
    terms
}

/// `functionalEqualityLevel0`.
fn level0(fd: &Funcdata, a: VarnodeId, b: VarnodeId) -> i32 {
    if a == b {
        return 0;
    }
    if fd.size(a) != fd.size(b) {
        return -1;
    }
    if fd.is_const(a) {
        if fd.is_const(b) {
            return if fd.off(a) == fd.off(b) { 0 } else { -1 };
        }
        return -1;
    }
    if fd.vn(a).is_free() || fd.vn(b).is_free() {
        return -1;
    }
    1
}

/// As `functionalEqualityLevel`: 0 when the two values are equal, 1 or 2
/// when one or two pairs of inputs still need matching (left in `res1`
/// and `res2`), -1 when they differ.
pub fn functional_equality_level(
    fd: &Funcdata,
    vn1: VarnodeId,
    vn2: VarnodeId,
    res1: &mut [VarnodeId; 2],
    res2: &mut [VarnodeId; 2],
) -> i32 {
    let testval = level0(fd, vn1, vn2);
    if testval != 1 {
        return testval;
    }
    let (Some(op1), Some(op2)) = (fd.def(vn1), fd.def(vn2)) else {
        return -1;
    };
    let opc = fd.code(op1);
    if opc != fd.code(op2) {
        return -1;
    }
    let mut num = fd.op(op1).num_input();
    if num != fd.op(op2).num_input() {
        return -1;
    }
    if fd.op(op1).is_marker() || fd.op(op2).is_call() {
        return -1;
    }
    if opc == Opcode::Load && fd.op(op1).addr() != fd.op(op2).addr() {
        return -1;
    }
    if num >= 3 {
        if opc != Opcode::PtrAdd {
            return -1;
        }
        if fd.off(fd.inp(op1, 2)) != fd.off(fd.inp(op2, 2)) {
            return -1;
        }
        num = 2;
    }
    if num == 0 {
        return -1;
    }
    for i in 0..num {
        res1[i] = fd.inp(op1, i);
        res2[i] = fd.inp(op2, i);
    }
    let testval = level0(fd, res1[0], res2[0]);
    if testval == 0 {
        if num == 1 {
            return 0;
        }
        let t = level0(fd, res1[1], res2[1]);
        if t == 0 {
            return 0;
        }
        if t < 0 {
            return -1;
        }
        res1[0] = res1[1];
        res2[0] = res2[1];
        return 1;
    }
    if num == 1 {
        return testval;
    }
    let testval2 = level0(fd, res1[1], res2[1]);
    if testval2 == 0 {
        return testval;
    }
    let unmatchsize = if testval == 1 && testval2 == 1 { 2 } else { -1 };
    if !fd.op(op1).is_commutative() {
        return unmatchsize;
    }
    let comm1 = level0(fd, res1[0], res2[1]);
    let comm2 = level0(fd, res1[1], res2[0]);
    if comm1 == 0 && comm2 == 0 {
        return 0;
    }
    if comm1 < 0 || comm2 < 0 {
        return unmatchsize;
    }
    if comm1 == 0 {
        res1[0] = res1[1];
        return 1;
    }
    if comm2 == 0 {
        res2[0] = res2[1];
        return 1;
    }
    if unmatchsize == 2 {
        return 2;
    }
    res2.swap(0, 1);
    2
}

/// As `functionalEquality`.
pub fn functional_equality(fd: &Funcdata, a: VarnodeId, b: VarnodeId) -> bool {
    let mut r1 = [a; 2];
    let mut r2 = [b; 2];
    functional_equality_level(fd, a, b, &mut r1, &mut r2) == 0
}

impl Funcdata {
    /// As `BlockBasic::earliestUse`: the first op of `bl` reading `vn`.
    pub fn earliest_use(&self, bl: BlockId, vn: VarnodeId) -> Option<OpId> {
        let mut res: Option<OpId> = None;
        for &op in &self.vn(vn).descend {
            if self.op(op).parent != Some(bl) {
                continue;
            }
            match res {
                None => res = Some(op),
                Some(r) => {
                    if self.op(op).order < self.op(r).order {
                        res = Some(op);
                    }
                }
            }
        }
        res
    }

    /// As `Funcdata::cseFindInBlock`.
    pub fn cse_find_in_block(
        &self,
        op: OpId,
        vn: VarnodeId,
        bl: BlockId,
        earliest: Option<OpId>,
    ) -> Option<OpId> {
        for &res in &self.vn(vn).descend {
            if res == op || self.op(res).parent != Some(bl) {
                continue;
            }
            if let Some(e) = earliest {
                if self.op(e).order < self.op(res).order {
                    continue;
                }
            }
            let Some(out2) = self.op(res).output else {
                continue;
            };
            let Some(out1) = self.op(op).output else {
                continue;
            };
            let mut b1 = [out1; 2];
            let mut b2 = [out2; 2];
            if functional_equality_level(self, out1, out2, &mut b1, &mut b2) == 0 {
                return Some(res);
            }
        }
        None
    }

    /// As `Funcdata::isHeritaged`.
    pub fn is_heritaged_vn(&self, vn: VarnodeId) -> bool {
        self.heritage.find_pass(&self.glb, &self.vn(vn).loc) >= 0
    }

    /// As `Funcdata::cseElimination`: keep one of two identical ops.
    pub fn cse_elimination(&mut self, op1: OpId, op2: OpId) -> OpId {
        let (p1, p2) = (self.op(op1).parent.unwrap(), self.op(op2).parent.unwrap());
        let replace = if p1 == p2 {
            if self.op(op1).order < self.op(op2).order {
                op1
            } else {
                op2
            }
        } else {
            let common = self.find_common_block(p1, p2).unwrap_or(p1);
            if common == p1 {
                op1
            } else if common == p2 {
                op2
            } else {
                let n = self.op(op1).num_input();
                let stop = self.block_stop(common);
                let r = self.new_op(n, stop);
                let opc = self.code(op1);
                self.op_set_opcode(r, opc);
                let out1 = self.outp(op1);
                let (sz, addr) = (self.size(out1), self.vn(out1).loc);
                self.new_varnode_out(sz, addr, r);
                for i in 0..n {
                    let v = self.inp(op1, i);
                    if self.is_const(v) {
                        let c = self.new_constant(self.size(v), self.off(v));
                        self.op_set_input(r, c, i);
                    } else {
                        self.op_set_input(r, v, i);
                    }
                }
                self.op_insert_end(r, common);
                r
            }
        };
        if replace != op1 {
            let (a, b) = (self.outp(op1), self.outp(replace));
            self.total_replace(a, b);
            self.op_destroy(op1);
        }
        if replace != op2 {
            let (a, b) = (self.outp(op2), self.outp(replace));
            self.total_replace(a, b);
            self.op_destroy(op2);
        }
        replace
    }

    /// As `Funcdata::cseEliminateList`: the outputs of the ops kept.
    pub fn cse_eliminate_list(&mut self, list: &mut [(u32, OpId)]) -> Vec<VarnodeId> {
        let mut outlist = Vec::new();
        if list.is_empty() {
            return outlist;
        }
        list.sort_by_key(|a| a.0);
        for k in 1..list.len() {
            if list[k - 1].0 != list[k].0 {
                continue;
            }
            let (op1, op2) = (list[k - 1].1, list[k].1);
            if self.op(op1).is_dead() || self.op(op2).is_dead() || !self.is_cse_match(op1, op2) {
                continue;
            }
            let ok1 = self
                .op(op1)
                .output
                .map_or(true, |v| self.is_heritaged_vn(v));
            let ok2 = self
                .op(op2)
                .output
                .map_or(true, |v| self.is_heritaged_vn(v));
            if ok1 && ok2 {
                let res = self.cse_elimination(op1, op2);
                if let Some(o) = self.op(res).output {
                    outlist.push(o);
                }
            }
        }
        outlist
    }

    /// As `Funcdata::distributeIntMultAdd`.
    pub fn distribute_int_mult_add(&mut self, op: OpId) -> bool {
        let Some(addop) = self.def(self.inp(op, 0)) else {
            return false;
        };
        let (vn0, vn1) = (self.inp(addop, 0), self.inp(addop, 1));
        if self.vn(vn0).is_free() && !self.is_const(vn0) {
            return false;
        }
        if self.vn(vn1).is_free() && !self.is_const(vn1) {
            return false;
        }
        let coeff = self.off(self.inp(op, 1));
        let sz = self.size(self.outp(op));
        let pc = self.op(op).addr();
        let mk = |fd: &mut Funcdata, v: VarnodeId| -> VarnodeId {
            if fd.is_const(v) {
                let val = coeff.wrapping_mul(fd.off(v)) & calc_mask(sz);
                fd.new_constant(sz, val)
            } else {
                let n = fd.new_op(2, pc);
                fd.op_set_opcode(n, Opcode::IntMult);
                let out = fd.new_unique_out(sz, n);
                fd.op_set_input(n, v, 0);
                let c = fd.new_constant(sz, coeff);
                fd.op_set_input(n, c, 1);
                fd.op_insert_before(n, op);
                out
            }
        };
        let n0 = mk(self, vn0);
        let n1 = mk(self, vn1);
        self.op_set_input(op, n0, 0);
        self.op_set_input(op, n1, 1);
        self.op_set_opcode(op, Opcode::IntAdd);
        true
    }
}

/// `BooleanMatch` results.
pub mod bm {
    pub const SAME: i32 = 1;
    pub const COMPLEMENTARY: i32 = 2;
    pub const UNCORRELATED: i32 = 3;
}

/// `BooleanMatch::varnodeSame`.
fn varnode_same(fd: &Funcdata, a: VarnodeId, b: VarnodeId) -> bool {
    if a == b {
        return true;
    }
    fd.is_const(a) && fd.is_const(b) && fd.off(a) == fd.off(b)
}

/// `BooleanMatch::sameOpComplement`.
fn same_op_complement(fd: &Funcdata, b1: OpId, b2: OpId) -> bool {
    let opc = fd.code(b1);
    if opc != Opcode::IntSLess && opc != Opcode::IntLess {
        return false;
    }
    let constslot = if fd.is_const(fd.inp(b1, 1)) { 1 } else { 0 };
    if !fd.is_const(fd.inp(b1, constslot)) || !fd.is_const(fd.inp(b2, 1 - constslot)) {
        return false;
    }
    if !varnode_same(fd, fd.inp(b1, 1 - constslot), fd.inp(b2, constslot)) {
        return false;
    }
    let mut val1 = fd.off(fd.inp(b1, constslot));
    let mut val2 = fd.off(fd.inp(b2, 1 - constslot));
    if constslot != 0 {
        std::mem::swap(&mut val1, &mut val2);
    }
    if val1.wrapping_add(1) != val2 {
        return false;
    }
    if val2 == 0 && opc == Opcode::IntLess {
        return false;
    }
    if opc == Opcode::IntSLess {
        let sz = fd.size(fd.inp(b1, constslot));
        if crate::address::signbit_negative(val2, sz) && !crate::address::signbit_negative(val1, sz)
        {
            return false;
        }
    }
    true
}

/// As `BooleanMatch::evaluate`.
pub fn boolean_match(fd: &Funcdata, vn1: VarnodeId, vn2: VarnodeId, depth: i32) -> i32 {
    use bm::*;
    let flip = |r: i32| match r {
        SAME => COMPLEMENTARY,
        COMPLEMENTARY => SAME,
        x => x,
    };
    if vn1 == vn2 {
        return SAME;
    }
    let op1 = fd.def(vn1);
    if let Some(o) = op1 {
        if fd.code(o) == Opcode::BoolNegate {
            return flip(boolean_match(fd, fd.inp(o, 0), vn2, depth));
        }
    }
    let Some(op2) = fd.def(vn2) else {
        return UNCORRELATED;
    };
    if fd.code(op2) == Opcode::BoolNegate {
        return flip(boolean_match(fd, vn1, fd.inp(op2, 0), depth));
    }
    let Some(op1) = op1 else {
        return UNCORRELATED;
    };
    if !fd.op(op1).is_bool_output() || !fd.op(op2).is_bool_output() {
        return UNCORRELATED;
    }
    let (opc1, opc2) = (fd.code(op1), fd.code(op2));
    let logic = |o: Opcode| matches!(o, Opcode::BoolAnd | Opcode::BoolOr | Opcode::BoolXor);
    if depth != 0 && logic(opc1) {
        if logic(opc2)
            && (opc1 == opc2
                || (opc1 == Opcode::BoolAnd && opc2 == Opcode::BoolOr)
                || (opc1 == Opcode::BoolOr && opc2 == Opcode::BoolAnd))
        {
            let mut pair1 = boolean_match(fd, fd.inp(op1, 0), fd.inp(op2, 0), depth - 1);
            let pair2 = if pair1 == UNCORRELATED {
                pair1 = boolean_match(fd, fd.inp(op1, 0), fd.inp(op2, 1), depth - 1);
                if pair1 == UNCORRELATED {
                    return UNCORRELATED;
                }
                boolean_match(fd, fd.inp(op1, 1), fd.inp(op2, 0), depth - 1)
            } else {
                boolean_match(fd, fd.inp(op1, 1), fd.inp(op2, 1), depth - 1)
            };
            if pair2 == UNCORRELATED {
                return UNCORRELATED;
            }
            if opc1 == opc2 {
                if pair1 == SAME && pair2 == SAME {
                    return SAME;
                } else if opc1 == Opcode::BoolXor {
                    if pair1 == COMPLEMENTARY && pair2 == COMPLEMENTARY {
                        return SAME;
                    }
                    return COMPLEMENTARY;
                }
            } else if pair1 == COMPLEMENTARY && pair2 == COMPLEMENTARY {
                return COMPLEMENTARY;
            }
        }
    } else {
        if opc1 == opc2 {
            let n = fd.op(op1).num_input();
            let same_op = (0..n).all(|i| {
                i < fd.op(op2).num_input() && varnode_same(fd, fd.inp(op1, i), fd.inp(op2, i))
            });
            if same_op {
                return SAME;
            }
            if same_op_complement(fd, op1, op2) {
                return COMPLEMENTARY;
            }
            return UNCORRELATED;
        }
        let Some((f, reorder)) = crate::ruleaction::get_booleanflip(opc2) else {
            return UNCORRELATED;
        };
        if opc1 != f {
            return UNCORRELATED;
        }
        let slot2 = if reorder { 1 } else { 0 };
        if fd.op(op1).num_input() < 2 || fd.op(op2).num_input() < 2 {
            return UNCORRELATED;
        }
        if !varnode_same(fd, fd.inp(op1, 0), fd.inp(op2, slot2)) {
            return UNCORRELATED;
        }
        if !varnode_same(fd, fd.inp(op1, 1), fd.inp(op2, 1 - slot2)) {
            return UNCORRELATED;
        }
        return COMPLEMENTARY;
    }
    UNCORRELATED
}

/// Up to two terms of an additive expression, with its constant
/// (`AddExpression`).
#[derive(Default)]
pub struct AddExpression {
    constval: u64,
    terms: Vec<(VarnodeId, u64)>,
}

impl AddExpression {
    fn add(&mut self, vn: VarnodeId, coeff: u64) {
        if self.terms.len() < 2 {
            self.terms.push((vn, coeff));
        }
    }

    fn gather(&mut self, fd: &Funcdata, vn: VarnodeId, mut coeff: u64, mut depth: i32) {
        if fd.is_const(vn) {
            self.constval =
                self.constval.wrapping_add(coeff.wrapping_mul(fd.off(vn))) & calc_mask(fd.size(vn));
            return;
        }
        if let Some(op) = fd.def(vn) {
            if fd.code(op) == Opcode::IntAdd {
                if !fd.is_const(fd.inp(op, 1)) {
                    depth -= 1;
                }
                if depth >= 0 {
                    self.gather(fd, fd.inp(op, 0), coeff, depth);
                    self.gather(fd, fd.inp(op, 1), coeff, depth);
                    return;
                }
            } else if fd.code(op) == Opcode::IntMult && fd.is_const(fd.inp(op, 1)) {
                coeff = coeff.wrapping_mul(fd.off(fd.inp(op, 1))) & calc_mask(fd.size(vn));
                self.gather(fd, fd.inp(op, 0), coeff, depth);
                return;
            }
        }
        self.add(vn, coeff);
    }

    /// As `gatherTwoTermsSubtract`.
    pub fn two_terms_subtract(fd: &Funcdata, a: VarnodeId, b: VarnodeId) -> AddExpression {
        let mut e = AddExpression::default();
        let depth = if fd.is_const(a) || fd.is_const(b) {
            1
        } else {
            0
        };
        e.gather(fd, a, 1, depth);
        e.gather(fd, b, calc_mask(fd.size(b)), depth);
        e
    }

    /// As `gatherTwoTermsAdd`.
    pub fn two_terms_add(fd: &Funcdata, a: VarnodeId, b: VarnodeId) -> AddExpression {
        let mut e = AddExpression::default();
        let depth = if fd.is_const(a) || fd.is_const(b) {
            1
        } else {
            0
        };
        e.gather(fd, a, 1, depth);
        e.gather(fd, b, 1, depth);
        e
    }

    /// As `gatherTwoTermsRoot`.
    pub fn two_terms_root(fd: &Funcdata, root: VarnodeId) -> AddExpression {
        let mut e = AddExpression::default();
        e.gather(fd, root, 1, 1);
        e
    }

    /// As `AddExpression::isEquivalent`.
    pub fn is_equivalent(&self, fd: &Funcdata, op2: &AddExpression) -> bool {
        let term_eq = |a: (VarnodeId, u64), b: (VarnodeId, u64)| {
            a.1 == b.1 && functional_equality(fd, a.0, b.0)
        };
        if self.constval != op2.constval || self.terms.len() != op2.terms.len() {
            return false;
        }
        match self.terms.len() {
            1 => term_eq(self.terms[0], op2.terms[0]),
            2 => {
                (term_eq(self.terms[0], op2.terms[0]) && term_eq(self.terms[1], op2.terms[1]))
                    || (term_eq(self.terms[0], op2.terms[1])
                        && term_eq(self.terms[1], op2.terms[0]))
            }
            _ => false,
        }
    }
}
