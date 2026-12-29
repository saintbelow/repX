// Ported from Ghidra 12.0.3's funcdata_block.cc (removing branches and
// blocks, splicing blocks), funcdata_varnode.cc's descend2Undef,
// funcdata.cc's deleteCallSpecs and block.cc's BlockBasic tests
// (isDoNothing, hasOnlyMarkers, unblockedMulti) (Apache-2.0); see
// third_party/ghidra/NOTICE.
//! Edits to the control-flow graph that keep the data flow sound.

use crate::block::*;
use crate::funcdata::{Funcdata, Result};
use crate::ir::*;
use repx_core::pcode::Opcode;

impl Funcdata {
    /// As `Funcdata::pushMultiequals`.
    pub fn push_multiequals(&mut self, bb: BlockId) -> Result<()> {
        if self.bl(bb).size_out() == 0 {
            return Ok(());
        }
        if self.bl(bb).size_out() > 1 {
            self.warning_header("push_multiequal on block with multiple outputs");
        }
        let outblock = self.bl(bb).get_out(0);
        let outblock_ind = self.bl(bb).get_out_rev_index(0) as usize;
        for origop in self.block_ops(bb) {
            if self.code(origop) != Opcode::MultiEqual {
                continue;
            }
            let origvn = self.outp(origop);
            if self.vn(origvn).has_no_descend() {
                continue;
            }
            let mut needreplace = false;
            let mut neednewunique = false;
            for &op in &self.vn(origvn).descend {
                if self.code(op) == Opcode::MultiEqual && self.op(op).parent == Some(outblock) {
                    let mut dead_edge = true;
                    for i in 0..self.op(op).num_input() {
                        if i == outblock_ind {
                            continue;
                        }
                        if self.inp(op, i) == origvn {
                            dead_edge = false;
                            break;
                        }
                    }
                    if dead_edge {
                        if self.vn(origvn).loc == self.vn(self.outp(op)).loc
                            && self.vn(origvn).is_addr_tied()
                        {
                            neednewunique = true;
                        }
                        continue;
                    }
                }
                needreplace = true;
                break;
            }
            if !needreplace {
                continue;
            }
            let size = self.size(origvn);
            let replacevn = if neednewunique {
                self.new_unique(size)
            } else {
                let a = self.vn(origvn).loc;
                self.new_varnode(size, a)
            };
            let mut branches = Vec::new();
            for i in 0..self.bl(outblock).size_in() {
                if self.bl(outblock).get_in(i) == bb {
                    branches.push(origvn);
                } else {
                    branches.push(replacevn);
                }
            }
            let st = self.block_start(outblock);
            let replaceop = self.new_op(branches.len(), st);
            self.op_set_opcode(replaceop, Opcode::MultiEqual);
            self.op_set_output(replaceop, replacevn)?;
            self.op_set_all_input(replaceop, &branches);
            self.op_insert_begin(replaceop, outblock);
            let desc = self.vn(origvn).descend.clone();
            for op in desc {
                for i in 0..self.op(op).num_input() {
                    if self.inp(op, i) != origvn {
                        continue;
                    }
                    if i == outblock_ind
                        && self.op(op).parent == Some(outblock)
                        && self.code(op) == Opcode::MultiEqual
                    {
                        continue;
                    }
                    self.op_set_input(op, replacevn, i);
                    break;
                }
            }
        }
        Ok(())
    }

    /// As `Funcdata::branchRemoveInternal`.
    pub fn branch_remove_internal(&mut self, bb: BlockId, num: usize) {
        if self.bl(bb).size_out() == 2 {
            if let Some(l) = self.last_op(bb) {
                self.op_destroy(l);
            }
        }
        let bbout = self.bl(bb).get_out(num);
        let blocknum = self.bl(bbout).get_in_index(bb);
        self.blocks.remove_edge(bb, bbout);
        for op in self.block_ops(bbout) {
            if self.code(op) != Opcode::MultiEqual {
                continue;
            }
            self.op_remove_input(op, blocknum as usize);
            self.op_zero_multi(op);
        }
    }

    /// As `Funcdata::removeBranch`.
    pub fn remove_branch(&mut self, bb: BlockId, num: usize) -> Result<()> {
        self.branch_remove_internal(bb, num);
        self.structure_reset()
    }

    /// As `Funcdata::descendantsOutside`.
    fn descendants_outside(&self, vn: VarnodeId) -> bool {
        self.vn(vn)
            .descend
            .iter()
            .any(|&op| self.op(op).parent.is_some_and(|p| !self.bl(p).is_dead()))
    }

    /// As `Funcdata::descend2Undef`.
    pub fn descend2_undef(&mut self, vn: VarnodeId) -> bool {
        let mut res = false;
        let sz = self.size(vn);
        let desc = self.vn(vn).descend.clone();
        for op in desc {
            let Some(p) = self.op(op).parent else {
                continue;
            };
            if self.bl(p).is_dead() {
                continue;
            }
            if self.bl(p).size_in() != 0 {
                res = true;
            }
            let Some(i) = self.op(op).slot(vn) else {
                continue;
            };
            let badconst = self.new_constant(sz, 0xBADDEF);
            match self.code(op) {
                Opcode::MultiEqual => {
                    let inbl = self.bl(p).get_in(i);
                    let st = self.block_start(inbl);
                    let copyop = self.new_op(1, st);
                    let inputvn = self.new_unique_out(sz, copyop);
                    self.op_set_opcode(copyop, Opcode::Copy);
                    self.op_set_input(copyop, badconst, 0);
                    self.op_insert_end(copyop, inbl);
                    self.op_set_input(op, inputvn, i);
                }
                Opcode::Indirect => {
                    let pc = self.op(op).addr();
                    let copyop = self.new_op(1, pc);
                    let inputvn = self.new_unique_out(sz, copyop);
                    self.op_set_opcode(copyop, Opcode::Copy);
                    self.op_set_input(copyop, badconst, 0);
                    self.op_insert_before(copyop, op);
                    self.op_set_input(op, inputvn, i);
                }
                _ => self.op_set_input(op, badconst, i),
            }
        }
        res
    }

    /// As `Funcdata::deleteCallSpecs`.
    pub fn delete_call_specs(&mut self, op: OpId) {
        if let Some(k) = self.qlst.iter().position(|q| q.op == op) {
            self.qlst.remove(k);
        }
    }

    /// As `Funcdata::blockRemoveInternal`.
    pub fn block_remove_internal(&mut self, bb: BlockId, unreachable: bool) -> Result<()> {
        if !unreachable {
            self.push_multiequals(bb)?;
            for i in 0..self.bl(bb).size_out() {
                let bbout = self.bl(bb).get_out(i);
                if self.bl(bbout).is_dead() {
                    continue;
                }
                let blocknum = self.bl(bbout).get_in_index(bb) as usize;
                for op in self.block_ops(bbout) {
                    if self.code(op) != Opcode::MultiEqual {
                        continue;
                    }
                    let deadvn = self.inp(op, blocknum);
                    self.op_remove_input(op, blocknum);
                    let deadop = self.def(deadvn);
                    match deadop {
                        Some(d)
                            if self.code(d) == Opcode::MultiEqual
                                && self.op(d).parent == Some(bb) =>
                        {
                            for j in 0..self.bl(bb).size_in() {
                                let v = self.inp(d, j);
                                let n = self.op(op).num_input();
                                self.op_insert_input(op, v, n);
                            }
                        }
                        _ => {
                            for _ in 0..self.bl(bb).size_in() {
                                let n = self.op(op).num_input();
                                self.op_insert_input(op, deadvn, n);
                            }
                        }
                    }
                    self.op_zero_multi(op);
                }
            }
        }
        self.blocks.remove_from_flow(bb);
        let mut desc_warning = false;
        for op in self.block_ops(bb) {
            if let Some(deadvn) = self.op(op).output {
                if unreachable {
                    let undef = self.descend2_undef(deadvn);
                    if undef && !desc_warning {
                        self.warning_header(
                            "Creating undefined varnodes in (possibly) reachable block",
                        );
                        desc_warning = true;
                    }
                }
                if self.descendants_outside(deadvn) {
                    return Err("Deleting op with descendants\n".into());
                }
            }
            if self.op(op).is_call() {
                self.delete_call_specs(op);
            }
            self.op_destroy(op);
        }
        let g = self.bblocks;
        self.blocks.remove_block(g, bb);
        Ok(())
    }

    /// As `Funcdata::removeDoNothingBlock`.
    pub fn remove_do_nothing_block(&mut self, bb: BlockId) -> Result<()> {
        if self.bl(bb).size_out() > 1 {
            return Err("Cannot delete a reachable block unless it has 1 out or less".into());
        }
        self.bl_mut(bb).flags |= F_DEAD;
        self.block_remove_internal(bb, false)?;
        self.structure_reset()
    }

    /// As `Funcdata::spliceBlockBasic`.
    pub fn splice_block_basic(&mut self, bl: BlockId) -> Result<()> {
        let mut outbl = None;
        if self.bl(bl).size_out() == 1 {
            let o = self.bl(bl).get_out(0);
            if self.bl(o).size_in() == 1 {
                outbl = Some(o);
            }
        }
        let Some(outbl) = outbl else {
            return Err("Cannot splice basic blocks".into());
        };
        if let Some(jumpop) = self.last_op(bl) {
            if self.op(jumpop).is_branch() {
                self.op_destroy(jumpop);
            }
        }
        if let Some(firstop) = self.first_op(outbl) {
            if self.code(firstop) == Opcode::MultiEqual {
                return Err("Splicing block with MULTIEQUAL".into());
            }
            self.op_mut(firstop).flags &= !of::STARTBASIC;
            // Move every op of outbl to the end of bl.
            let ops = self.block_ops(outbl);
            let tail = self.bl(bl).ops.tail;
            for &op in &ops {
                self.op_mut(op).parent = Some(bl);
            }
            match tail {
                Some(t) => {
                    self.op_mut(t).blk_next = Some(ops[0]);
                    self.op_mut(ops[0]).blk_prev = Some(t);
                }
                None => self.bl_mut(bl).ops.head = Some(ops[0]),
            }
            self.bl_mut(bl).ops.tail = Some(*ops.last().unwrap());
            self.bl_mut(bl).ops.len += ops.len();
            let ob = self.bl_mut(outbl);
            ob.ops.head = None;
            ob.ops.tail = None;
            ob.ops.len = 0;
            self.block_set_order_pub(bl);
        }
        // BlockBasic::mergeRange
        let other = self.bl(outbl).cover.ranges.clone();
        for r in other {
            self.bl_mut(bl).cover.insert(r.space, r.first, r.last);
        }
        let g = self.bblocks;
        self.blocks.splice_block(g, bl);
        self.structure_reset()
    }

    /// As `BlockBasic::hasOnlyMarkers`.
    pub fn has_only_markers(&self, bl: BlockId) -> bool {
        self.block_ops(bl)
            .into_iter()
            .all(|op| self.op(op).is_marker() || self.op(op).is_branch())
    }

    /// As `BlockBasic::isDoNothing`.
    pub fn is_do_nothing(&self, bl: BlockId) -> bool {
        let b = self.bl(bl);
        if b.size_out() != 1 || b.size_in() == 0 {
            return false;
        }
        for i in 0..b.size_in() {
            let sw = b.get_in(i);
            if !self.bl(sw).is_switch_out() {
                continue;
            }
            if self.bl(sw).size_out() > 1 && self.bl(b.get_out(0)).size_in() > 1 {
                return false;
            }
        }
        if let Some(l) = self.last_op(bl) {
            if self.code(l) == Opcode::BranchInd {
                return false;
            }
        }
        self.has_only_markers(bl)
    }

    /// As `BlockBasic::unblockedMulti`.
    pub fn unblocked_multi(&self, this: BlockId, outslot: usize) -> bool {
        let blout = self.bl(this).get_out(outslot);
        let mut redund = Vec::new();
        for i in 0..self.bl(this).size_in() {
            let bl = self.bl(this).get_in(i);
            for j in 0..self.bl(bl).size_out() {
                if self.bl(bl).get_out(j) == blout {
                    redund.push(bl);
                }
            }
        }
        if redund.is_empty() {
            return true;
        }
        for multiop in self.block_ops(blout) {
            if self.code(multiop) != Opcode::MultiEqual {
                continue;
            }
            for &bl in &redund {
                let vnredund = self.inp(multiop, self.bl(blout).get_in_index(bl) as usize);
                let mut vnremove = self.inp(multiop, self.bl(blout).get_in_index(this) as usize);
                if let Some(other) = self.def(vnremove) {
                    if self.code(other) == Opcode::MultiEqual && self.op(other).parent == Some(this)
                    {
                        vnremove = self.inp(other, self.bl(this).get_in_index(bl) as usize);
                    }
                }
                if vnremove != vnredund {
                    return false;
                }
            }
        }
        true
    }
}
