// Ported from Ghidra 12.0.3's fspec.cc (the FuncCallSpecs methods that edit
// the function: stack placeholders, checking and building parameters and
// return values from trials) (Apache-2.0); see third_party/ghidra/NOTICE.
//! Recovering a call's parameters and return value from its trials.

use crate::address::*;
use crate::funcdata::{Funcdata, Result};
use crate::funcdata_varnode::AncestorRealistic;
use crate::ir::*;
use crate::varmap::AliasChecker;
use repx_core::pcode::Opcode;

impl Funcdata {
    /// As `FuncCallSpecs::createPlaceholder`.
    pub fn create_placeholder(&mut self, k: usize, spacebase: SpaceId) {
        let op = self.qlst[k].op;
        let slot = self.op(op).num_input();
        let loadval = self.op_stack_load(spacebase, 0, 1, op, None, false);
        self.op_insert_input(op, loadval, slot);
        // setStackPlaceholderSlot
        self.qlst[k].stack_placeholder_slot = slot as i32;
        if self.qlst[k].is_input_active {
            self.qlst[k].activeinput.set_placeholder_slot();
        }
        self.vn_mut(loadval).addlflags |= vaf::SPACEBASE_PLACEHOLDER;
    }

    /// As `FuncCallSpecs::abortSpacebaseRelative`.
    pub fn abort_spacebase_relative(&mut self, k: usize) {
        let slot = self.qlst[k].stack_placeholder_slot;
        if slot < 0 {
            return;
        }
        let op = self.qlst[k].op;
        let vn = self.inp(op, slot as usize);
        self.op_remove_input(op, slot as usize);
        // clearStackPlaceholderSlot
        self.qlst[k].stack_placeholder_slot = -1;
        if self.qlst[k].is_input_active {
            self.qlst[k].activeinput.free_placeholder_slot();
        }
        let v = self.vn(vn);
        if v.has_no_descend()
            && self.space(v.loc.space).kind == SpaceType::Internal
            && v.is_written()
        {
            let d = v.def.unwrap();
            self.op_destroy(d);
        }
    }

    /// As `FuncCallSpecs::resolveSpacebaseRelative`.
    pub fn resolve_spacebase_relative(&mut self, k: usize, phvn: VarnodeId) -> Result<()> {
        let def = self.def(phvn).ok_or("placeholder without a definition")?;
        let refvn = self.inp(def, 0);
        let spacebase = self.vn(refvn).loc.space;
        if self.space(spacebase).kind != SpaceType::Spacebase {
            self.warning_header("This function may have set the stack pointer");
        }
        self.qlst[k].stackoffset = self.off(refvn);
        let slot = self.qlst[k].stack_placeholder_slot;
        let op = self.qlst[k].op;
        if slot >= 0 && self.op(op).get_in(slot as usize) == Some(phvn) {
            self.abort_spacebase_relative(k);
            return Ok(());
        }
        let glb = self.glb.clone();
        if self.qlst[k].is_input_locked(&glb) {
            let slot = self
                .op(op)
                .slot(phvn)
                .ok_or("placeholder not read by the call")? as i32
                - 1;
            if slot < 0 || slot as usize >= self.qlst[k].proto.num_params(&glb) {
                return Err("Stack placeholder does not line up with locked parameter".into());
            }
            let param = self.qlst[k].proto.get_param(&glb, slot as usize).unwrap();
            if param.addr.space != spacebase && self.space(spacebase).kind == SpaceType::Spacebase {
                return Err("Stack placeholder does not match locked space".into());
            }
            let so = self.qlst[k].stackoffset.wrapping_sub(param.addr.offset);
            self.qlst[k].stackoffset = self.space(spacebase).wrap_offset(so);
            return Ok(());
        }
        Err("Unresolved stack placeholder".into())
    }

    /// As `FuncCallSpecs::checkInputTrialUse`.
    pub fn check_input_trial_use(&mut self, k: usize, aliascheck: &mut AliasChecker) -> Result<()> {
        let op = self.qlst[k].op;
        if self.op(op).is_dead() {
            return Err("Function call in dead code".into());
        }
        let glb = self.glb.clone();
        let maxancestor = glb.options.borrow().trim_recurse_max;
        let mut callee_pop = false;
        let mut expop = 0;
        if let Some(m) = self.qlst[k].proto.model {
            callee_pop = glb.models[m].extrapop == crate::fspec::EXTRAPOP_UNKNOWN;
            if callee_pop {
                expop = self.qlst[k].proto.extrapop;
                if expop == crate::fspec::EXTRAPOP_UNKNOWN || expop <= 4 {
                    callee_pop = false;
                }
            }
        }
        for i in 0..self.qlst[k].activeinput.trial.len() {
            let mut trial = self.qlst[k].activeinput.trial[i].clone();
            if trial.is_checked() {
                continue;
            }
            let slot = trial.slot as usize;
            let vn = self.inp(op, slot);
            if self.space(self.vn(vn).loc.space).kind == SpaceType::Spacebase {
                let local_ok = {
                    let m = self.funcp.model.unwrap_or(glb.default_model);
                    glb.models[m].localrange.in_range(&self.vn(vn).loc, 1)
                };
                if aliascheck.has_local_alias(self, vn) || !local_ok {
                    trial.mark_no_use();
                } else if callee_pop {
                    if (trial.addr.offset as i64 + (trial.size - 1) as i64) < expop as i64 {
                        trial.mark_active();
                    } else {
                        trial.mark_no_use();
                    }
                } else if AncestorRealistic::new(self).execute(op, slot, &mut trial, false) {
                    if self.ancestor_op_use(maxancestor, vn, op, &mut trial, 0, 0) {
                        trial.mark_active();
                    } else {
                        trial.mark_inactive();
                    }
                } else {
                    trial.mark_no_use();
                }
            } else if AncestorRealistic::new(self).execute(op, slot, &mut trial, true) {
                if self.ancestor_op_use(maxancestor, vn, op, &mut trial, 0, 0) {
                    trial.mark_active();
                    if trial.has_cond_exe_effect() {
                        self.qlst[k].activeinput.needsfinalcheck = true;
                    }
                } else {
                    trial.mark_inactive();
                }
            } else if self.vn(vn).is_input() {
                trial.mark_inactive();
            } else {
                trial.mark_no_use();
            }
            let defnouse = trial.is_definitely_not_used();
            self.qlst[k].activeinput.trial[i] = trial;
            if defnouse {
                let c = self.new_constant(self.size(vn), 0);
                self.op_set_input(op, c, slot);
            }
        }
        Ok(())
    }

    /// As `FuncCallSpecs::finalInputCheck`.
    pub fn final_input_check(&mut self, k: usize) {
        let op = self.qlst[k].op;
        for i in 0..self.qlst[k].activeinput.trial.len() {
            let mut trial = self.qlst[k].activeinput.trial[i].clone();
            if !trial.is_active() || !trial.has_cond_exe_effect() {
                continue;
            }
            let slot = trial.slot as usize;
            if !AncestorRealistic::new(self).execute(op, slot, &mut trial, false) {
                trial.mark_no_use();
            }
            self.qlst[k].activeinput.trial[i] = trial;
        }
    }

    /// As `FuncCallSpecs::buildInputFromTrials`.
    pub fn build_input_from_trials(&mut self, k: usize) -> Result<()> {
        let glb = self.glb.clone();
        let op = self.qlst[k].op;
        let mut newparam = vec![self.inp(op, 0)];
        if self.qlst[k].proto.is_dotdotdot() && self.qlst[k].is_input_locked(&glb) {
            let m = self.qlst[k].proto.model.unwrap_or(glb.default_model);
            self.qlst[k]
                .activeinput
                .sort_fixed_position(&glb.models[m].input);
        }
        for i in 0..self.qlst[k].activeinput.trial.len() {
            let t = self.qlst[k].activeinput.trial[i].clone();
            if !t.is_used() {
                continue;
            }
            let sz = t.size;
            let spc = t.addr.space;
            let mut off = t.addr.offset;
            let mut isspacebase = false;
            if self.space(spc).kind == SpaceType::Spacebase {
                isspacebase = true;
                off = self
                    .space(spc)
                    .wrap_offset(self.qlst[k].stackoffset.wrapping_add(off));
            }
            let vn = if t.is_unref() {
                self.new_varnode(sz, Address::new(spc, off))
            } else {
                let mut vn = self.inp(op, t.slot as usize);
                if self.size(vn) > sz {
                    let pc = self.op(op).addr();
                    let newop = self.new_op(2, pc);
                    let a = if glb.big_endian {
                        glb.spaces
                            .add(&self.vn(vn).loc, (self.size(vn) - sz) as i64)
                    } else {
                        self.vn(vn).loc
                    };
                    let outvn = self.new_varnode_out(sz, a, newop);
                    self.op_set_opcode(newop, Opcode::SubPiece);
                    self.op_set_input(newop, vn, 0);
                    let c = self.new_constant(1, 0);
                    self.op_set_input(newop, c, 1);
                    self.op_insert_before(newop, op);
                    vn = outvn;
                }
                vn
            };
            newparam.push(vn);
            if isspacebase {
                let w = glb.symboltab.borrow_mut().mark_not_mapped(
                    &glb,
                    self.localmap,
                    spc,
                    off,
                    sz,
                    true,
                );
                if let Some(w) = w {
                    self.warning_header(&w);
                }
            }
        }
        self.op_set_all_input(op, &newparam);
        self.qlst[k].activeinput.delete_unused_trials();
        Ok(())
    }

    /// As `FuncCallSpecs::collectOutputTrialVarnodes`.
    fn collect_output_trial_varnodes(&mut self, k: usize) -> Result<Vec<Option<VarnodeId>>> {
        let op = self.qlst[k].op;
        if self.op(op).output.is_some() {
            return Err("Output of call was determined prematurely".into());
        }
        let glb = self.glb.clone();
        let mut trialvn = vec![None; self.qlst[k].activeoutput.trial.len()];
        let mut indop = self.previous_op(op);
        while let Some(io) = indop {
            if self.code(io) != Opcode::Indirect {
                break;
            }
            if self.op(io).is_indirect_creation() {
                let vn = self.outp(io);
                let (a, s) = (self.vn(vn).loc, self.size(vn));
                let index = self.qlst[k].activeoutput.which_trial(&glb, &a, s);
                if index >= 0 {
                    trialvn[index as usize] = Some(vn);
                    let t = &mut self.qlst[k].activeoutput.trial[index as usize];
                    t.addr = a;
                    t.size = s;
                }
            }
            indop = self.previous_op(io);
        }
        Ok(trialvn)
    }

    /// As `FuncCallSpecs::checkOutputTrialUse`.
    pub fn check_output_trial_use(&mut self, k: usize) -> Result<Vec<Option<VarnodeId>>> {
        let trialvn = self.collect_output_trial_varnodes(k)?;
        for (i, tv) in trialvn.iter().enumerate() {
            let t = &mut self.qlst[k].activeoutput.trial[i];
            if t.is_checked() {
                return Err("Output trial has been checked prematurely".into());
            }
            if tv.is_some() {
                t.mark_active();
            } else {
                t.mark_inactive();
            }
        }
        Ok(trialvn)
    }

    /// As `FuncCallSpecs::buildOutputFromTrials`.
    pub fn build_output_from_trials(
        &mut self,
        k: usize,
        trialvn: &[Option<VarnodeId>],
    ) -> Result<()> {
        let mut finalvn: Vec<VarnodeId> = Vec::new();
        for t in &self.qlst[k].activeoutput.trial {
            if !t.is_used() {
                break;
            }
            match trialvn.get(t.slot as usize - 1).copied().flatten() {
                Some(v) => finalvn.push(v),
                None => return Err("Output trial without a varnode".into()),
            }
        }
        self.qlst[k].activeoutput.delete_unused_trials();
        let num = self.qlst[k].activeoutput.trial.len();
        if num == 0 {
            return Ok(());
        }
        let op = self.qlst[k].op;
        let mut deletedops = Vec::new();
        if num == 1 {
            let finaloutvn = finalvn[0];
            deletedops.push(self.def(finaloutvn).unwrap());
            self.op_set_output(op, finaloutvn)?;
        } else if num == 2 {
            let (hivn, lovn) = if self.qlst[k].activeoutput.join_reverse {
                (finalvn[0], finalvn[1])
            } else {
                (finalvn[1], finalvn[0])
            };
            if self.flags & crate::funcdata::ff::DOUBLE_PRECIS_ON != 0 {
                self.vn_mut(lovn).flags |= vf::PRECISLO;
                self.vn_mut(hivn).flags |= vf::PRECISHI;
            }
            deletedops.push(self.def(hivn).unwrap());
            deletedops.push(self.def(lovn).unwrap());
            match self.find_preexisting_whole(hivn, lovn) {
                None => {
                    let glb = self.glb.clone();
                    let hi = VarnodeData {
                        space: self.vn(hivn).loc.space,
                        offset: self.vn(hivn).loc.offset,
                        size: self.size(hivn) as u32,
                    };
                    let lo = VarnodeData {
                        space: self.vn(lovn).loc.space,
                        offset: self.vn(lovn).loc.offset,
                        size: self.size(lovn) as u32,
                    };
                    let joinaddr = glb.construct_join_address(hi, lo);
                    let total = self.size(hivn) + self.size(lovn);
                    let finaloutvn = self.new_varnode(total, joinaddr);
                    self.op_set_output(op, finaloutvn)?;
                    let pc = self.op(op).addr();
                    let sublo = self.new_op(2, pc);
                    self.op_set_opcode(sublo, Opcode::SubPiece);
                    self.op_set_input(sublo, finaloutvn, 0);
                    let c0 = self.new_constant(4, 0);
                    self.op_set_input(sublo, c0, 1);
                    self.op_set_output(sublo, lovn)?;
                    self.op_insert_after(sublo, op);
                    let subhi = self.new_op(2, pc);
                    self.op_set_opcode(subhi, Opcode::SubPiece);
                    self.op_set_input(subhi, finaloutvn, 0);
                    let c1 = self.new_constant(4, self.size(lovn) as u64);
                    self.op_set_input(subhi, c1, 1);
                    self.op_set_output(subhi, hivn)?;
                    self.op_insert_after(subhi, op);
                }
                Some(whole) => {
                    deletedops.push(self.def(whole).unwrap());
                    self.op_set_output(op, whole)?;
                }
            }
        } else {
            return Ok(());
        }
        for dop in deletedops {
            let in0 = self.op(dop).get_in(0);
            let in1 = self.op(dop).get_in(1);
            self.op_destroy(dop);
            if let Some(v) = in0 {
                self.delete_varnode(v);
            }
            if let Some(v) = in1 {
                self.delete_varnode(v);
            }
        }
        Ok(())
    }

    /// As `FuncCallSpecs::findPreexistingWhole`.
    fn find_preexisting_whole(&self, vn1: VarnodeId, vn2: VarnodeId) -> Option<VarnodeId> {
        let op1 = self.vn(vn1).lone_descend()?;
        let op2 = self.vn(vn2).lone_descend()?;
        if op1 != op2 || self.code(op1) != Opcode::Piece {
            return None;
        }
        self.op(op1).output
    }
}
