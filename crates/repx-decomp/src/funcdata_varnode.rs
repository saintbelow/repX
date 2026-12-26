// Ported from Ghidra 12.0.3's funcdata_varnode.cc (onlyOpUse,
// ancestorOpUse, checkCallDoubleUse and AncestorRealistic), funcdata.cc
// (findSpacebaseInput, newSpacebasePtr), funcdata_op.cc (createStackRef,
// opStackLoad, opBoolNegate) and expression.cc (TraverseNode)
// (Apache-2.0); see third_party/ghidra/NOTICE.
//! The tests parameter recovery runs on a trial: does the value reach the
//! call or return only to be used there, and does it come from somewhere
//! a parameter realistically could.

use crate::address::*;
use crate::fspec::ParamTrial;
use crate::funcdata::Funcdata;
use crate::ir::*;
use repx_core::pcode::Opcode;
use std::collections::HashSet;

/// `TraverseNode` flags.
pub mod tn {
    pub const ACTIONALT: u32 = 1;
    pub const INDIRECT: u32 = 2;
    pub const INDIRECTALT: u32 = 4;
    pub const LSB_TRUNCATED: u32 = 8;
    pub const CONCAT_HIGH: u32 = 0x10;
}

impl Funcdata {
    /// As `TraverseNode::isAlternatePathValid`.
    pub fn is_alternate_path_valid(&self, mut vn: VarnodeId, flags: u32) -> bool {
        if flags & (tn::INDIRECT | tn::INDIRECTALT) == tn::INDIRECT {
            return true;
        }
        if flags & (tn::INDIRECT | tn::INDIRECTALT) == tn::INDIRECTALT {
            return false;
        }
        if flags & tn::ACTIONALT != 0 {
            return true;
        }
        if self.vn(vn).lone_descend().is_none() {
            return false;
        }
        let Some(mut op) = self.def(vn) else {
            return true;
        };
        let mut guard = 0;
        while self.op(op).is_incidental_copy() && self.code(op) == Opcode::Copy {
            vn = self.inp(op, 0);
            if self.vn(vn).lone_descend().is_none() {
                return false;
            }
            match self.def(vn) {
                Some(d) => op = d,
                None => return true,
            }
            guard += 1;
            if guard > 10000 {
                return false;
            }
        }
        !self.op(op).is_marker()
    }

    /// As `Funcdata::checkCallDoubleUse`.
    fn check_call_double_use(
        &self,
        opmatch: OpId,
        op: OpId,
        vn: VarnodeId,
        fl: u32,
        trial: &ParamTrial,
    ) -> bool {
        let j = match self.op(op).slot(vn) {
            Some(j) => j,
            None => return false,
        };
        if j == 0 {
            return false;
        }
        let (Some(fc), Some(matchfc)) = (self.call_specs_of(op), self.call_specs_of(opmatch))
        else {
            return false;
        };
        if self.code(op) == self.code(opmatch) {
            let isdirect = self.code(opmatch) == Opcode::Call;
            let same = if isdirect {
                self.qlst[matchfc].entryaddress == self.qlst[fc].entryaddress
            } else {
                self.inp(op, 0) == self.inp(opmatch, 0)
            };
            if same {
                if let Some(cur) = self.qlst[fc].activeinput.trial_for_input_varnode(j as i32) {
                    if cur.addr == trial.addr {
                        if self.op(op).parent == self.op(opmatch).parent {
                            if self.op(opmatch).order < self.op(op).order {
                                return true;
                            }
                        } else {
                            return true;
                        }
                    }
                }
            }
        }
        if self.qlst[fc].is_input_active {
            let Some(cur) = self.qlst[fc].activeinput.trial_for_input_varnode(j as i32) else {
                return true;
            };
            if cur.is_checked() {
                if cur.is_active() {
                    return false;
                }
            } else if self.is_alternate_path_valid(vn, fl) {
                return false;
            }
            return true;
        }
        false
    }

    /// As `Funcdata::onlyOpUse`.
    pub fn only_op_use(
        &self,
        invn: VarnodeId,
        opmatch: OpId,
        trial: &ParamTrial,
        main_flags: u32,
    ) -> bool {
        let mut varlist: Vec<(VarnodeId, u32)> = vec![(invn, main_flags)];
        let mut marked: HashSet<VarnodeId> = HashSet::new();
        marked.insert(invn);
        let mut res = true;
        let mut i = 0;
        while i < varlist.len() {
            let (vn, base_flags) = varlist[i];
            i += 1;
            for &op in &self.vn(vn).descend {
                if op == opmatch && self.op(op).get_in(trial.slot as usize) == Some(vn) {
                    continue;
                }
                let mut cur_flags = base_flags;
                match self.code(op) {
                    Opcode::Branch
                    | Opcode::CBranch
                    | Opcode::BranchInd
                    | Opcode::Load
                    | Opcode::Store => {
                        res = false;
                    }
                    Opcode::Call | Opcode::CallInd => {
                        if self.check_call_double_use(opmatch, op, vn, cur_flags, trial) {
                            continue;
                        }
                        res = false;
                    }
                    Opcode::Indirect => cur_flags |= tn::INDIRECTALT,
                    Opcode::Copy => {
                        let out = self.outp(op);
                        if self.space(self.vn(out).loc.space).kind != SpaceType::Internal
                            && !self.op(op).is_incidental_copy()
                            && !self.vn(vn).is_incidental_copy()
                        {
                            cur_flags |= tn::ACTIONALT;
                        }
                    }
                    Opcode::Return => {
                        if self.code(opmatch) == Opcode::Return {
                            if self.op(op).get_in(trial.slot as usize) == Some(vn) {
                                continue;
                            }
                        } else if self.activeoutput.is_some()
                            && self.inp(op, 0) != vn
                            && !self.is_alternate_path_valid(vn, cur_flags)
                        {
                            continue;
                        }
                        res = false;
                    }
                    Opcode::MultiEqual | Opcode::IntSext | Opcode::IntZext | Opcode::Cast => {}
                    Opcode::Piece => {
                        if self.inp(op, 0) == vn {
                            if cur_flags & tn::LSB_TRUNCATED != 0 {
                                continue;
                            }
                            cur_flags |= tn::CONCAT_HIGH;
                        }
                    }
                    Opcode::SubPiece => {
                        if self.off(self.inp(op, 1)) != 0 && cur_flags & tn::CONCAT_HIGH == 0 {
                            cur_flags |= tn::LSB_TRUNCATED;
                        }
                    }
                    _ => cur_flags |= tn::ACTIONALT,
                }
                if !res {
                    break;
                }
                if let Some(subvn) = self.op(op).output {
                    if self.vn(subvn).is_persist() {
                        res = false;
                        break;
                    }
                    if marked.insert(subvn) {
                        varlist.push((subvn, cur_flags));
                    }
                }
            }
            if !res {
                break;
            }
        }
        res
    }

    /// As `Funcdata::ancestorOpUse`.
    pub fn ancestor_op_use(
        &self,
        maxlevel: i32,
        invn: VarnodeId,
        op: OpId,
        trial: &mut ParamTrial,
        offset: i32,
        main_flags: u32,
    ) -> bool {
        let mut onpath = HashSet::new();
        self.ancestor_op_use_rec(maxlevel, invn, op, trial, offset, main_flags, &mut onpath)
    }

    #[allow(clippy::too_many_arguments)]
    fn ancestor_op_use_rec(
        &self,
        maxlevel: i32,
        invn: VarnodeId,
        op: OpId,
        trial: &mut ParamTrial,
        offset: i32,
        main_flags: u32,
        onpath: &mut HashSet<OpId>,
    ) -> bool {
        if maxlevel == 0 {
            return false;
        }
        let Some(def) = self.def(invn) else {
            if !self.vn(invn).is_input() || !self.vn(invn).is_type_lock() {
                return false;
            }
            return self.only_op_use(invn, op, trial, main_flags);
        };
        match self.code(def) {
            Opcode::Indirect => {
                if self.op(def).is_indirect_creation() {
                    return false;
                }
                return self.ancestor_op_use_rec(
                    maxlevel - 1,
                    self.inp(def, 0),
                    op,
                    trial,
                    offset,
                    main_flags | tn::INDIRECT,
                    onpath,
                );
            }
            Opcode::MultiEqual => {
                if onpath.contains(&def) {
                    return false;
                }
                onpath.insert(def);
                for i in 0..self.op(def).num_input() {
                    if self.ancestor_op_use_rec(
                        maxlevel - 1,
                        self.inp(def, i),
                        op,
                        trial,
                        offset,
                        main_flags,
                        onpath,
                    ) {
                        onpath.remove(&def);
                        return true;
                    }
                }
                onpath.remove(&def);
                return false;
            }
            Opcode::Copy => {
                let in0 = self.inp(def, 0);
                if self.space(self.vn(invn).loc.space).kind == SpaceType::Internal
                    || self.op(def).is_incidental_copy()
                    || self.vn(in0).is_incidental_copy()
                {
                    return self.ancestor_op_use_rec(
                        maxlevel - 1,
                        in0,
                        op,
                        trial,
                        offset,
                        main_flags,
                        onpath,
                    );
                }
            }
            Opcode::Piece => {
                if offset == 0 {
                    return self.ancestor_op_use_rec(
                        maxlevel - 1,
                        self.inp(def, 1),
                        op,
                        trial,
                        0,
                        main_flags,
                        onpath,
                    );
                }
                if offset == self.size(self.inp(def, 1)) {
                    return self.ancestor_op_use_rec(
                        maxlevel - 1,
                        self.inp(def, 0),
                        op,
                        trial,
                        0,
                        main_flags,
                        onpath,
                    );
                }
                return false;
            }
            Opcode::SubPiece => {
                let new_off = self.off(self.inp(def, 1)) as i32;
                let in0 = self.inp(def, 0);
                if new_off == 0 {
                    if let Some(remop) = self.def(in0) {
                        if matches!(self.code(remop), Opcode::IntRem | Opcode::IntSRem) {
                            trial.flags |= crate::fspec::pt::REM_FORMED;
                        }
                    }
                }
                if self.space(self.vn(invn).loc.space).kind == SpaceType::Internal
                    || self.op(def).is_incidental_copy()
                    || self.vn(in0).is_incidental_copy()
                    || self.vn_overlap(invn, in0) == new_off
                {
                    return self.ancestor_op_use_rec(
                        maxlevel - 1,
                        in0,
                        op,
                        trial,
                        offset + new_off,
                        main_flags,
                        onpath,
                    );
                }
            }
            Opcode::Call | Opcode::CallInd => return false,
            _ => {}
        }
        self.only_op_use(invn, op, trial, main_flags)
    }

    /// As `Funcdata::findSpacebaseInput`.
    pub fn find_spacebase_input(&self, spc: SpaceId) -> Option<VarnodeId> {
        let point = *self.space(spc).spacebase.first()?;
        self.find_input(point.size as i32, Address::new(point.space, point.offset))
    }

    /// As `Funcdata::newSpacebasePtr`.
    pub fn new_spacebase_ptr(&mut self, spc: SpaceId) -> VarnodeId {
        let point = self.space(spc).spacebase[0];
        self.new_varnode(point.size as i32, Address::new(point.space, point.offset))
    }

    /// As `Funcdata::createStackRef` (segmented stacks are not supported).
    pub fn create_stack_ref(
        &mut self,
        spc: SpaceId,
        off: u64,
        op: OpId,
        stackptr: Option<VarnodeId>,
        insertafter: bool,
    ) -> VarnodeId {
        let stackptr = match stackptr {
            Some(s) => s,
            None => self.new_spacebase_ptr(spc),
        };
        let addrsize = self.size(stackptr);
        let pc = self.op(op).addr();
        let addop = self.new_op(2, pc);
        self.op_set_opcode(addop, Opcode::IntAdd);
        let addout = self.new_unique_out(addrsize, addop);
        self.op_set_input(addop, stackptr, 0);
        let off = byte_to_address(off, self.space(spc).word_size);
        let c = self.new_constant(addrsize, off);
        self.op_set_input(addop, c, 1);
        if insertafter {
            self.op_insert_after(addop, op);
        } else {
            self.op_insert_before(addop, op);
        }
        addout
    }

    /// As `Funcdata::opStackLoad`.
    pub fn op_stack_load(
        &mut self,
        spc: SpaceId,
        off: u64,
        sz: i32,
        op: OpId,
        stackref: Option<VarnodeId>,
        insertafter: bool,
    ) -> VarnodeId {
        let addout = self.create_stack_ref(spc, off, op, stackref, insertafter);
        let pc = self.op(op).addr();
        let loadop = self.new_op(2, pc);
        self.op_set_opcode(loadop, Opcode::Load);
        let contain = self
            .space(spc)
            .contain
            .unwrap_or(self.glb.spaces.default_data);
        let sv = self.new_varnode_space(contain);
        self.op_set_input(loadop, sv, 0);
        self.op_set_input(loadop, addout, 1);
        let res = self.new_unique_out(sz, loadop);
        let adddef = self.vn(addout).def.unwrap();
        self.op_insert_after(loadop, adddef);
        res
    }

    /// As `Funcdata::opBoolNegate`.
    pub fn op_bool_negate(&mut self, vn: VarnodeId, op: OpId, insertafter: bool) -> VarnodeId {
        let pc = self.op(op).addr();
        let negateop = self.new_op(1, pc);
        self.op_set_opcode(negateop, Opcode::BoolNegate);
        let resvn = self.new_unique_out(1, negateop);
        self.op_set_input(negateop, vn, 0);
        if insertafter {
            self.op_insert_after(negateop, op);
        } else {
            self.op_insert_before(negateop, op);
        }
        resvn
    }
}

/// `AncestorRealistic` commands.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Cmd {
    EnterNode,
    PopSuccess,
    PopSolid,
    PopFail,
    PopFailkill,
}

const SEEN_SOLID0: u32 = 1;
const SEEN_SOLID1: u32 = 2;
const SEEN_KILL: u32 = 4;

#[derive(Clone, Copy, Debug)]
struct State {
    op: OpId,
    slot: usize,
    flags: u32,
    offset: i32,
}

impl State {
    fn solid_slot(&self) -> usize {
        if self.flags & SEEN_SOLID0 != 0 {
            0
        } else {
            1
        }
    }
    fn seen_solid(&self) -> bool {
        self.flags & (SEEN_SOLID0 | SEEN_SOLID1) != 0
    }
    fn seen_kill(&self) -> bool {
        self.flags & SEEN_KILL != 0
    }
}

/// As `AncestorRealistic`: does the value come from a realistic ancestor?
pub struct AncestorRealistic<'a> {
    fd: &'a Funcdata,
    stack: Vec<State>,
    marked: HashSet<VarnodeId>,
    multi_depth: i32,
    allow_failing_path: bool,
}

impl<'a> AncestorRealistic<'a> {
    pub fn new(fd: &'a Funcdata) -> AncestorRealistic<'a> {
        AncestorRealistic {
            fd,
            stack: Vec::new(),
            marked: HashSet::new(),
            multi_depth: 0,
            allow_failing_path: false,
        }
    }

    fn check_conditional_exe(&self, state: &State) -> bool {
        let fd = self.fd;
        let Some(bl) = fd.op(state.op).parent else {
            return false;
        };
        if fd.bl(bl).size_in() != 2 {
            return false;
        }
        let solid = fd.bl(bl).get_in(state.solid_slot());
        fd.bl(solid).size_out() == 1
    }

    fn enter_node(&mut self, trial: &mut ParamTrial) -> Cmd {
        let fd = self.fd;
        let state = *self.stack.last().unwrap();
        let state_vn = fd.inp(state.op, state.slot);
        if self.marked.contains(&state_vn) {
            return Cmd::PopSuccess;
        }
        let v = fd.vn(state_vn);
        if !v.is_written() {
            if v.is_input() {
                if v.is_unaffected() {
                    return Cmd::PopFail;
                }
                if v.is_persist() {
                    return Cmd::PopSuccess;
                }
                if !v.is_directwrite() {
                    return Cmd::PopFail;
                }
            }
            return Cmd::PopSuccess;
        }
        self.marked.insert(state_vn);
        let mut op = v.def.unwrap();
        let internal = |vn: VarnodeId| fd.space(fd.vn(vn).loc.space).kind == SpaceType::Internal;
        match fd.code(op) {
            Opcode::Indirect => {
                if fd.op(op).is_indirect_creation() {
                    trial.flags |= crate::fspec::pt::INDCREATE_FORMED;
                    let in0 = fd.vn(fd.inp(op, 0));
                    if in0.is_indirect_creation() && in0.is_constant() {
                        return Cmd::PopFailkill;
                    }
                    return Cmd::PopSuccess;
                }
                if !fd.op(op).is_indirect_store() {
                    if fd.vn(fd.outp(op)).is_return_address() {
                        return Cmd::PopFail;
                    }
                    if trial.is_killed_by_call() {
                        return Cmd::PopFail;
                    }
                }
                self.stack.push(State {
                    op,
                    slot: 0,
                    flags: 0,
                    offset: 0,
                });
                Cmd::EnterNode
            }
            Opcode::SubPiece => {
                let out = fd.outp(op);
                if internal(out)
                    || fd.op(op).is_incidental_copy()
                    || fd.vn(fd.inp(op, 0)).is_incidental_copy()
                    || fd.vn_overlap(out, fd.inp(op, 0)) == fd.off(fd.inp(op, 1)) as i32
                {
                    let offset = state.offset + fd.off(fd.inp(op, 1)) as i32;
                    self.stack.push(State {
                        op,
                        slot: 0,
                        flags: 0,
                        offset,
                    });
                    return Cmd::EnterNode;
                }
                let mut guard = 0;
                loop {
                    let vn = fd.inp(op, 0);
                    if !self.marked.contains(&vn)
                        && fd.vn(vn).is_input()
                        && (fd.vn(vn).is_unaffected() || !fd.vn(vn).is_directwrite())
                    {
                        return Cmd::PopFail;
                    }
                    match fd.def(vn) {
                        Some(d) if matches!(fd.code(d), Opcode::Copy | Opcode::SubPiece) => op = d,
                        _ => break,
                    }
                    guard += 1;
                    if guard > 10000 {
                        break;
                    }
                }
                Cmd::PopSolid
            }
            Opcode::Copy => {
                let out = fd.outp(op);
                let in0 = fd.inp(op, 0);
                if internal(out)
                    || fd.op(op).is_incidental_copy()
                    || fd.vn(in0).is_incidental_copy()
                    || fd.vn(out).loc == fd.vn(in0).loc
                {
                    self.stack.push(State {
                        op,
                        slot: 0,
                        flags: 0,
                        offset: 0,
                    });
                    return Cmd::EnterNode;
                }
                let mut vn = in0;
                let mut guard = 0;
                loop {
                    if !self.marked.contains(&vn)
                        && fd.vn(vn).is_input()
                        && !fd.vn(vn).is_directwrite()
                    {
                        return Cmd::PopFail;
                    }
                    if fd.op(op).addlflags & oaf::STORE_UNMAPPED != 0 {
                        return Cmd::PopFail;
                    }
                    let Some(d) = fd.def(vn) else { break };
                    op = d;
                    match fd.code(op) {
                        Opcode::Copy | Opcode::SubPiece => vn = fd.inp(op, 0),
                        Opcode::Piece => vn = fd.inp(op, 1),
                        _ => break,
                    }
                    guard += 1;
                    if guard > 10000 {
                        break;
                    }
                }
                Cmd::PopSolid
            }
            Opcode::MultiEqual => {
                self.multi_depth += 1;
                self.stack.push(State {
                    op,
                    slot: 0,
                    flags: 0,
                    offset: 0,
                });
                Cmd::EnterNode
            }
            Opcode::Piece => {
                if fd.size(state_vn) > trial.size {
                    let (s1, s0) = (fd.size(fd.inp(op, 1)), fd.size(fd.inp(op, 0)));
                    if state.offset == 0 && s1 <= trial.size {
                        self.stack.push(State {
                            op,
                            slot: 1,
                            flags: 0,
                            offset: 0,
                        });
                        return Cmd::EnterNode;
                    } else if state.offset == s1 && s0 <= trial.size {
                        self.stack.push(State {
                            op,
                            slot: 0,
                            flags: 0,
                            offset: 0,
                        });
                        return Cmd::EnterNode;
                    }
                    if fd.space(fd.vn(state_vn).loc.space).kind != SpaceType::Spacebase {
                        return Cmd::PopFail;
                    }
                }
                Cmd::PopSolid
            }
            _ => Cmd::PopSolid,
        }
    }

    fn upon_pop(&mut self, mut cmd: Cmd, trial: &mut ParamTrial) -> Cmd {
        let fd = self.fd;
        let n = self.stack.len();
        let state = self.stack[n - 1];
        if fd.code(state.op) == Opcode::MultiEqual {
            if cmd == Cmd::PopFail {
                self.multi_depth -= 1;
                self.stack.pop();
                return cmd;
            } else if cmd == Cmd::PopSolid
                && self.multi_depth == 1
                && fd.op(state.op).num_input() == 2
            {
                let s = state.slot;
                self.stack[n - 2].flags |= if s == 0 { SEEN_SOLID0 } else { SEEN_SOLID1 };
            } else if cmd == Cmd::PopFailkill {
                self.stack[n - 2].flags |= SEEN_KILL;
            }
            self.stack[n - 1].slot += 1;
            let state = self.stack[n - 1];
            if state.slot == fd.op(state.op).num_input() {
                let prev = self.stack[n - 2];
                if prev.seen_solid() {
                    cmd = Cmd::PopSuccess;
                    if prev.seen_kill() {
                        if self.allow_failing_path {
                            if !self.check_conditional_exe(&state) {
                                cmd = Cmd::PopFail;
                            } else {
                                trial.flags |= crate::fspec::pt::CONDEXE_EFFECT;
                            }
                        } else {
                            cmd = Cmd::PopFail;
                        }
                    }
                } else if prev.seen_kill() {
                    cmd = Cmd::PopFailkill;
                } else {
                    cmd = Cmd::PopSuccess;
                }
                self.multi_depth -= 1;
                self.stack.pop();
                return cmd;
            }
            Cmd::EnterNode
        } else {
            self.stack.pop();
            cmd
        }
    }

    /// As `AncestorRealistic::execute`.
    pub fn execute(
        &mut self,
        op: OpId,
        slot: usize,
        trial: &mut ParamTrial,
        allow_fail: bool,
    ) -> bool {
        let fd = self.fd;
        self.allow_failing_path = allow_fail;
        self.marked.clear();
        self.stack.clear();
        self.multi_depth = 0;
        if fd.vn(fd.inp(op, slot)).is_input() && !trial.has_cond_exe_effect() {
            return false;
        }
        let mut cmd = Cmd::EnterNode;
        self.stack.push(State {
            op,
            slot,
            flags: 0,
            offset: 0,
        });
        let mut guard = 0u64;
        while !self.stack.is_empty() {
            guard += 1;
            if guard > 5_000_000 {
                return false;
            }
            cmd = match cmd {
                Cmd::EnterNode => self.enter_node(trial),
                c => self.upon_pop(c, trial),
            };
        }
        match cmd {
            Cmd::PopSuccess => {
                trial.flags |= crate::fspec::pt::ANCESTOR_REALISTIC;
                true
            }
            Cmd::PopSolid => {
                trial.flags |=
                    crate::fspec::pt::ANCESTOR_REALISTIC | crate::fspec::pt::ANCESTOR_SOLID;
                true
            }
            _ => false,
        }
    }
}
