// Ported from Ghidra 12.0.3's flow.hh, flow.cc and funcdata.cc's
// PcodeEmitFd and followFlow (Apache-2.0); see third_party/ghidra/NOTICE.
//! Following control flow from a function's entry: translating each
//! instruction reached into p-code ops, then cutting them into basic
//! blocks.
//!
//! Jump tables (jumptable.cc) are not ported yet: an indirect jump is left
//! for later recovery, and the function is flagged so callers know.

use crate::address::*;
use crate::block::*;
use crate::fspec::FuncCallSpecs;
use crate::funcdata::{ff, Funcdata, Result};
use crate::ir::*;
use crate::translate::TranslateError;
use repx_core::pcode::Opcode;
use std::collections::BTreeMap;

// FlowInfo flags.
pub const IGNORE_OUTOFBOUNDS: u32 = 1;
pub const IGNORE_UNIMPLEMENTED: u32 = 2;
pub const ERROR_OUTOFBOUNDS: u32 = 4;
pub const ERROR_UNIMPLEMENTED: u32 = 8;
pub const ERROR_REINTERPRETED: u32 = 0x10;
pub const ERROR_TOOMANYINSTRUCTIONS: u32 = 0x20;
pub const UNIMPLEMENTED_PRESENT: u32 = 0x40;
pub const BADDATA_PRESENT: u32 = 0x80;
pub const OUTOFBOUNDS_PRESENT: u32 = 0x100;
pub const REINTERPRETED_PRESENT: u32 = 0x200;
pub const TOOMANYINSTRUCTIONS_PRESENT: u32 = 0x400;
pub const POSSIBLE_UNREACHABLE: u32 = 0x1000;
pub const FLOW_FORINLINE: u32 = 0x2000;
pub const RECORD_JUMPLOADS: u32 = 0x4000;

/// Flow override kinds (`Override::BRANCH` …).
pub mod ovr {
    pub const NONE: u32 = 0;
    pub const BRANCH: u32 = 1;
    pub const CALL: u32 = 2;
    pub const CALL_RETURN: u32 = 3;
    pub const RETURN: u32 = 4;
}

#[derive(Clone, Copy, Debug)]
struct VisitStat {
    seqnum: SeqNum,
    size: i32,
}

/// The state of following flow (`FlowInfo`).
pub struct FlowInfo {
    flags: u32,
    baddr: Address,
    eaddr: Address,
    minaddr: Address,
    maxaddr: Address,
    addrlist: Vec<Address>,
    tablelist: Vec<OpId>,
    unprocessed: Vec<Address>,
    visited: BTreeMap<Address, VisitStat>,
    block_edge1: Vec<OpId>,
    block_edge2: Vec<OpId>,
    insn_count: u32,
    insn_max: u32,
}

impl FlowInfo {
    pub fn new(fd: &Funcdata) -> FlowInfo {
        let sp = fd.baseaddr.space;
        FlowInfo {
            flags: 0,
            baddr: Address::new(sp, 0),
            eaddr: Address::new(sp, u64::MAX),
            minaddr: fd.baseaddr,
            maxaddr: fd.baseaddr,
            addrlist: Vec::new(),
            tablelist: Vec::new(),
            unprocessed: Vec::new(),
            visited: BTreeMap::new(),
            block_edge1: Vec::new(),
            block_edge2: Vec::new(),
            insn_count: 0,
            insn_max: u32::MAX,
        }
    }

    pub fn has_unimplemented(&self) -> bool {
        self.flags & UNIMPLEMENTED_PRESENT != 0
    }
    pub fn has_bad_data(&self) -> bool {
        self.flags & BADDATA_PRESENT != 0
    }
    /// Indirect jumps found, whose tables are not recovered yet.
    pub fn unrecovered_jumps(&self) -> &[OpId] {
        &self.tablelist
    }

    fn seen_instruction(&self, a: &Address) -> bool {
        self.visited.contains_key(a)
    }

    /// As `FlowInfo::target`.
    fn target(&self, fd: &Funcdata, addr: Address) -> Result<OpId> {
        let mut cur = self.visited.get(&addr).map(|v| (addr, *v));
        while let Some((a, st)) = cur {
            if !st.seqnum.pc.is_invalid() {
                if let Some(op) = fd.obank.find_op(&st.seqnum) {
                    return Ok(op);
                }
                break;
            }
            let next = fd.glb.spaces.add(&a, st.size as i64);
            cur = self.visited.get(&next).map(|v| (next, *v));
        }
        let mut s = format!(
            "Could not find op at target address: ({},",
            fd.space(addr.space).name
        );
        fd.glb.print_raw_addr(&mut s, &addr);
        s.push(')');
        Err(s.into())
    }

    /// As `FlowInfo::fallthruOp`.
    fn fallthru_op(&self, fd: &Funcdata, op: OpId) -> Result<Option<OpId>> {
        if let Some(n) = fd.op(op).list_next {
            if !fd.op(n).is_instruction_start() {
                return Ok(Some(n));
            }
        }
        let a = fd.op(op).addr();
        let Some((start, st)) = self.visited.range(..=a).next_back() else {
            return Ok(None);
        };
        let end = fd.glb.spaces.add(start, st.size as i64);
        if end <= a {
            return Ok(None);
        }
        Ok(Some(self.target(fd, end)?))
    }

    /// As `FlowInfo::findRelTarget`: `Ok(Err(addr))` when the relative
    /// branch goes to the end of its instruction.
    fn find_rel_target(
        &self,
        fd: &Funcdata,
        op: OpId,
    ) -> Result<std::result::Result<OpId, Address>> {
        let in0 = fd.op(op).input(0);
        let id = fd.op(op).time().wrapping_add(fd.vn(in0).loc.offset as u32);
        let pc = fd.op(op).addr();
        if let Some(r) = fd.obank.find_op(&SeqNum { pc, uniq: id }) {
            return Ok(Ok(r));
        }
        if let Some(r) = fd.obank.find_op(&SeqNum {
            pc,
            uniq: id.wrapping_sub(1),
        }) {
            let ra = fd.op(r).addr();
            if let Some((start, st)) = self.visited.range(..=ra).next_back() {
                let res = fd.glb.spaces.add(start, st.size as i64);
                if pc < res {
                    return Ok(Err(res));
                }
            }
        }
        let mut s = format!(
            "Bad relative branch at instruction : ({},",
            fd.space(pc.space).name
        );
        fd.glb.print_raw_addr(&mut s, &pc);
        s.push(')');
        Err(s.into())
    }

    fn branch_target(&self, fd: &Funcdata, op: OpId) -> Result<OpId> {
        let in0 = fd.op(op).input(0);
        let addr = fd.vn(in0).loc;
        if addr.space == fd.constant_space() {
            return match self.find_rel_target(fd, op)? {
                Ok(r) => Ok(r),
                Err(a) => self.target(fd, a),
            };
        }
        self.target(fd, addr)
    }

    fn new_address(&mut self, fd: &mut Funcdata, from: OpId, to: Address) -> Result<()> {
        if to < self.baddr || self.eaddr < to {
            let fa = fd.op(from).addr();
            self.handle_out_of_bounds(fd, fa, to)?;
            self.unprocessed.push(to);
            return Ok(());
        }
        if self.seen_instruction(&to) {
            let op = self.target(fd, to)?;
            fd.op_mark_start_basic(op);
            return Ok(());
        }
        self.addrlist.push(to);
        Ok(())
    }

    fn delete_remaining_ops(&self, fd: &mut Funcdata, mut cur: Option<OpId>) {
        while let Some(op) = cur {
            cur = fd.op(op).list_next;
            fd.op_destroy_raw(op);
        }
    }

    /// As `FlowInfo::xrefControlFlow`; returns whether flow falls through.
    fn xref_control_flow(
        &mut self,
        fd: &mut Funcdata,
        first: OpId,
        startbasic: &mut bool,
    ) -> Result<bool> {
        let mut isfallthru = false;
        let mut maxtime: u32 = 0;
        let mut last: Option<OpId> = None;
        let mut cur = Some(first);
        while let Some(op) = cur {
            cur = fd.op(op).list_next;
            last = Some(op);
            if *startbasic {
                fd.op_mark_start_basic(op);
                *startbasic = false;
            }
            match fd.op(op).opcode {
                Opcode::CBranch | Opcode::Branch => {
                    let is_branch = fd.op(op).opcode == Opcode::Branch;
                    let in0 = fd.op(op).input(0);
                    let dest = fd.vn(in0).loc;
                    if dest.space == fd.constant_space() {
                        match self.find_rel_target(fd, op)? {
                            Ok(destop) => {
                                fd.op_mark_start_basic(destop);
                                let t = fd.op(destop).time();
                                if t > maxtime {
                                    maxtime = t;
                                }
                            }
                            Err(_) => isfallthru = true,
                        }
                    } else {
                        self.new_address(fd, op, dest)?;
                    }
                    if is_branch && fd.op(op).time() >= maxtime {
                        self.delete_remaining_ops(fd, cur);
                        cur = None;
                    }
                    *startbasic = true;
                }
                Opcode::BranchInd => {
                    self.tablelist.push(op);
                    if fd.op(op).time() >= maxtime {
                        self.delete_remaining_ops(fd, cur);
                        cur = None;
                    }
                    *startbasic = true;
                }
                Opcode::Return => {
                    if fd.op(op).time() >= maxtime {
                        self.delete_remaining_ops(fd, cur);
                        cur = None;
                    }
                    *startbasic = true;
                }
                Opcode::Call | Opcode::CallInd => {
                    let halted = if fd.op(op).opcode == Opcode::Call {
                        self.setup_call_specs(fd, op)?
                    } else {
                        self.setup_callind_specs(fd, op)?
                    };
                    if halted {
                        // The artificial halt was inserted after op; visit it.
                        cur = fd.op(op).list_next;
                    }
                }
                _ => {}
            }
        }
        if isfallthru {
            *startbasic = true;
        } else {
            isfallthru = match last {
                None => true,
                Some(op) => !matches!(
                    fd.op(op).opcode,
                    Opcode::Branch | Opcode::BranchInd | Opcode::Return
                ),
            };
        }
        Ok(isfallthru)
    }

    /// As `FlowInfo::setupCallSpecs`.
    fn setup_call_specs(&mut self, fd: &mut Funcdata, op: OpId) -> Result<bool> {
        let id = fd.next_call_id();
        let mut fc = FuncCallSpecs::new(op, id);
        let in0 = fd.op(op).input(0);
        let target = fd.vn(in0).loc;
        fc.entryaddress = target;
        // queryCall: a known callee lends its flow effects.
        let callee = {
            let db = fd.glb.symboltab.borrow();
            let parent = db.scope(fd.localmap).parent.unwrap_or(db.global_scope());
            db.query_function_at(&fd.glb, parent, &target)
                .map(|s| (s, db.sym(s).name.clone(), db.sym(s).display_name.clone()))
        };
        if let Some((sym, name, display)) = callee {
            // queryFunction makes the callee's Funcdata (and its prototype).
            let glb = fd.glb.clone();
            let (_, proto) = Funcdata::function_proto(&glb, &name, target, Some(sym));
            fc.fd = Some(target);
            if fc.name.is_empty() {
                fc.name = display;
            }
            if !fc.proto.has_model() || proto.is_inline() {
                fc.proto.copy_flow_effects(&proto);
            }
        }
        let idx = fd.qlst.len();
        fd.qlst.push(fc);
        let vn = fd.new_varnode_call_specs(id);
        fd.op_set_input(op, vn, 0);
        self.check_for_flow_modification(fd, idx)
    }

    /// As `FlowInfo::setupCallindSpecs`.
    fn setup_callind_specs(&mut self, fd: &mut Funcdata, op: OpId) -> Result<bool> {
        let id = fd.next_call_id();
        let fc = FuncCallSpecs::new(op, id);
        let idx = fd.qlst.len();
        fd.qlst.push(fc);
        self.check_for_flow_modification(fd, idx)
    }

    /// As `FlowInfo::checkForFlowModification` (no inlining yet).
    fn check_for_flow_modification(&mut self, fd: &mut Funcdata, idx: usize) -> Result<bool> {
        if fd.qlst[idx].proto.is_no_return() {
            let op = fd.qlst[idx].op;
            let a = fd.op(op).addr();
            let halt = self.artificial_halt(fd, a, of::NORETURN);
            fd.op_dead_insert_after(halt, op);
            fd.warning("Subroutine does not return", a);
            return Ok(true);
        }
        Ok(false)
    }

    fn artificial_halt(&mut self, fd: &mut Funcdata, addr: Address, flag: u32) -> OpId {
        let haltop = fd.new_op(1, addr);
        fd.op_set_opcode(haltop, Opcode::Return);
        let c = fd.new_constant(4, 1);
        fd.op_set_input(haltop, c, 0);
        if flag != 0 {
            fd.op_mark_halt(haltop, flag);
        }
        haltop
    }

    fn handle_out_of_bounds(
        &mut self,
        fd: &mut Funcdata,
        from: Address,
        to: Address,
    ) -> Result<()> {
        if self.flags & IGNORE_OUTOFBOUNDS == 0 {
            let mut s = String::from("Function flow out of bounds: ");
            s.push(fd.space(from.space).shortcut);
            fd.glb.print_raw_addr(&mut s, &from);
            s.push_str(" flows to ");
            s.push(fd.space(to.space).shortcut);
            fd.glb.print_raw_addr(&mut s, &to);
            if self.flags & ERROR_OUTOFBOUNDS == 0 {
                fd.warning(&s, to);
                if self.flags & OUTOFBOUNDS_PRESENT == 0 {
                    self.flags |= OUTOFBOUNDS_PRESENT;
                    fd.warning_header("Function flows out of bounds");
                }
            } else {
                return Err(s.into());
            }
        }
        Ok(())
    }

    /// Translate one instruction into ops (`Translate::oneInstruction`
    /// with `PcodeEmitFd`); returns its length.
    fn one_instruction(
        &mut self,
        fd: &mut Funcdata,
        addr: Address,
    ) -> std::result::Result<i32, TranslateError> {
        let insn = fd.glb.translate.instruction(addr.offset)?;
        let glb = fd.glb.clone();
        for pop in &insn.ops {
            let n = pop.ins.len();
            let op = fd.new_op(n, addr);
            if let Some(o) = &pop.out {
                let oaddr = Address::new(glb.our_space(o.space), o.offset);
                fd.new_varnode_out(o.size as i32, oaddr, op);
            }
            fd.op_set_opcode(op, pop.code);
            let mut i = 0;
            if fd.op(op).is_coderef() && n > 0 {
                let v = &pop.ins[0];
                let a = Address::new(glb.our_space(v.space), v.offset);
                let cr = fd.new_code_ref(a);
                fd.op_set_input(op, cr, 0);
                i = 1;
            }
            while i < n {
                let v = &pop.ins[i];
                let (sp, off) = if i == 0 && matches!(pop.code, Opcode::Load | Opcode::Store) {
                    (glb.spaces.constant, glb.our_space(v.offset as u16) as u64)
                } else {
                    (glb.our_space(v.space), v.offset)
                };
                let vn = fd.new_varnode(v.size as i32, Address::new(sp, off));
                fd.op_set_input(op, vn, i);
                i += 1;
            }
        }
        Ok(insn.len as i32)
    }

    /// As `FlowInfo::processInstruction`.
    fn process_instruction(
        &mut self,
        fd: &mut Funcdata,
        curaddr: Address,
        startbasic: &mut bool,
    ) -> Result<bool> {
        if self.insn_count >= self.insn_max {
            return Err("Flow exceeded maximum allowable instructions".into());
        }
        self.insn_count += 1;
        let before_tail = fd.obank.dead.tail;
        let step = match self.one_instruction(fd, curaddr) {
            Ok(s) => s,
            Err(TranslateError::Unimplemented(len)) => {
                if self.flags & IGNORE_UNIMPLEMENTED != 0 {
                    if self.flags & UNIMPLEMENTED_PRESENT == 0 {
                        self.flags |= UNIMPLEMENTED_PRESENT;
                        fd.warning_header("Control flow ignored unimplemented instructions");
                    }
                    len as i32
                } else if self.flags & ERROR_UNIMPLEMENTED != 0 {
                    return Err("Unimplemented instruction".into());
                } else {
                    self.artificial_halt(fd, curaddr, of::UNIMPLEMENTED);
                    fd.warning(
                        "Unimplemented instruction - Truncating control flow here",
                        curaddr,
                    );
                    if self.flags & UNIMPLEMENTED_PRESENT == 0 {
                        self.flags |= UNIMPLEMENTED_PRESENT;
                        fd.warning_header("Control flow encountered unimplemented instructions");
                    }
                    1
                }
            }
            Err(TranslateError::BadData) => {
                if self.flags & ERROR_UNIMPLEMENTED != 0 {
                    return Err("Bad instruction data".into());
                }
                self.artificial_halt(fd, curaddr, of::BADINSTRUCTION);
                fd.warning("Bad instruction - Truncating control flow here", curaddr);
                if self.flags & BADDATA_PRESENT == 0 {
                    self.flags |= BADDATA_PRESENT;
                    fd.warning_header("Control flow encountered bad instruction data");
                }
                1
            }
        };
        let next = fd.glb.spaces.add(&curaddr, step as i64);
        if curaddr < self.minaddr {
            self.minaddr = curaddr;
        }
        if self.maxaddr < next {
            self.maxaddr = next;
        }
        let first = match before_tail {
            None => fd.obank.dead.head,
            Some(t) => fd.obank.ops[t as usize].list_next,
        };
        let mut stat = VisitStat {
            seqnum: SeqNum {
                pc: Address::invalid(),
                uniq: 0,
            },
            size: step,
        };
        let mut isfallthru = true;
        if let Some(f) = first {
            stat.seqnum = fd.op(f).start;
            self.visited.insert(curaddr, stat);
            fd.op_mark_start_instruction(f);
            if let Some(&kind) = fd.flow_overrides.get(&curaddr) {
                override_flow(fd, curaddr, kind)?;
            }
            isfallthru = self.xref_control_flow(fd, f, startbasic)?;
        } else {
            self.visited.insert(curaddr, stat);
        }
        if isfallthru {
            self.addrlist.push(next);
        }
        Ok(isfallthru)
    }

    /// As `FlowInfo::setFallthruBound`.
    fn set_fallthru_bound(&mut self, fd: &mut Funcdata, bound: &mut Address) -> Result<bool> {
        let addr = *self.addrlist.last().unwrap();
        let mut after = self
            .visited
            .range((std::ops::Bound::Excluded(addr), std::ops::Bound::Unbounded));
        let next = after.next().map(|(a, _)| *a);
        if let Some((a, st)) = self.visited.range(..=addr).next_back() {
            let (a, st) = (*a, *st);
            if addr == a {
                let op = self.target(fd, addr)?;
                fd.op_mark_start_basic(op);
                self.addrlist.pop();
                return Ok(false);
            }
            if addr < fd.glb.spaces.add(&a, st.size as i64) {
                self.reinterpreted(fd, addr)?;
            }
        }
        *bound = next.unwrap_or(self.eaddr);
        Ok(true)
    }

    fn reinterpreted(&mut self, fd: &mut Funcdata, addr: Address) -> Result<()> {
        let Some((a2, _)) = self.visited.range(..=addr).next_back() else {
            return Ok(());
        };
        let a2 = *a2;
        let mut s = format!("Instruction at ({},", fd.space(addr.space).name);
        fd.glb.print_raw_addr(&mut s, &addr);
        s.push_str(&format!(
            ") overlaps instruction at ({},",
            fd.space(a2.space).name
        ));
        fd.glb.print_raw_addr(&mut s, &a2);
        s.push_str(")\n");
        if self.flags & ERROR_REINTERPRETED != 0 {
            return Err(s.into());
        }
        if self.flags & REINTERPRETED_PRESENT == 0 {
            self.flags |= REINTERPRETED_PRESENT;
            fd.warning_header(&s);
        }
        Ok(())
    }

    /// As `FlowInfo::fallthru`.
    fn fallthru(&mut self, fd: &mut Funcdata) -> Result<()> {
        let mut bound = Address::invalid();
        if !self.set_fallthru_bound(fd, &mut bound)? {
            return Ok(());
        }
        let mut startbasic = true;
        loop {
            let curaddr = self.addrlist.pop().unwrap();
            let fallthruflag = self.process_instruction(fd, curaddr, &mut startbasic)?;
            if !fallthruflag {
                break;
            }
            let Some(&back) = self.addrlist.last() else {
                break;
            };
            if bound <= back {
                if bound == self.eaddr {
                    let e = self.eaddr;
                    self.handle_out_of_bounds(fd, e, back)?;
                    self.unprocessed.push(back);
                    self.addrlist.pop();
                    return Ok(());
                }
                if bound == back {
                    if startbasic {
                        let op = self.target(fd, back)?;
                        fd.op_mark_start_basic(op);
                    }
                    self.addrlist.pop();
                    break;
                }
                if !self.set_fallthru_bound(fd, &mut bound)? {
                    return Ok(());
                }
            }
        }
        Ok(())
    }

    /// As `FlowInfo::generateOps` (jump tables are left unrecovered).
    pub fn generate_ops(&mut self, fd: &mut Funcdata) -> Result<()> {
        self.flags &= !(UNIMPLEMENTED_PRESENT | BADDATA_PRESENT | OUTOFBOUNDS_PRESENT);
        self.insn_count = 0;
        self.addrlist.push(fd.baseaddr);
        while !self.addrlist.is_empty() {
            self.fallthru(fd)?;
        }
        Ok(())
    }

    fn find_unprocessed(&mut self, fd: &mut Funcdata) -> Result<()> {
        let list = std::mem::take(&mut self.addrlist);
        for a in list {
            if self.seen_instruction(&a) {
                let op = self.target(fd, a)?;
                fd.op_mark_start_basic(op);
            } else {
                self.unprocessed.push(a);
            }
        }
        Ok(())
    }

    fn fillin_branch_stubs(&mut self, fd: &mut Funcdata) -> Result<()> {
        self.find_unprocessed(fd)?;
        self.unprocessed.sort();
        self.unprocessed.dedup();
        for a in self.unprocessed.clone() {
            let op = self.artificial_halt(fd, a, of::MISSING);
            fd.op_mark_start_basic(op);
            fd.op_mark_start_instruction(op);
        }
        Ok(())
    }

    fn collect_edges(&mut self, fd: &mut Funcdata) -> Result<()> {
        let ops = fd.obank.list(false);
        for (k, &op) in ops.iter().enumerate() {
            let nextstart = match ops.get(k + 1) {
                None => true,
                Some(&n) => fd.op(n).is_block_start(),
            };
            match fd.op(op).opcode {
                Opcode::Branch => {
                    let t = self.branch_target(fd, op)?;
                    self.block_edge1.push(op);
                    self.block_edge2.push(t);
                }
                Opcode::BranchInd => {
                    // No jump table: no edges out.
                }
                Opcode::Return => {}
                Opcode::CBranch => {
                    if let Some(t) = self.fallthru_op(fd, op)? {
                        self.block_edge1.push(op);
                        self.block_edge2.push(t);
                    }
                    let t = self.branch_target(fd, op)?;
                    self.block_edge1.push(op);
                    self.block_edge2.push(t);
                }
                _ => {
                    if nextstart {
                        if let Some(t) = self.fallthru_op(fd, op)? {
                            self.block_edge1.push(op);
                            self.block_edge2.push(t);
                        }
                    }
                }
            }
        }
        Ok(())
    }

    fn split_basic(&mut self, fd: &mut Funcdata) -> Result<()> {
        let ops = fd.obank.list(false);
        let Some(&first) = ops.first() else {
            return Ok(());
        };
        if !fd.op(first).is_block_start() {
            return Err("First op not marked as entry point".into());
        }
        let g = fd.bblocks;
        let mut cur = fd.blocks.new_block_basic(g);
        fd.op_insert(first, cur, None);
        fd.blocks.set_start_block(g, cur);
        let mut start = fd.op(first).addr();
        let mut stop = start;
        for &op in &ops[1..] {
            if fd.op(op).is_block_start() {
                fd.set_basic_block_range(cur, start, stop);
                cur = fd.blocks.new_block_basic(g);
                start = fd.op(op).addr();
                stop = start;
            } else {
                let na = fd.op(op).addr();
                if stop < na {
                    stop = na;
                }
            }
            fd.op_insert(op, cur, None);
        }
        fd.set_basic_block_range(cur, start, stop);
        Ok(())
    }

    fn connect_basic(&mut self, fd: &mut Funcdata) {
        for k in 0..self.block_edge1.len() {
            let bs = fd.op(self.block_edge1[k]).parent.unwrap();
            let tb = fd.op(self.block_edge2[k]).parent.unwrap();
            fd.blocks.add_edge(bs, tb);
        }
    }

    /// As `FlowInfo::generateBlocks`.
    pub fn generate_blocks(&mut self, fd: &mut Funcdata) -> Result<()> {
        self.fillin_branch_stubs(fd)?;
        self.collect_edges(fd)?;
        self.split_basic(fd)?;
        self.connect_basic(fd);
        let g = fd.bblocks;
        if !fd.bl(g).list.is_empty() {
            let startblock = fd.bl(g).list[0];
            if fd.bl(startblock).size_in() != 0 {
                let newfront = fd.blocks.new_block_basic(g);
                fd.blocks.add_edge(newfront, startblock);
                fd.blocks.set_start_block(g, newfront);
                let a = fd.baseaddr;
                fd.set_basic_block_range(newfront, a, a);
            }
        }
        if self.flags & POSSIBLE_UNREACHABLE != 0 {
            fd.remove_unreachable_blocks(false, true);
        }
        Ok(())
    }

    pub fn size(&self) -> i32 {
        self.maxaddr.offset.wrapping_sub(self.minaddr.offset) as i32
    }
}

/// As `Funcdata::findPrimaryBranch`.
fn find_primary_branch(
    fd: &Funcdata,
    ops: &[OpId],
    findbranch: bool,
    findcall: bool,
    findreturn: bool,
) -> Option<OpId> {
    ops.iter().copied().find(|&op| match fd.op(op).opcode {
        Opcode::Branch | Opcode::CBranch => findbranch && !fd.vn(fd.op(op).input(0)).is_constant(),
        Opcode::BranchInd => findbranch,
        Opcode::Call | Opcode::CallInd => findcall,
        Opcode::Return => findreturn,
        _ => false,
    })
}

/// As `Funcdata::overrideFlow`.
pub fn override_flow(fd: &mut Funcdata, addr: Address, kind: u32) -> Result<()> {
    let ops = fd.obank.at(addr);
    let op = match kind {
        ovr::BRANCH => find_primary_branch(fd, &ops, false, true, true),
        ovr::CALL => find_primary_branch(fd, &ops, true, false, true),
        ovr::CALL_RETURN => find_primary_branch(fd, &ops, true, true, true),
        ovr::RETURN => find_primary_branch(fd, &ops, true, true, false),
        _ => None,
    };
    let op = match op {
        Some(o) if fd.op(o).is_dead() => o,
        _ => return Err("Could not apply flowoverride".into()),
    };
    let opc = fd.op(op).opcode;
    match kind {
        ovr::BRANCH => match opc {
            Opcode::Call => fd.op_set_opcode(op, Opcode::Branch),
            Opcode::CallInd | Opcode::Return => fd.op_set_opcode(op, Opcode::BranchInd),
            _ => {}
        },
        ovr::CALL | ovr::CALL_RETURN => {
            match opc {
                Opcode::Branch => fd.op_set_opcode(op, Opcode::Call),
                Opcode::BranchInd | Opcode::Return => fd.op_set_opcode(op, Opcode::CallInd),
                Opcode::CBranch => return Err("Do not currently support CBRANCH overrides".into()),
                _ => {}
            }
            if kind == ovr::CALL_RETURN {
                let newop = fd.new_op(1, addr);
                fd.op_set_opcode(newop, Opcode::Return);
                let c = fd.new_constant(1, 0);
                fd.op_set_input(newop, c, 0);
                fd.op_dead_insert_after(newop, op);
            }
        }
        ovr::RETURN => match opc {
            Opcode::Branch | Opcode::CBranch | Opcode::Call => {
                return Err("Do not currently support complex overrides".into())
            }
            Opcode::BranchInd | Opcode::CallInd => fd.op_set_opcode(op, Opcode::Return),
            _ => {}
        },
        _ => {}
    }
    Ok(())
}

impl Funcdata {
    /// As `Funcdata::followFlow`.
    pub fn follow_flow(&mut self) -> Result<Option<FlowInfo>> {
        if !self.obank.optree.is_empty() {
            if self.flags & ff::BLOCKS_GENERATED == 0 {
                return Err("Function loaded for inlining".into());
            }
            return Ok(None);
        }
        let mut flow = FlowInfo::new(self);
        flow.flags |= ERROR_TOOMANYINSTRUCTIONS;
        flow.insn_max = self.glb.options.borrow().max_instructions;
        flow.generate_ops(self)?;
        self.size = flow.size();
        flow.generate_blocks(self)?;
        self.flags |= ff::BLOCKS_GENERATED;
        if flow.has_unimplemented() {
            self.flags |= ff::UNIMPLEMENTED_PRESENT;
        }
        if flow.has_bad_data() {
            self.flags |= ff::BADDATA_PRESENT;
        }
        let _ = BlockType::Basic;
        Ok(Some(flow))
    }
}
