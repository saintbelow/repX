// Ported from Ghidra 12.0.3's varnode.hh, varnode.cc, op.hh and op.cc
// (Apache-2.0); see third_party/ghidra/NOTICE.
//! The decompiler's data-flow graph: varnodes (values at a place) and
//! p-code operations, kept in banks that order them as Ghidra does, so
//! every pass visits them in Ghidra's order.

use crate::address::{Address, SeqNum, SpaceId};
use repx_core::pcode::Opcode;
use std::collections::BTreeMap;

/// A varnode's index in its function's bank.
pub type VarnodeId = u32;
/// An operation's index in its function's bank.
pub type OpId = u32;
/// A block's index in its function's block arena.
pub type BlockId = u32;

/// Varnode flags (Ghidra's `Varnode::varnode_flags`).
pub mod vf {
    pub const MARK: u32 = 0x01;
    pub const CONSTANT: u32 = 0x02;
    pub const ANNOTATION: u32 = 0x04;
    pub const INPUT: u32 = 0x08;
    pub const WRITTEN: u32 = 0x10;
    pub const INSERT: u32 = 0x20;
    pub const IMPLIED: u32 = 0x40;
    pub const EXPLICT: u32 = 0x80;
    pub const TYPELOCK: u32 = 0x100;
    pub const NAMELOCK: u32 = 0x200;
    pub const NOLOCALALIAS: u32 = 0x400;
    pub const VOLATIL: u32 = 0x800;
    pub const EXTERNREF: u32 = 0x1000;
    pub const READONLY: u32 = 0x2000;
    pub const PERSIST: u32 = 0x4000;
    pub const ADDRTIED: u32 = 0x8000;
    pub const UNAFFECTED: u32 = 0x10000;
    pub const SPACEBASE: u32 = 0x20000;
    pub const INDIRECTONLY: u32 = 0x40000;
    pub const DIRECTWRITE: u32 = 0x80000;
    pub const ADDRFORCE: u32 = 0x100000;
    pub const MAPPED: u32 = 0x200000;
    pub const INDIRECT_CREATION: u32 = 0x400000;
    pub const RETURN_ADDRESS: u32 = 0x800000;
    pub const COVERDIRTY: u32 = 0x1000000;
    pub const PRECISLO: u32 = 0x2000000;
    pub const PRECISHI: u32 = 0x4000000;
    pub const INDIRECTSTORAGE: u32 = 0x8000000;
    pub const HIDDENRETPARM: u32 = 0x10000000;
    pub const INCIDENTAL_COPY: u32 = 0x20000000;
    pub const AUTOLIVE_HOLD: u32 = 0x40000000;
    pub const PROTO_PARTIAL: u32 = 0x80000000;
}

/// Additional varnode flags (Ghidra's `Varnode::addl_flags`).
pub mod vaf {
    pub const ACTIVEHERITAGE: u32 = 0x01;
    pub const WRITEMASK: u32 = 0x02;
    pub const VACCONSUME: u32 = 0x04;
    pub const LISCONSUME: u32 = 0x08;
    pub const PTRCHECK: u32 = 0x10;
    pub const PTRFLOW: u32 = 0x20;
    pub const UNSIGNEDPRINT: u32 = 0x40;
    pub const LONGPRINT: u32 = 0x80;
    pub const STACK_STORE: u32 = 0x100;
    pub const LOCKED_INPUT: u32 = 0x200;
    pub const SPACEBASE_PLACEHOLDER: u32 = 0x400;
    pub const STOP_UPPROPAGATION: u32 = 0x800;
    pub const HAS_IMPLIED_FIELD: u32 = 0x1000;
}

/// Operation flags (Ghidra's `PcodeOp::Flags`).
pub mod of {
    pub const STARTBASIC: u32 = 1;
    pub const BRANCH: u32 = 2;
    pub const CALL: u32 = 4;
    pub const RETURNS: u32 = 0x8;
    pub const NOCOLLAPSE: u32 = 0x10;
    pub const DEAD: u32 = 0x20;
    pub const MARKER: u32 = 0x40;
    pub const BOOLOUTPUT: u32 = 0x80;
    pub const BOOLEAN_FLIP: u32 = 0x100;
    pub const FALLTHRU_TRUE: u32 = 0x200;
    pub const INDIRECT_SOURCE: u32 = 0x400;
    pub const CODEREF: u32 = 0x800;
    pub const STARTMARK: u32 = 0x1000;
    pub const MARK: u32 = 0x2000;
    pub const COMMUTATIVE: u32 = 0x4000;
    pub const UNARY: u32 = 0x8000;
    pub const BINARY: u32 = 0x10000;
    pub const SPECIAL: u32 = 0x20000;
    pub const TERNARY: u32 = 0x40000;
    pub const RETURN_COPY: u32 = 0x80000;
    pub const NONPRINTING: u32 = 0x100000;
    pub const HALT: u32 = 0x200000;
    pub const BADINSTRUCTION: u32 = 0x400000;
    pub const UNIMPLEMENTED: u32 = 0x800000;
    pub const NORETURN: u32 = 0x1000000;
    pub const MISSING: u32 = 0x2000000;
    pub const SPACEBASE_PTR: u32 = 0x4000000;
    pub const INDIRECT_CREATION: u32 = 0x8000000;
    pub const CALCULATED_BOOL: u32 = 0x10000000;
    pub const HAS_CALLSPEC: u32 = 0x20000000;
    pub const PTRFLOW: u32 = 0x40000000;
    pub const INDIRECT_STORE: u32 = 0x80000000;
}

/// Additional operation flags (Ghidra's `PcodeOp::Flags2`).
pub mod oaf {
    pub const SPECIAL_PROP: u32 = 1;
    pub const SPECIAL_PRINT: u32 = 2;
    pub const MODIFIED: u32 = 4;
    pub const WARNING: u32 = 8;
    pub const INCIDENTAL_COPY: u32 = 0x10;
    pub const IS_CPOOL_TRANSFORMED: u32 = 0x20;
    pub const STOP_TYPE_PROPAGATION: u32 = 0x40;
    pub const HOLD_OUTPUT: u32 = 0x80;
    pub const CONCAT_ROOT: u32 = 0x100;
    pub const NO_INDIRECT_COLLAPSE: u32 = 0x200;
    pub const STORE_UNMAPPED: u32 = 0x400;
}

/// Where a varnode sorts by location (`VarnodeCompareLocDef`): address,
/// size, then inputs, then written (by their op's sequence number), then
/// free ones (by creation).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub struct LocKey {
    pub addr: Address,
    pub size: i32,
    /// 0 input, 1 written, 2 free.
    pub class: u8,
    pub seq: SeqNum,
    pub cidx: u32,
}

/// Where a varnode sorts by definition (`VarnodeCompareDefLoc`).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub struct DefKey {
    pub class: u8,
    pub seq: SeqNum,
    pub addr: Address,
    pub size: i32,
    pub cidx: u32,
}

pub const SEQ_MIN: SeqNum = SeqNum {
    pc: Address::invalid(),
    uniq: 0,
};

/// A value: a place (address and size) at one point of the data flow.
#[derive(Clone, Debug)]
pub struct Varnode {
    pub flags: u32,
    pub addlflags: u32,
    pub size: i32,
    pub create_index: u32,
    pub merge_group: i16,
    pub loc: Address,
    pub def: Option<OpId>,
    pub high: Option<u32>,
    pub mapentry: Option<u32>,
    pub ty: Option<u32>,
    pub temp_type: Option<u32>,
    pub descend: Vec<OpId>,
    pub consumed: u64,
    pub nzm: u64,
    pub lockey: LocKey,
    pub defkey: DefKey,
    /// Destroyed: no longer in the bank.
    pub gone: bool,
}

impl Varnode {
    pub fn is_constant(&self) -> bool {
        self.flags & vf::CONSTANT != 0
    }
    pub fn is_annotation(&self) -> bool {
        self.flags & vf::ANNOTATION != 0
    }
    pub fn is_input(&self) -> bool {
        self.flags & vf::INPUT != 0
    }
    pub fn is_written(&self) -> bool {
        self.flags & vf::WRITTEN != 0
    }
    pub fn is_free(&self) -> bool {
        self.flags & (vf::WRITTEN | vf::INPUT) == 0
    }
    pub fn is_heritage_known(&self) -> bool {
        self.flags & (vf::INSERT | vf::CONSTANT | vf::ANNOTATION) != 0
    }
    pub fn is_spacebase(&self) -> bool {
        self.flags & vf::SPACEBASE != 0
    }
    pub fn is_mark(&self) -> bool {
        self.flags & vf::MARK != 0
    }
    pub fn is_addr_tied(&self) -> bool {
        self.flags & vf::ADDRTIED != 0
    }
    pub fn is_addr_force(&self) -> bool {
        self.flags & vf::ADDRFORCE != 0
    }
    pub fn is_persist(&self) -> bool {
        self.flags & vf::PERSIST != 0
    }
    pub fn is_volatile(&self) -> bool {
        self.flags & vf::VOLATIL != 0
    }
    pub fn is_readonly(&self) -> bool {
        self.flags & vf::READONLY != 0
    }
    pub fn is_type_lock(&self) -> bool {
        self.flags & vf::TYPELOCK != 0
    }
    pub fn is_name_lock(&self) -> bool {
        self.flags & vf::NAMELOCK != 0
    }
    pub fn is_implied(&self) -> bool {
        self.flags & vf::IMPLIED != 0
    }
    pub fn is_explicit(&self) -> bool {
        self.flags & vf::EXPLICT != 0
    }
    pub fn is_indirect_creation(&self) -> bool {
        self.flags & vf::INDIRECT_CREATION != 0
    }
    pub fn is_auto_live(&self) -> bool {
        self.flags & (vf::ADDRFORCE | vf::AUTOLIVE_HOLD) != 0
    }
    pub fn is_auto_live_hold(&self) -> bool {
        self.flags & vf::AUTOLIVE_HOLD != 0
    }
    pub fn is_unaffected(&self) -> bool {
        self.flags & vf::UNAFFECTED != 0
    }
    pub fn is_mapped(&self) -> bool {
        self.flags & vf::MAPPED != 0
    }
    pub fn is_return_address(&self) -> bool {
        self.flags & vf::RETURN_ADDRESS != 0
    }
    pub fn is_directwrite(&self) -> bool {
        self.flags & vf::DIRECTWRITE != 0
    }
    pub fn is_indirect_only(&self) -> bool {
        self.flags & vf::INDIRECTONLY != 0
    }
    pub fn is_incidental_copy(&self) -> bool {
        self.flags & vf::INCIDENTAL_COPY != 0
    }
    pub fn is_precis_lo(&self) -> bool {
        self.flags & vf::PRECISLO != 0
    }
    pub fn is_precis_hi(&self) -> bool {
        self.flags & vf::PRECISHI != 0
    }
    pub fn is_proto_partial(&self) -> bool {
        self.flags & vf::PROTO_PARTIAL != 0
    }
    pub fn is_externref(&self) -> bool {
        self.flags & vf::EXTERNREF != 0
    }
    pub fn is_active_heritage(&self) -> bool {
        self.addlflags & vaf::ACTIVEHERITAGE != 0
    }
    pub fn is_write_mask(&self) -> bool {
        self.addlflags & vaf::WRITEMASK != 0
    }
    pub fn is_ptr_check(&self) -> bool {
        self.addlflags & vaf::PTRCHECK != 0
    }
    pub fn is_ptr_flow(&self) -> bool {
        self.addlflags & vaf::PTRFLOW != 0
    }
    pub fn is_spacebase_placeholder(&self) -> bool {
        self.addlflags & vaf::SPACEBASE_PLACEHOLDER != 0
    }
    pub fn is_locked_input(&self) -> bool {
        self.addlflags & vaf::LOCKED_INPUT != 0
    }
    pub fn is_stack_store(&self) -> bool {
        self.addlflags & vaf::STACK_STORE != 0
    }
    pub fn has_no_descend(&self) -> bool {
        self.descend.is_empty()
    }
    pub fn offset(&self) -> u64 {
        self.loc.offset
    }
    pub fn space(&self) -> SpaceId {
        self.loc.space
    }
    /// The one op reading this, if exactly one does.
    pub fn lone_descend(&self) -> Option<OpId> {
        if self.descend.len() == 1 {
            Some(self.descend[0])
        } else {
            None
        }
    }
}

/// One p-code operation in a function.
#[derive(Clone, Debug)]
pub struct PcodeOp {
    pub flags: u32,
    pub addlflags: u32,
    pub opcode: Opcode,
    pub start: SeqNum,
    /// Position within its basic block (`SeqNum::order`).
    pub order: u32,
    pub parent: Option<BlockId>,
    pub output: Option<VarnodeId>,
    pub inrefs: Vec<Option<VarnodeId>>,
    // The alive or dead list this op is on.
    pub list_prev: Option<OpId>,
    pub list_next: Option<OpId>,
    // Its basic block's list.
    pub blk_prev: Option<OpId>,
    pub blk_next: Option<OpId>,
    /// Destroyed: no longer in the bank.
    pub gone: bool,
}

impl PcodeOp {
    pub fn code(&self) -> Opcode {
        self.opcode
    }
    pub fn num_input(&self) -> usize {
        self.inrefs.len()
    }
    pub fn input(&self, i: usize) -> VarnodeId {
        self.inrefs[i].expect("op input unset")
    }
    pub fn get_in(&self, i: usize) -> Option<VarnodeId> {
        self.inrefs.get(i).copied().flatten()
    }
    pub fn addr(&self) -> Address {
        self.start.pc
    }
    pub fn time(&self) -> u32 {
        self.start.uniq
    }
    pub fn is_dead(&self) -> bool {
        self.flags & of::DEAD != 0
    }
    pub fn is_marker(&self) -> bool {
        self.flags & of::MARKER != 0
    }
    pub fn is_call(&self) -> bool {
        self.flags & of::CALL != 0
    }
    pub fn is_branch(&self) -> bool {
        self.flags & of::BRANCH != 0
    }
    pub fn is_flow_break(&self) -> bool {
        self.flags & (of::BRANCH | of::RETURNS) != 0
    }
    pub fn is_instruction_start(&self) -> bool {
        self.flags & of::STARTMARK != 0
    }
    pub fn is_block_start(&self) -> bool {
        self.flags & of::STARTBASIC != 0
    }
    pub fn is_boolean_flip(&self) -> bool {
        self.flags & of::BOOLEAN_FLIP != 0
    }
    pub fn is_fallthru_true(&self) -> bool {
        self.flags & of::FALLTHRU_TRUE != 0
    }
    pub fn is_coderef(&self) -> bool {
        self.flags & of::CODEREF != 0
    }
    pub fn is_mark(&self) -> bool {
        self.flags & of::MARK != 0
    }
    pub fn is_indirect_source(&self) -> bool {
        self.flags & of::INDIRECT_SOURCE != 0
    }
    pub fn is_indirect_creation(&self) -> bool {
        self.flags & of::INDIRECT_CREATION != 0
    }
    pub fn is_indirect_store(&self) -> bool {
        self.flags & of::INDIRECT_STORE != 0
    }
    pub fn is_bool_output(&self) -> bool {
        self.flags & of::BOOLOUTPUT != 0
    }
    pub fn is_commutative(&self) -> bool {
        self.flags & of::COMMUTATIVE != 0
    }
    pub fn is_call_without_spec(&self) -> bool {
        self.flags & (of::CALL | of::HAS_CALLSPEC) == of::CALL
    }
    pub fn has_callspec(&self) -> bool {
        self.flags & of::HAS_CALLSPEC != 0
    }
    pub fn is_return_copy(&self) -> bool {
        self.flags & of::RETURN_COPY != 0
    }
    pub fn is_halt(&self) -> bool {
        self.flags & of::HALT != 0
    }
    pub fn is_split(&self) -> bool {
        self.flags & of::STARTBASIC != 0
    }
    pub fn is_modified(&self) -> bool {
        self.addlflags & oaf::MODIFIED != 0
    }
    pub fn is_incidental_copy(&self) -> bool {
        self.addlflags & oaf::INCIDENTAL_COPY != 0
    }
    pub fn stops_type_propagation(&self) -> bool {
        self.addlflags & oaf::STOP_TYPE_PROPAGATION != 0
    }
    pub fn holds_output(&self) -> bool {
        self.addlflags & oaf::HOLD_OUTPUT != 0
    }
    pub fn no_indirect_collapse(&self) -> bool {
        self.addlflags & oaf::NO_INDIRECT_COLLAPSE != 0
    }
    pub fn is_calculated_bool(&self) -> bool {
        self.flags & (of::CALCULATED_BOOL | of::BOOLOUTPUT) != 0
    }
    pub fn is_ptr_flow(&self) -> bool {
        self.flags & of::PTRFLOW != 0
    }
    /// The slot reading `vn`, as `PcodeOp::getSlot`.
    pub fn slot(&self, vn: VarnodeId) -> Option<usize> {
        self.inrefs.iter().position(|x| *x == Some(vn))
    }
}

/// An intrusive doubly linked list of ops; the links live in the ops.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OpList {
    pub head: Option<OpId>,
    pub tail: Option<OpId>,
    pub len: usize,
}

/// The varnodes of a function, by location and by definition
/// (Ghidra's `VarnodeBank`).
#[derive(Clone, Debug, Default)]
pub struct VarnodeBank {
    pub vns: Vec<Varnode>,
    pub loc_tree: BTreeMap<LocKey, VarnodeId>,
    pub def_tree: BTreeMap<DefKey, VarnodeId>,
    pub uniqbase: u64,
    pub uniqid: u64,
    pub create_index: u32,
}

/// The operations of a function (Ghidra's `PcodeOpBank`).
#[derive(Clone, Debug, Default)]
pub struct PcodeOpBank {
    pub ops: Vec<PcodeOp>,
    pub optree: BTreeMap<SeqNum, OpId>,
    pub alive: OpList,
    pub dead: OpList,
    pub storelist: Vec<OpId>,
    pub loadlist: Vec<OpId>,
    pub returnlist: Vec<OpId>,
    pub useroplist: Vec<OpId>,
    pub uniqid: u32,
}

impl PcodeOpBank {
    fn list_mut(&mut self, alive: bool) -> &mut OpList {
        if alive {
            &mut self.alive
        } else {
            &mut self.dead
        }
    }

    /// Insert `op` into the alive or dead list before `before` (or at the end).
    fn list_insert(&mut self, alive: bool, op: OpId, before: Option<OpId>) {
        let prev = match before {
            Some(b) => self.ops[b as usize].list_prev,
            None => self.list_mut(alive).tail,
        };
        {
            let o = &mut self.ops[op as usize];
            o.list_prev = prev;
            o.list_next = before;
        }
        match prev {
            Some(p) => self.ops[p as usize].list_next = Some(op),
            None => self.list_mut(alive).head = Some(op),
        }
        match before {
            Some(b) => self.ops[b as usize].list_prev = Some(op),
            None => self.list_mut(alive).tail = Some(op),
        }
        self.list_mut(alive).len += 1;
    }

    fn list_remove(&mut self, alive: bool, op: OpId) {
        let (prev, next) = {
            let o = &self.ops[op as usize];
            (o.list_prev, o.list_next)
        };
        match prev {
            Some(p) => self.ops[p as usize].list_next = next,
            None => self.list_mut(alive).head = next,
        }
        match next {
            Some(n) => self.ops[n as usize].list_prev = prev,
            None => self.list_mut(alive).tail = prev,
        }
        let o = &mut self.ops[op as usize];
        o.list_prev = None;
        o.list_next = None;
        self.list_mut(alive).len -= 1;
    }

    fn add_to_code_list(&mut self, op: OpId) {
        match self.ops[op as usize].opcode {
            Opcode::Store => self.storelist.push(op),
            Opcode::Load => self.loadlist.push(op),
            Opcode::Return => self.returnlist.push(op),
            Opcode::CallOther => self.useroplist.push(op),
            _ => {}
        }
    }

    fn remove_from_code_list(&mut self, op: OpId) {
        let l = match self.ops[op as usize].opcode {
            Opcode::Store => &mut self.storelist,
            Opcode::Load => &mut self.loadlist,
            Opcode::Return => &mut self.returnlist,
            Opcode::CallOther => &mut self.useroplist,
            _ => return,
        };
        if let Some(k) = l.iter().position(|x| *x == op) {
            l.remove(k);
        }
    }

    /// A new op, dead, with `inputs` unset inputs (`PcodeOpBank::create`).
    pub fn create(&mut self, inputs: usize, sq: SeqNum, opcode: Opcode) -> OpId {
        if sq.uniq >= self.uniqid {
            self.uniqid = sq.uniq + 1;
        }
        let id = self.ops.len() as OpId;
        self.ops.push(PcodeOp {
            flags: of::DEAD,
            addlflags: 0,
            opcode,
            start: sq,
            order: 0,
            parent: None,
            output: None,
            inrefs: vec![None; inputs],
            list_prev: None,
            list_next: None,
            blk_prev: None,
            blk_next: None,
            gone: false,
        });
        self.optree.insert(sq, id);
        self.list_insert(false, id, None);
        self.add_to_code_list(id);
        id
    }

    pub fn next_uniq(&mut self) -> u32 {
        let u = self.uniqid;
        self.uniqid += 1;
        u
    }

    pub fn change_opcode(&mut self, op: OpId, opc: Opcode) {
        self.remove_from_code_list(op);
        self.ops[op as usize].opcode = opc;
        self.add_to_code_list(op);
    }

    pub fn mark_alive(&mut self, op: OpId) {
        self.list_remove(false, op);
        self.ops[op as usize].flags &= !of::DEAD;
        self.list_insert(true, op, None);
    }

    pub fn mark_dead(&mut self, op: OpId) {
        self.list_remove(true, op);
        self.ops[op as usize].flags |= of::DEAD;
        self.list_insert(false, op, None);
    }

    /// Move dead `op` to just after dead `prev` (`insertAfterDead`).
    pub fn insert_after_dead(&mut self, op: OpId, prev: OpId) {
        self.list_remove(false, op);
        let next = self.ops[prev as usize].list_next;
        self.list_insert(false, op, next);
    }

    /// Move the dead ops `first..=last` to just after `prev`
    /// (`moveSequenceDead`).
    pub fn move_sequence_dead(&mut self, first: OpId, last: OpId, prev: OpId) {
        let previter = self.ops[prev as usize].list_next;
        if previter == Some(first) {
            return;
        }
        let mut seq = Vec::new();
        let mut cur = Some(first);
        while let Some(c) = cur {
            seq.push(c);
            if c == last {
                break;
            }
            cur = self.ops[c as usize].list_next;
        }
        for &c in &seq {
            self.list_remove(false, c);
        }
        let before = self.ops[prev as usize].list_next;
        for &c in &seq {
            self.list_insert(false, c, before);
        }
    }

    pub fn mark_incidental_copy(&mut self, first: OpId, last: OpId) {
        let mut cur = Some(first);
        while let Some(c) = cur {
            if self.ops[c as usize].opcode == Opcode::Copy {
                self.ops[c as usize].addlflags |= oaf::INCIDENTAL_COPY;
            }
            if c == last {
                break;
            }
            cur = self.ops[c as usize].list_next;
        }
    }

    /// Remove a dead op from the bank for good (`PcodeOpBank::destroy`).
    pub fn destroy(&mut self, op: OpId) {
        let sq = self.ops[op as usize].start;
        self.optree.remove(&sq);
        self.list_remove(false, op);
        self.remove_from_code_list(op);
        self.ops[op as usize].gone = true;
    }

    pub fn destroy_dead(&mut self) {
        while let Some(h) = self.dead.head {
            self.destroy(h);
        }
    }

    /// The ops of a list in order.
    pub fn list(&self, alive: bool) -> Vec<OpId> {
        let mut v = Vec::new();
        let mut cur = if alive {
            self.alive.head
        } else {
            self.dead.head
        };
        while let Some(c) = cur {
            v.push(c);
            cur = self.ops[c as usize].list_next;
        }
        v
    }

    pub fn find_op(&self, sq: &SeqNum) -> Option<OpId> {
        self.optree.get(sq).copied()
    }

    /// Ops at `addr`, in sequence order.
    pub fn at(&self, addr: Address) -> Vec<OpId> {
        self.optree
            .range(
                SeqNum { pc: addr, uniq: 0 }..=SeqNum {
                    pc: addr,
                    uniq: u32::MAX,
                },
            )
            .map(|(_, v)| *v)
            .collect()
    }

    /// The first op at or after `addr` (`optree.lower_bound`).
    pub fn lower_bound(&self, addr: Address) -> Option<OpId> {
        self.optree
            .range(SeqNum { pc: addr, uniq: 0 }..)
            .next()
            .map(|(_, v)| *v)
    }

    /// The first op after `sq` (`optree.upper_bound`).
    pub fn upper_bound(&self, sq: SeqNum) -> Option<OpId> {
        use std::ops::Bound;
        self.optree
            .range((Bound::Excluded(sq), Bound::Unbounded))
            .next()
            .map(|(_, v)| *v)
    }
}

impl VarnodeBank {
    pub fn new(uniqbase: u64) -> VarnodeBank {
        VarnodeBank {
            uniqbase,
            uniqid: uniqbase,
            ..VarnodeBank::default()
        }
    }

    pub fn get(&self, v: VarnodeId) -> &Varnode {
        &self.vns[v as usize]
    }

    pub fn get_mut(&mut self, v: VarnodeId) -> &mut Varnode {
        &mut self.vns[v as usize]
    }
}
