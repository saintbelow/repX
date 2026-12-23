// Ported from Ghidra 12.0.3's funcdata.hh, funcdata.cc, funcdata_op.cc,
// funcdata_varnode.cc, funcdata_block.cc and varnode.cc's VarnodeBank
// (Apache-2.0); see third_party/ghidra/NOTICE.
//! One function being decompiled: its varnodes, operations and blocks, and
//! the primitive edits every analysis is built from.

use crate::address::*;
use crate::arch::Architecture;
use crate::block::*;
use crate::fspec::{effect, FuncCallSpecs, FuncProto};
use crate::heritage::Heritage;
use crate::ir::*;
use repx_core::pcode::Opcode;
use std::collections::BTreeMap;
use std::rc::Rc;

/// An error that stops decompilation (Ghidra's `LowlevelError`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Error(pub String);

pub type Result<T> = std::result::Result<T, Error>;

impl From<String> for Error {
    fn from(s: String) -> Error {
        Error(s)
    }
}

impl From<&str> for Error {
    fn from(s: &str) -> Error {
        Error(s.to_string())
    }
}

// Funcdata flags.
pub mod ff {
    pub const HIGHLEVEL_ON: u32 = 1;
    pub const BLOCKS_GENERATED: u32 = 2;
    pub const BLOCKS_UNREACHABLE: u32 = 4;
    pub const PROCESSING_STARTED: u32 = 8;
    pub const PROCESSING_COMPLETE: u32 = 0x10;
    pub const TYPERECOVERY_ON: u32 = 0x20;
    pub const TYPERECOVERY_START: u32 = 0x40;
    pub const NO_CODE: u32 = 0x80;
    pub const JUMPTABLERECOVERY_ON: u32 = 0x100;
    pub const JUMPTABLERECOVERY_DONT: u32 = 0x200;
    pub const RESTART_PENDING: u32 = 0x400;
    pub const UNIMPLEMENTED_PRESENT: u32 = 0x800;
    pub const BADDATA_PRESENT: u32 = 0x1000;
    pub const DOUBLE_PRECIS_ON: u32 = 0x2000;
    pub const TYPERECOVERY_EXCEEDED: u32 = 0x4000;
}

/// A comment the decompiler attaches (warnings).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Comment {
    pub addr: Address,
    pub text: String,
    /// In the function's header rather than at an instruction.
    pub header: bool,
}

/// One function.
pub struct Funcdata {
    pub glb: Rc<Architecture>,
    pub flags: u32,
    pub name: String,
    pub baseaddr: Address,
    pub size: i32,
    pub vbank: VarnodeBank,
    pub obank: PcodeOpBank,
    pub blocks: Blocks,
    /// The basic block graph.
    pub bblocks: BlockId,
    /// The structured graph (built later).
    pub sblocks: BlockId,
    pub funcp: FuncProto,
    pub qlst: Vec<FuncCallSpecs>,
    pub call_ids: usize,
    pub heritage: Heritage,
    pub comments: Vec<Comment>,
    /// Flow overrides by instruction address.
    pub flow_overrides: BTreeMap<Address, u32>,
    /// Dead-code delays installed for spaces (`Override::insertDeadcodeDelay`).
    pub deadcode_delay_override: BTreeMap<SpaceId, i32>,
    /// Variables mapped in this function's scope (`map address` while it
    /// is current): where, name, type and flags.
    pub local_symbols: Vec<(Address, String, crate::types::TypeId, u32)>,
    /// Symbols tied to a varnode by its hash at an instruction (`map hash`,
    /// `map unionfacet`): pc, hash, type, name, union field.
    pub dynamic_symbols: Vec<(Address, u64, crate::types::TypeId, String, Option<i32>)>,
    /// Constants shown in a given format (`map convert`): format, value,
    /// pc, hash.
    pub equates: Vec<(String, u64, Address, u64)>,
    /// Parameters and return storage set by hand (`map param`, `map
    /// return`): slot (-1 for the return), storage, type, name.
    pub proto_pieces: Vec<(i32, Address, i32, crate::types::TypeId, String)>,
    /// Varnodes this size or bigger may be laned registers.
    pub min_laned_size: i32,
    /// Storage that may be split into lanes (`lanedMap`).
    pub laned_map: BTreeMap<VarnodeData, crate::transform::LanedRegister>,
    pub clean_up_index: u32,
    pub high_level_index: u32,
    pub cast_phase_index: u32,
    /// The function's local scope (`localmap`).
    pub localmap: crate::database::ScopeId,
    /// The function's symbol, if it has one (`functionSymbol`).
    pub function_symbol: Option<crate::database::SymbolId>,
}

impl Funcdata {
    /// As `Funcdata::Funcdata`: a function, with a new local scope under
    /// its symbol's scope.
    pub fn new(glb: Rc<Architecture>, name: &str, addr: Address) -> Funcdata {
        let sym = {
            let db = glb.symboltab.borrow();
            let g = db.global_scope();
            db.query_function_at(&glb, g, &addr)
        };
        Self::new_with_symbol(glb, name, addr, sym)
    }

    /// As `Funcdata::Funcdata` given the function's symbol.
    pub fn new_with_symbol(
        glb: Rc<Architecture>,
        name: &str,
        addr: Address,
        sym: Option<crate::database::SymbolId>,
    ) -> Funcdata {
        let localmap = {
            let mut db = glb.symboltab.borrow_mut();
            let (id, parent) = match sym {
                Some(s) => (db.sym(s).symbol_id, db.sym(s).scope),
                None => (
                    (0x57AB12CDu64 << 32) | (addr.offset & 0xffffffff),
                    db.global_scope(),
                ),
            };
            match db.resolve_scope_id(id) {
                Some(existing) => existing,
                None => db
                    .new_scope_local(id, name, glb.spaces.stack, addr, parent)
                    .unwrap_or(parent),
            }
        };
        let mut fd = Self::new_bare(glb, name, addr);
        fd.localmap = localmap;
        fd.function_symbol = sym;
        fd.reset_local_window();
        fd
    }

    /// As `ScopeLocal::resetLocalWindow`, with this function's prototype.
    pub fn reset_local_window(&mut self) {
        let glb = self.glb.clone();
        let m = &glb.models[self.funcp.model.unwrap_or(glb.default_model)];
        let mut db = glb.symboltab.borrow_mut();
        if db.scope(self.localmap).local.is_some() {
            db.reset_local_window(
                self.localmap,
                m.stackgrowsnegative,
                &m.localrange,
                &m.paramrange,
            );
        }
    }

    pub(crate) fn new_bare(glb: Rc<Architecture>, name: &str, addr: Address) -> Funcdata {
        // Translate::getUniqueStart(ANALYSIS): the decompiler's own
        // temporaries start here, clear of SLEIGH's.
        let uniqbase = 0x10000000;
        let mut blocks = Blocks::default();
        let bblocks = blocks.alloc(BlockType::Graph);
        let sblocks = blocks.alloc(BlockType::Graph);
        let funcp = FuncProto::new_with_model(&glb, glb.default_model);
        let min_laned = glb.min_laned_size();
        let mut fd = Funcdata {
            heritage: Heritage::new(&glb),
            glb,
            flags: 0,
            name: name.to_string(),
            baseaddr: addr,
            size: 0,
            vbank: VarnodeBank::new(uniqbase),
            obank: PcodeOpBank::default(),
            blocks,
            bblocks,
            sblocks,
            funcp,
            qlst: Vec::new(),
            call_ids: 0,
            comments: Vec::new(),
            flow_overrides: BTreeMap::new(),
            deadcode_delay_override: BTreeMap::new(),
            local_symbols: Vec::new(),
            dynamic_symbols: Vec::new(),
            equates: Vec::new(),
            proto_pieces: Vec::new(),
            min_laned_size: min_laned,
            laned_map: BTreeMap::new(),
            clean_up_index: 0,
            high_level_index: 0,
            cast_phase_index: 0,
            localmap: 0,
            function_symbol: None,
        };
        fd.min_laned_size = min_laned;
        fd
    }

    // --- Accessors ---

    pub fn vn(&self, v: VarnodeId) -> &Varnode {
        &self.vbank.vns[v as usize]
    }
    pub fn vn_mut(&mut self, v: VarnodeId) -> &mut Varnode {
        &mut self.vbank.vns[v as usize]
    }
    pub fn op(&self, o: OpId) -> &PcodeOp {
        &self.obank.ops[o as usize]
    }
    pub fn op_mut(&mut self, o: OpId) -> &mut PcodeOp {
        &mut self.obank.ops[o as usize]
    }
    pub fn bl(&self, b: BlockId) -> &FlowBlock {
        self.blocks.get(b)
    }
    pub fn bl_mut(&mut self, b: BlockId) -> &mut FlowBlock {
        self.blocks.get_mut(b)
    }
    pub fn space(&self, s: SpaceId) -> &AddrSpace {
        self.glb.spaces.get(s)
    }
    pub fn constant_space(&self) -> SpaceId {
        self.glb.spaces.constant
    }
    /// The basic blocks in order.
    pub fn basic_blocks(&self) -> &[BlockId] {
        &self.bl(self.bblocks).list
    }
    pub fn num_calls(&self) -> usize {
        self.qlst.len()
    }
    pub fn is_jumptable_recovery_on(&self) -> bool {
        self.flags & ff::JUMPTABLERECOVERY_ON != 0
    }
    pub fn has_restart_pending(&self) -> bool {
        self.flags & ff::RESTART_PENDING != 0
    }
    pub fn set_restart_pending(&mut self, v: bool) {
        if v {
            self.flags |= ff::RESTART_PENDING;
        } else {
            self.flags &= !ff::RESTART_PENDING;
        }
    }
    pub fn is_high_on(&self) -> bool {
        self.flags & ff::HIGHLEVEL_ON != 0
    }
    pub fn has_unreachable_blocks(&self) -> bool {
        self.flags & ff::BLOCKS_UNREACHABLE != 0
    }
    pub fn heritage_pass(&self) -> i32 {
        self.heritage.pass
    }

    /// The position in `qlst` of a CALL or CALLIND op's spec
    /// (`getCallSpecs(op)`).
    pub fn call_specs_of(&self, op: OpId) -> Option<usize> {
        let o = self.op(op);
        if let Some(v) = o.get_in(0) {
            let vn = self.vn(v);
            if vn.loc.space == self.glb.spaces.fspec {
                return self.call_by_id(vn.loc.offset as usize);
            }
        }
        self.qlst.iter().position(|q| q.op == op)
    }

    /// The position in `qlst` of the spec with creation number `id`.
    pub fn call_by_id(&self, id: usize) -> Option<usize> {
        self.qlst.iter().position(|q| q.id == id)
    }

    pub fn next_call_id(&mut self) -> usize {
        self.call_ids += 1;
        self.call_ids - 1
    }

    /// As `Funcdata::sortCallSpecs`: dominance order.
    pub fn sort_call_specs(&mut self) {
        let mut q = std::mem::take(&mut self.qlst);
        q.sort_by_key(|fc| {
            let o = self.op(fc.op);
            let bi = o.parent.map_or(-1, |p| self.bl(p).index);
            (bi, o.order)
        });
        self.qlst = q;
    }

    // --- Warnings ---

    /// As `Funcdata::warning`: a comment at an instruction.
    pub fn warning(&mut self, txt: &str, ad: Address) {
        let msg = if self.flags & ff::JUMPTABLERECOVERY_ON != 0 {
            format!("WARNING (jumptable): {txt}")
        } else {
            format!("WARNING: {txt}")
        };
        if !self
            .comments
            .iter()
            .any(|c| c.addr == ad && c.text == msg && !c.header)
        {
            self.comments.push(Comment {
                addr: ad,
                text: msg,
                header: false,
            });
        }
    }

    /// As `Funcdata::warningHeader`.
    pub fn warning_header(&mut self, txt: &str) {
        let msg = if self.flags & ff::JUMPTABLERECOVERY_ON != 0 {
            format!("WARNING (jumptable): {txt}")
        } else {
            format!("WARNING: {txt}")
        };
        let ad = self.baseaddr;
        if !self.comments.iter().any(|c| c.header && c.text == msg) {
            self.comments.push(Comment {
                addr: ad,
                text: msg,
                header: true,
            });
        }
    }

    // --- The varnode bank ---

    fn class_of(flags: u32) -> u8 {
        if flags & vf::INPUT != 0 {
            0
        } else if flags & vf::WRITTEN != 0 {
            1
        } else {
            2
        }
    }

    fn keys(&self, v: VarnodeId) -> (LocKey, DefKey) {
        let vn = self.vn(v);
        let class = Self::class_of(vn.flags);
        let seq = match (class, vn.def) {
            (1, Some(d)) => self.op(d).start,
            _ => SEQ_MIN,
        };
        let cidx = if class == 2 { vn.create_index } else { 0 };
        (
            LocKey {
                addr: vn.loc,
                size: vn.size,
                class,
                seq,
                cidx,
            },
            DefKey {
                class,
                seq,
                addr: vn.loc,
                size: vn.size,
                cidx,
            },
        )
    }

    fn vb_alloc(&mut self, size: i32, loc: Address) -> VarnodeId {
        let sp = self.glb.spaces.get(loc.space);
        let (flags, nzm) = match sp.kind {
            SpaceType::Constant => (vf::CONSTANT, loc.offset),
            SpaceType::Fspec | SpaceType::Iop => (vf::ANNOTATION | vf::COVERDIRTY, u64::MAX),
            _ => (vf::COVERDIRTY, u64::MAX),
        };
        let cidx = self.vbank.create_index;
        self.vbank.create_index += 1;
        let id = self.vbank.vns.len() as VarnodeId;
        let zero = LocKey {
            addr: loc,
            size,
            class: 2,
            seq: SEQ_MIN,
            cidx,
        };
        self.vbank.vns.push(Varnode {
            flags,
            addlflags: 0,
            size,
            create_index: cidx,
            merge_group: 0,
            loc,
            def: None,
            high: None,
            mapentry: None,
            ty: None,
            temp_type: None,
            descend: Vec::new(),
            consumed: u64::MAX,
            nzm,
            lockey: zero,
            defkey: DefKey {
                class: 2,
                seq: SEQ_MIN,
                addr: loc,
                size,
                cidx,
            },
            gone: false,
        });
        id
    }

    fn vb_insert_trees(&mut self, v: VarnodeId) {
        let (lk, dk) = self.keys(v);
        self.vbank.loc_tree.insert(lk, v);
        self.vbank.def_tree.insert(dk, v);
        let vn = self.vn_mut(v);
        vn.lockey = lk;
        vn.defkey = dk;
    }

    fn vb_remove_trees(&mut self, v: VarnodeId) {
        let (lk, dk) = (self.vn(v).lockey, self.vn(v).defkey);
        if self.vbank.loc_tree.get(&lk) == Some(&v) {
            self.vbank.loc_tree.remove(&lk);
        }
        if self.vbank.def_tree.get(&dk) == Some(&v) {
            self.vbank.def_tree.remove(&dk);
        }
    }

    /// `VarnodeBank::create`: a new free varnode.
    fn vb_create(&mut self, size: i32, loc: Address) -> VarnodeId {
        let v = self.vb_alloc(size, loc);
        self.vb_insert_trees(v);
        v
    }

    /// `VarnodeBank::xref`: put a varnode in the trees, merging it into an
    /// equal one if there is one.
    fn vb_xref(&mut self, v: VarnodeId) -> VarnodeId {
        let (lk, dk) = self.keys(v);
        if let Some(&other) = self.vbank.loc_tree.get(&lk) {
            if other != v {
                self.vb_replace(v, other);
                self.vn_mut(v).gone = true;
                return other;
            }
        }
        self.vbank.loc_tree.insert(lk, v);
        self.vbank.def_tree.insert(dk, v);
        let vn = self.vn_mut(v);
        vn.lockey = lk;
        vn.defkey = dk;
        vn.flags |= vf::INSERT;
        v
    }

    /// `VarnodeBank::replace`: point every reader of `old` at `new`.
    fn vb_replace(&mut self, old: VarnodeId, new: VarnodeId) {
        let desc = std::mem::take(&mut self.vn_mut(old).descend);
        let mut keep = Vec::new();
        for op in desc {
            if self.op(op).output == Some(new) {
                keep.push(op);
                continue;
            }
            let i = match self.op(op).slot(old) {
                Some(i) => i,
                None => continue,
            };
            self.op_mut(op).inrefs[i] = None;
            self.vn_mut(new).descend.push(op);
            self.op_mut(op).inrefs[i] = Some(new);
        }
        self.vn_mut(old).descend = keep;
        self.vn_mut(old).flags |= vf::COVERDIRTY;
        self.vn_mut(new).flags |= vf::COVERDIRTY;
    }

    fn vb_make_free(&mut self, v: VarnodeId) {
        self.vb_remove_trees(v);
        {
            let vn = self.vn_mut(v);
            vn.def = None;
            vn.flags |= vf::COVERDIRTY;
            vn.flags &= !vf::WRITTEN;
            vn.flags &= !(vf::INSERT | vf::INPUT | vf::INDIRECT_CREATION);
        }
        self.vb_insert_trees(v);
    }

    fn vb_set_input(&mut self, v: VarnodeId) -> Result<VarnodeId> {
        if !self.vn(v).is_free() {
            return Err("Making input out of varnode which is not free".into());
        }
        if self.vn(v).is_constant() {
            return Err("Making input out of constant varnode".into());
        }
        self.vb_remove_trees(v);
        self.vn_mut(v).flags |= vf::INPUT | vf::COVERDIRTY;
        Ok(self.vb_xref(v))
    }

    fn vb_set_def(&mut self, v: VarnodeId, op: OpId) -> Result<VarnodeId> {
        if !self.vn(v).is_free() {
            let mut s = String::from("Defining varnode which is not free at ");
            let a = self.op(op).addr();
            s.push(self.space(a.space).shortcut);
            self.glb.print_raw_addr(&mut s, &a);
            return Err(Error(s));
        }
        if self.vn(v).is_constant() {
            return Err("Assignment to constant".into());
        }
        self.vb_remove_trees(v);
        {
            let vn = self.vn_mut(v);
            vn.def = Some(op);
            vn.flags |= vf::COVERDIRTY | vf::WRITTEN;
        }
        Ok(self.vb_xref(v))
    }

    fn vb_destroy(&mut self, v: VarnodeId) -> Result<()> {
        if self.vn(v).def.is_some() || !self.vn(v).descend.is_empty() {
            return Err("Deleting integrated varnode".into());
        }
        self.vb_remove_trees(v);
        self.vn_mut(v).gone = true;
        Ok(())
    }

    /// The varnode after `key` in location order: a live iteration that,
    /// like a `std::set` iterator, sees varnodes added behind it.
    pub fn loc_next(&self, key: Option<LocKey>) -> Option<VarnodeId> {
        use std::ops::Bound::{Excluded, Unbounded};
        match key {
            None => self.vbank.loc_tree.values().next().copied(),
            Some(k) => self
                .vbank
                .loc_tree
                .range((Excluded(k), Unbounded))
                .next()
                .map(|(_, v)| *v),
        }
    }

    /// As `Funcdata::fillinReadOnly`.
    pub fn fillin_read_only(&mut self, vn: VarnodeId) -> bool {
        if let Some(defop) = self.vn(vn).def {
            if self.op(defop).is_marker() {
                self.op_mut(defop).addlflags |= oaf::WARNING;
            } else if self.op(defop).addlflags & oaf::WARNING == 0 {
                self.op_mut(defop).addlflags |= oaf::WARNING;
                if !self.vn(vn).is_addr_force() || !self.vn(vn).has_no_descend() {
                    let a = self.vn(vn).loc;
                    let mut s = format!("Read-only address ({},", self.space(a.space).name);
                    self.glb.print_raw_addr(&mut s, &a);
                    s.push_str(") is written");
                    let pc = self.op(defop).addr();
                    self.warning(&s, pc);
                }
            }
            return false;
        }
        let size = self.vn(vn).size;
        if size > 8 {
            return false;
        }
        let a = self.vn(vn).loc;
        let Some(bytes) = self.glb.load_fill(a, size as usize) else {
            self.vn_mut(vn).flags &= !vf::READONLY;
            return true;
        };
        let mut res: u64 = 0;
        if self.space(a.space).is_big_endian() {
            for b in &bytes {
                res = (res << 8) | *b as u64;
            }
        } else {
            for b in bytes.iter().rev() {
                res = (res << 8) | *b as u64;
            }
        }
        let mut changemade = false;
        for op in self.vn(vn).descend.clone() {
            let Some(i) = self.op(op).slot(vn) else {
                continue;
            };
            if self.op(op).is_marker() {
                if self.op(op).opcode != Opcode::Indirect || i != 0 {
                    continue;
                }
                let outvn = self.op(op).output.unwrap();
                if self.vn(outvn).loc == a {
                    continue;
                }
                self.op_remove_input(op, 1);
                self.op_set_opcode(op, Opcode::Copy);
            }
            let cvn = self.new_constant(size, res);
            self.op_set_input(op, cvn, i);
            changemade = true;
        }
        changemade
    }

    /// As `Funcdata::splitUses`: one copy of the defining op per reader.
    pub fn split_uses(&mut self, vn: VarnodeId) -> Result<()> {
        let Some(op) = self.vn(vn).def else {
            return Ok(());
        };
        let desc = self.vn(vn).descend.clone();
        if desc.len() < 2 {
            return Ok(());
        }
        for useop in desc {
            let Some(slot) = self.op(useop).slot(vn) else {
                continue;
            };
            let n = self.op(op).num_input();
            let pc = self.op(op).addr();
            let newop = self.new_op(n, pc);
            let (s, a) = (self.vn(vn).size, self.vn(vn).loc);
            let newvn = self.new_varnode(s, a);
            let newvn = self.op_set_output(newop, newvn)?;
            let opc = self.op(op).opcode;
            self.op_set_opcode(newop, opc);
            for i in 0..n {
                let v = self.op(op).input(i);
                self.op_set_input(newop, v, i);
            }
            self.op_set_input(useop, newvn, slot);
            self.op_insert_before(newop, op);
        }
        Ok(())
    }

    /// Varnodes in location order (`beginLoc()`..`endLoc()`).
    pub fn loc_all(&self) -> Vec<VarnodeId> {
        self.vbank.loc_tree.values().copied().collect()
    }

    /// Varnodes in one space, by location.
    pub fn loc_space(&self, spc: SpaceId) -> Vec<VarnodeId> {
        let lo = LocKey {
            addr: Address::new(spc, 0),
            size: i32::MIN,
            class: 0,
            seq: SEQ_MIN,
            cidx: 0,
        };
        self.vbank
            .loc_tree
            .range(lo..)
            .take_while(|(k, _)| k.addr.space == spc)
            .map(|(_, v)| *v)
            .collect()
    }

    /// The first varnode at or after `addr` in location order, as a key.
    pub fn loc_lower(addr: Address) -> LocKey {
        LocKey {
            addr,
            size: i32::MIN,
            class: 0,
            seq: SEQ_MIN,
            cidx: 0,
        }
    }

    /// Varnodes with exactly this size and address (`beginLoc(s,addr)`).
    pub fn loc_size_addr(&self, size: i32, addr: Address) -> Vec<VarnodeId> {
        let lo = LocKey {
            addr,
            size,
            class: 0,
            seq: SEQ_MIN,
            cidx: 0,
        };
        self.vbank
            .loc_tree
            .range(lo..)
            .take_while(|(k, _)| k.addr == addr && k.size == size)
            .map(|(_, v)| *v)
            .collect()
    }

    /// Varnodes whose start is in `[from, to)` (by address only).
    pub fn loc_range(&self, from: Address, to: Address) -> Vec<VarnodeId> {
        self.vbank
            .loc_tree
            .range(Self::loc_lower(from)..Self::loc_lower(to))
            .map(|(_, v)| *v)
            .collect()
    }

    /// Varnodes whose start is at or after `from` up to and including
    /// address `last`.
    pub fn loc_range_incl(&self, from: Address, last: Address) -> Vec<VarnodeId> {
        self.vbank
            .loc_tree
            .range(Self::loc_lower(from)..)
            .take_while(|(k, _)| k.addr <= last)
            .map(|(_, v)| *v)
            .collect()
    }

    /// As `VarnodeBank::findInput`.
    pub fn find_input(&self, size: i32, loc: Address) -> Option<VarnodeId> {
        let k = LocKey {
            addr: loc,
            size,
            class: 0,
            seq: SEQ_MIN,
            cidx: 0,
        };
        let v = *self.vbank.loc_tree.get(&k)?;
        Some(v).filter(|v| self.vn(*v).is_input())
    }

    /// Input varnodes in def order starting at `addr` (`beginDef(input,addr)`).
    pub fn def_inputs_from(&self, addr: Address) -> Vec<VarnodeId> {
        let lo = DefKey {
            class: 0,
            seq: SEQ_MIN,
            addr,
            size: i32::MIN,
            cidx: 0,
        };
        self.vbank
            .def_tree
            .range(lo..)
            .take_while(|(k, _)| k.class == 0)
            .map(|(_, v)| *v)
            .collect()
    }

    /// Input varnodes in def order strictly before `addr`.
    pub fn def_inputs_before(&self, addr: Address) -> Vec<VarnodeId> {
        let lo = DefKey {
            class: 0,
            seq: SEQ_MIN,
            addr: Address::invalid(),
            size: i32::MIN,
            cidx: 0,
        };
        let hi = DefKey {
            class: 0,
            seq: SEQ_MIN,
            addr,
            size: i32::MIN,
            cidx: 0,
        };
        self.vbank.def_tree.range(lo..hi).map(|(_, v)| *v).collect()
    }

    // --- Creating varnodes (funcdata_varnode.cc) ---

    pub fn new_constant(&mut self, size: i32, val: u64) -> VarnodeId {
        let a = Address::new(self.glb.spaces.constant, val);
        let ct = self.unknown_type(size);
        let v = self.vb_create(size, a);
        self.vn_mut(v).ty = Some(ct);
        v
    }

    /// As `Funcdata::newVarnode`, with properties from the symbol scopes.
    pub fn new_varnode(&mut self, size: i32, addr: Address) -> VarnodeId {
        let ct = self.unknown_type(size);
        self.new_varnode_typed(size, addr, ct)
    }

    /// As `Funcdata::newVarnode(size, addr, type)`.
    pub fn new_varnode_typed(
        &mut self,
        size: i32,
        addr: Address,
        ct: crate::types::TypeId,
    ) -> VarnodeId {
        let v = self.vb_create(size, addr);
        self.vn_mut(v).ty = Some(ct);
        self.check_for_laned_register(size, addr);
        self.apply_scope_properties(v, Address::invalid());
        v
    }

    pub fn new_unique(&mut self, size: i32) -> VarnodeId {
        let ct = self.unknown_type(size);
        self.new_unique_typed(size, ct)
    }

    /// As `Funcdata::newUnique(size, type)`.
    pub fn new_unique_typed(&mut self, size: i32, ct: crate::types::TypeId) -> VarnodeId {
        let a = Address::new(self.glb.spaces.unique, self.vbank.uniqid);
        self.vbank.uniqid += size as u64;
        let v = self.vb_create(size, a);
        self.vn_mut(v).ty = Some(ct);
        self.check_for_laned_register(size, a);
        v
    }

    /// As `Funcdata::newVarnodeOut`.
    pub fn new_varnode_out(&mut self, size: i32, addr: Address, op: OpId) -> VarnodeId {
        let ct = self.unknown_type(size);
        let v = self.vb_alloc(size, addr);
        self.vn_mut(v).ty = Some(ct);
        self.vn_mut(v).def = Some(op);
        self.vn_mut(v).flags |= vf::WRITTEN | vf::COVERDIRTY;
        let v = self.vb_xref(v);
        self.op_mut(op).output = Some(v);
        self.check_for_laned_register(size, addr);
        let pc = self.op(op).addr();
        self.apply_scope_properties(v, pc);
        v
    }

    /// As `Funcdata::newUniqueOut`.
    pub fn new_unique_out(&mut self, size: i32, op: OpId) -> VarnodeId {
        let ct = self.unknown_type(size);
        let a = Address::new(self.glb.spaces.unique, self.vbank.uniqid);
        self.vbank.uniqid += size as u64;
        let v = self.vb_alloc(size, a);
        self.vn_mut(v).ty = Some(ct);
        self.vn_mut(v).def = Some(op);
        self.vn_mut(v).flags |= vf::WRITTEN | vf::COVERDIRTY;
        let v = self.vb_xref(v);
        self.op_mut(op).output = Some(v);
        self.check_for_laned_register(size, a);
        v
    }

    pub fn new_code_ref(&mut self, addr: Address) -> VarnodeId {
        let ct = self.glb.types.borrow_mut().get_type_code();
        let v = self.vb_create(1, addr);
        self.vn_mut(v).ty = Some(ct);
        self.vn_mut(v).flags |= vf::ANNOTATION;
        v
    }

    /// An annotation pointing at an op (`newVarnodeIop`).
    pub fn new_varnode_iop(&mut self, op: OpId) -> VarnodeId {
        let a = Address::new(self.glb.spaces.iop, op as u64);
        let ct = self.unknown_type(8);
        let v = self.vb_create(8, a);
        self.vn_mut(v).ty = Some(ct);
        v
    }

    /// A constant naming a space (`newVarnodeSpace`).
    pub fn new_varnode_space(&mut self, spc: SpaceId) -> VarnodeId {
        let a = Address::new(self.glb.spaces.constant, spc as u64);
        let ct = self.unknown_type(8);
        let v = self.vb_create(8, a);
        self.vn_mut(v).ty = Some(ct);
        v
    }

    /// An annotation pointing at a call spec (`newVarnodeCallSpecs`).
    pub fn new_varnode_call_specs(&mut self, idx: usize) -> VarnodeId {
        let a = Address::new(self.glb.spaces.fspec, idx as u64);
        let ct = self.unknown_type(8);
        let v = self.vb_create(8, a);
        self.vn_mut(v).ty = Some(ct);
        v
    }

    /// As `Funcdata::destroyVarnode`.
    pub fn destroy_varnode(&mut self, v: VarnodeId) {
        let desc = self.vn(v).descend.clone();
        for op in desc {
            if let Some(i) = self.op(op).slot(v) {
                self.op_mut(op).inrefs[i] = None;
            }
        }
        if let Some(d) = self.vn(v).def {
            self.op_mut(d).output = None;
            self.vn_mut(v).def = None;
        }
        self.vn_mut(v).descend.clear();
        let _ = self.vb_destroy(v);
    }

    pub fn delete_varnode(&mut self, v: VarnodeId) {
        let _ = self.vb_destroy(v);
    }

    /// As `Funcdata::setInputVarnode`.
    pub fn set_input_varnode(&mut self, v: VarnodeId) -> Result<VarnodeId> {
        if self.vn(v).is_input() {
            return Ok(v);
        }
        let (addr, size) = (self.vn(v).loc, self.vn(v).size);
        let end = self.glb.spaces.add(&addr, size as i64);
        let before = self.def_inputs_before(end);
        if let Some(&invn) = before.last() {
            if self.vn(invn).is_input() {
                let o1 = self.vn_overlap(v, invn);
                let o2 = self.vn_overlap(invn, v);
                if o1 != -1 || o2 != -1 {
                    if self.vn(v).size == self.vn(invn).size && self.vn(v).loc == self.vn(invn).loc
                    {
                        return Ok(invn);
                    }
                    return Err("Overlapping input varnodes".into());
                }
            }
        }
        let v = self.vb_set_input(v)?;
        self.set_varnode_properties(v);
        let glb = self.glb.clone();
        let eff = self.funcp.has_effect(&glb, &addr, size);
        if eff == effect::UNAFFECTED {
            self.vn_mut(v).flags |= vf::UNAFFECTED;
        }
        if eff == effect::RETURN_ADDRESS {
            self.vn_mut(v).flags |= vf::UNAFFECTED | vf::RETURN_ADDRESS;
        }
        Ok(v)
    }

    /// As `Funcdata::setVarnodeProperties` (covers come with merging).
    fn set_varnode_properties(&mut self, v: VarnodeId) {
        if !self.vn(v).is_mapped() {
            let up = self.get_use_point(v);
            self.apply_scope_properties(v, up);
        }
    }

    /// The flags the local scope gives storage (`queryProperties` with no
    /// use point).
    pub fn query_properties(&self, addr: &Address, size: i32) -> u32 {
        let db = self.glb.symboltab.borrow();
        db.query_properties(&self.glb, self.localmap, addr, size, &Address::invalid())
            .1
    }

    /// The type of `size` unknown bytes (`getBase(size, TYPE_UNKNOWN)`).
    pub fn unknown_type(&self, size: i32) -> crate::types::TypeId {
        self.glb
            .types
            .borrow_mut()
            .get_base(size, crate::types::Meta::Unknown)
    }

    /// Look `vn` up in the local scope and take a symbol's properties or
    /// the scope's flags (the tail of `newVarnode` and
    /// `setVarnodeProperties`).
    fn apply_scope_properties(&mut self, v: VarnodeId, usepoint: Address) {
        let (addr, size) = (self.vn(v).loc, self.vn(v).size);
        let (entry, flags) = {
            let db = self.glb.symboltab.borrow();
            db.query_properties(&self.glb, self.localmap, &addr, size, &usepoint)
        };
        match entry {
            Some(e) => {
                self.set_symbol_properties(v, e);
            }
            None => self.vn_mut(v).flags |= flags & !vf::TYPELOCK,
        }
    }

    /// As `Varnode::setSymbolProperties`.
    pub fn set_symbol_properties(&mut self, v: VarnodeId, e: crate::database::EntryId) -> bool {
        let mut res = self.entry_update_type(e, v);
        let (locked, all) = {
            let db = self.glb.symboltab.borrow();
            let sym = db.entry(e).symbol;
            (db.sym(sym).is_type_locked(), db.entry_all_flags(e))
        };
        if locked && self.vn(v).mapentry != Some(e) {
            self.vn_mut(v).mapentry = Some(e);
            self.high_set_symbol(v);
            res = true;
        }
        self.vn_mut(v).flags |= all & !vf::TYPELOCK;
        res
    }

    /// As `SymbolEntry::updateType`.
    pub fn entry_update_type(&mut self, e: crate::database::EntryId, v: VarnodeId) -> bool {
        let dt = {
            let db = self.glb.symboltab.borrow();
            let sym = db.entry(e).symbol;
            if !db.sym(sym).is_type_locked() {
                return false;
            }
            let (a, s) = (self.vn(v).loc, self.vn(v).size);
            db.entry_sized_type(&self.glb, e, &a, s)
        };
        match dt {
            Some(dt) => self.vn_update_type(v, dt, true, true),
            None => false,
        }
    }

    /// As `Varnode::updateType(ct, lock, override)`.
    pub fn vn_update_type(
        &mut self,
        v: VarnodeId,
        ct: crate::types::TypeId,
        mut lock: bool,
        over: bool,
    ) -> bool {
        if self.glb.types.borrow().meta(ct) == crate::types::Meta::Unknown {
            lock = false;
        }
        let vn = self.vn(v);
        if vn.is_type_lock() && !over {
            return false;
        }
        if vn.ty == Some(ct) && vn.is_type_lock() == lock {
            return false;
        }
        let vn = self.vn_mut(v);
        vn.flags &= !vf::TYPELOCK;
        if lock {
            vn.flags |= vf::TYPELOCK;
        }
        vn.ty = Some(ct);
        self.high_type_dirty(v);
        true
    }

    /// `HighVariable::setSymbol` for a varnode's high, once highs exist.
    pub fn high_set_symbol(&mut self, _v: VarnodeId) {}

    /// `HighVariable::typeDirty` for a varnode's high, once highs exist.
    pub fn high_type_dirty(&mut self, _v: VarnodeId) {}

    // --- Operations (funcdata_op.cc) ---

    pub fn new_op(&mut self, inputs: usize, pc: Address) -> OpId {
        let u = self.obank.next_uniq();
        self.obank
            .create(inputs, SeqNum { pc, uniq: u }, Opcode::Copy)
    }

    pub fn new_op_seq(&mut self, inputs: usize, sq: SeqNum) -> OpId {
        self.obank.create(inputs, sq, Opcode::Copy)
    }

    /// As `Funcdata::opSetOpcode`: also resets the op's flags from its
    /// TypeOp.
    pub fn op_set_opcode(&mut self, op: OpId, opc: Opcode) {
        self.obank.change_opcode(op, opc);
        let o = self.op_mut(op);
        o.flags &= !crate::typeop::OPFLAGS_MASK;
        o.flags |= crate::typeop::opflags(opc);
    }

    pub fn op_mark_halt(&mut self, op: OpId, flag: u32) {
        let f =
            flag & (of::HALT | of::BADINSTRUCTION | of::UNIMPLEMENTED | of::NORETURN | of::MISSING);
        self.op_mut(op).flags |= f;
    }

    pub fn op_unset_output(&mut self, op: OpId) {
        let Some(v) = self.op(op).output else { return };
        self.op_mut(op).output = None;
        self.vb_make_free(v);
    }

    pub fn op_set_output(&mut self, op: OpId, v: VarnodeId) -> Result<VarnodeId> {
        if self.op(op).output == Some(v) {
            return Ok(v);
        }
        if self.op(op).output.is_some() {
            self.op_unset_output(op);
        }
        if let Some(d) = self.vn(v).def {
            self.op_unset_output(d);
        }
        let v = self.vb_set_def(v, op)?;
        self.set_varnode_properties(v);
        self.op_mut(op).output = Some(v);
        Ok(v)
    }

    pub fn op_unset_input(&mut self, op: OpId, slot: usize) {
        if let Some(v) = self.op(op).inrefs[slot] {
            let d = &mut self.vn_mut(v).descend;
            if let Some(k) = d.iter().position(|x| *x == op) {
                d.remove(k);
            }
            self.vn_mut(v).flags |= vf::COVERDIRTY;
        }
        self.op_mut(op).inrefs[slot] = None;
    }

    pub fn op_set_input(&mut self, op: OpId, mut v: VarnodeId, slot: usize) {
        if self.op(op).inrefs[slot] == Some(v) {
            return;
        }
        if self.vn(v).is_constant() && !self.vn(v).descend.is_empty() && !self.vn(v).is_spacebase()
        {
            let (s, o) = (self.vn(v).size, self.vn(v).loc.offset);
            v = self.new_constant(s, o);
        }
        if self.op(op).inrefs[slot].is_some() {
            self.op_unset_input(op, slot);
        }
        self.vn_mut(v).descend.push(op);
        self.vn_mut(v).flags |= vf::COVERDIRTY;
        self.op_mut(op).inrefs[slot] = Some(v);
    }

    pub fn op_swap_input(&mut self, op: OpId, s1: usize, s2: usize) {
        self.op_mut(op).inrefs.swap(s1, s2);
    }

    pub fn op_set_all_input(&mut self, op: OpId, vs: &[VarnodeId]) {
        for i in 0..self.op(op).num_input() {
            if self.op(op).inrefs[i].is_some() {
                self.op_unset_input(op, i);
            }
        }
        self.op_mut(op).inrefs = vec![None; vs.len()];
        for (i, v) in vs.iter().enumerate() {
            self.op_set_input(op, *v, i);
        }
    }

    pub fn op_remove_input(&mut self, op: OpId, slot: usize) {
        self.op_unset_input(op, slot);
        self.op_mut(op).inrefs.remove(slot);
    }

    pub fn op_insert_input(&mut self, op: OpId, v: VarnodeId, slot: usize) {
        self.op_mut(op).inrefs.insert(slot, None);
        self.op_set_input(op, v, slot);
    }

    pub fn op_mark_start_basic(&mut self, op: OpId) {
        self.op_mut(op).flags |= of::STARTBASIC;
    }

    pub fn op_mark_start_instruction(&mut self, op: OpId) {
        self.op_mut(op).flags |= of::STARTMARK;
    }

    pub fn op_dead_insert_after(&mut self, op: OpId, prev: OpId) {
        self.obank.insert_after_dead(op, prev);
    }

    // Block op lists.

    /// Insert `op` into block `bl` before `before` (or at the end), as
    /// `BlockBasic::insert`, keeping the order numbers.
    fn block_insert(&mut self, bl: BlockId, before: Option<OpId>, op: OpId) {
        let prev = match before {
            Some(b) => self.op(b).blk_prev,
            None => self.bl(bl).ops.tail,
        };
        {
            let o = self.op_mut(op);
            o.parent = Some(bl);
            o.blk_prev = prev;
            o.blk_next = before;
        }
        match prev {
            Some(p) => self.op_mut(p).blk_next = Some(op),
            None => self.bl_mut(bl).ops.head = Some(op),
        }
        match before {
            Some(b) => self.op_mut(b).blk_prev = Some(op),
            None => self.bl_mut(bl).ops.tail = Some(op),
        }
        self.bl_mut(bl).ops.len += 1;
        let ordbefore: u32 = match prev {
            None => 2,
            Some(p) => self.op(p).order,
        };
        let ordafter: u32 = match before {
            None => {
                let a = ordbefore.wrapping_add(0x1000000);
                if a <= ordbefore {
                    u32::MAX
                } else {
                    a
                }
            }
            Some(b) => self.op(b).order,
        };
        if ordafter.wrapping_sub(ordbefore) <= 1 {
            self.block_set_order(bl);
        } else {
            self.op_mut(op).order = ordafter / 2 + ordbefore / 2;
        }
        if self.op(op).is_branch() && self.op(op).opcode == Opcode::BranchInd {
            self.bl_mut(bl).flags |= F_SWITCH_OUT;
        }
    }

    fn block_set_order(&mut self, bl: BlockId) {
        let n = self.bl(bl).ops.len as u32;
        let step = (u32::MAX / n.max(1)).wrapping_sub(1);
        let mut count: u32 = 0;
        let mut cur = self.bl(bl).ops.head;
        while let Some(c) = cur {
            count = count.wrapping_add(step);
            self.op_mut(c).order = count;
            cur = self.op(c).blk_next;
        }
    }

    fn block_remove(&mut self, op: OpId) {
        let Some(bl) = self.op(op).parent else { return };
        let (prev, next) = (self.op(op).blk_prev, self.op(op).blk_next);
        match prev {
            Some(p) => self.op_mut(p).blk_next = next,
            None => self.bl_mut(bl).ops.head = next,
        }
        match next {
            Some(n) => self.op_mut(n).blk_prev = prev,
            None => self.bl_mut(bl).ops.tail = prev,
        }
        self.bl_mut(bl).ops.len -= 1;
        let o = self.op_mut(op);
        o.parent = None;
        o.blk_prev = None;
        o.blk_next = None;
    }

    /// The ops of a basic block in order.
    pub fn block_ops(&self, bl: BlockId) -> Vec<OpId> {
        let mut v = Vec::with_capacity(self.bl(bl).ops.len);
        let mut cur = self.bl(bl).ops.head;
        while let Some(c) = cur {
            v.push(c);
            cur = self.op(c).blk_next;
        }
        v
    }

    pub fn first_op(&self, bl: BlockId) -> Option<OpId> {
        self.bl(bl).ops.head
    }

    pub fn last_op(&self, bl: BlockId) -> Option<OpId> {
        self.bl(bl).ops.tail
    }

    /// As `Funcdata::opInsert`.
    pub fn op_insert(&mut self, op: OpId, bl: BlockId, before: Option<OpId>) {
        self.obank.mark_alive(op);
        self.block_insert(bl, before, op);
    }

    pub fn op_uninsert(&mut self, op: OpId) {
        self.obank.mark_dead(op);
        self.block_remove(op);
    }

    pub fn op_unlink(&mut self, op: OpId) {
        self.op_unset_output(op);
        for i in 0..self.op(op).num_input() {
            self.op_unset_input(op, i);
        }
        if self.op(op).parent.is_some() {
            self.op_uninsert(op);
        }
    }

    pub fn op_destroy(&mut self, op: OpId) {
        if let Some(out) = self.op(op).output {
            self.destroy_varnode(out);
        }
        for i in 0..self.op(op).num_input() {
            if self.op(op).inrefs[i].is_some() {
                self.op_unset_input(op, i);
            }
        }
        if self.op(op).parent.is_some() {
            self.obank.mark_dead(op);
            self.block_remove(op);
        }
    }

    pub fn op_destroy_raw(&mut self, op: OpId) {
        for i in 0..self.op(op).num_input() {
            if let Some(v) = self.op(op).inrefs[i] {
                self.destroy_varnode(v);
            }
        }
        if let Some(out) = self.op(op).output {
            self.destroy_varnode(out);
        }
        self.obank.destroy(op);
    }

    /// As `Funcdata::opDeadAndGone`.
    pub fn op_dead_and_gone(&mut self, op: OpId) {
        self.obank.destroy(op);
    }

    /// As `Funcdata::opInsertBefore`: never between INDIRECTs and their op.
    pub fn op_insert_before(&mut self, op: OpId, follow: OpId) {
        let parent = self.op(follow).parent.expect("op not in a block");
        let mut at = Some(follow);
        if self.op(op).opcode != Opcode::Indirect {
            while let Some(a) = at {
                let prev = self.op(a).blk_prev;
                match prev {
                    Some(p) if self.op(p).opcode == Opcode::Indirect => at = Some(p),
                    _ => break,
                }
            }
        }
        self.op_insert(op, parent, at);
    }

    /// As `Funcdata::opInsertAfter`: never before MULTIEQUALs.
    pub fn op_insert_after(&mut self, op: OpId, mut prev: OpId) {
        if self.op(prev).is_marker() && self.op(prev).opcode == Opcode::Indirect {
            let invn = self.op(prev).input(1);
            if self.vn(invn).loc.space == self.glb.spaces.iop {
                let targ = self.vn(invn).loc.offset as OpId;
                if !self.op(targ).is_dead() {
                    prev = targ;
                }
            }
        }
        let parent = self.op(prev).parent.expect("op not in a block");
        let mut at = self.op(prev).blk_next;
        if self.op(op).opcode != Opcode::MultiEqual {
            while let Some(a) = at {
                if self.op(a).opcode != Opcode::MultiEqual {
                    break;
                }
                at = self.op(a).blk_next;
            }
        }
        self.op_insert(op, parent, at);
    }

    /// As `Funcdata::opInsertBegin`: after any MULTIEQUALs.
    pub fn op_insert_begin(&mut self, op: OpId, bl: BlockId) {
        let mut at = self.bl(bl).ops.head;
        if self.op(op).opcode != Opcode::MultiEqual {
            while let Some(a) = at {
                if self.op(a).opcode != Opcode::MultiEqual {
                    break;
                }
                at = self.op(a).blk_next;
            }
        }
        self.op_insert(op, bl, at);
    }

    /// As `Funcdata::opInsertEnd`: before any final branch.
    pub fn op_insert_end(&mut self, op: OpId, bl: BlockId) {
        let mut at = None;
        if let Some(t) = self.bl(bl).ops.tail {
            if self.op(t).is_flow_break() {
                at = Some(t);
            }
        }
        self.op_insert(op, bl, at);
    }

    /// As `Funcdata::newIndirectOp`.
    pub fn new_indirect_op(&mut self, indeffect: OpId, addr: Address, sz: i32, extra: u32) -> OpId {
        let newin = self.new_varnode(sz, addr);
        let pc = self.op(indeffect).addr();
        let newop = self.new_op(2, pc);
        self.op_mut(newop).flags |= extra;
        self.new_varnode_out(sz, addr, newop);
        self.op_set_opcode(newop, Opcode::Indirect);
        self.op_set_input(newop, newin, 0);
        let iop = self.new_varnode_iop(indeffect);
        self.op_set_input(newop, iop, 1);
        self.op_insert_before(newop, indeffect);
        newop
    }

    /// As `Funcdata::newIndirectCreation`.
    pub fn new_indirect_creation(
        &mut self,
        indeffect: OpId,
        addr: Address,
        sz: i32,
        possibleout: bool,
    ) -> OpId {
        let newin = self.new_constant(sz, 0);
        let pc = self.op(indeffect).addr();
        let newop = self.new_op(2, pc);
        self.op_mut(newop).flags |= of::INDIRECT_CREATION;
        let newout = self.new_varnode_out(sz, addr, newop);
        if !possibleout {
            self.vn_mut(newin).flags |= vf::INDIRECT_CREATION;
        }
        self.vn_mut(newout).flags |= vf::INDIRECT_CREATION;
        self.op_set_opcode(newop, Opcode::Indirect);
        self.op_set_input(newop, newin, 0);
        let iop = self.new_varnode_iop(indeffect);
        self.op_set_input(newop, iop, 1);
        self.op_insert_before(newop, indeffect);
        newop
    }

    /// As `Funcdata::totalReplace`.
    pub fn total_replace(&mut self, v: VarnodeId, newv: VarnodeId) {
        let desc = self.vn(v).descend.clone();
        for op in desc {
            if let Some(i) = self.op(op).slot(v) {
                self.op_set_input(op, newv, i);
            }
        }
    }

    // --- Blocks (funcdata_block.cc) ---

    pub fn set_basic_block_range(&mut self, bl: BlockId, beg: Address, end: Address) {
        let b = self.bl_mut(bl);
        b.cover = RangeList::default();
        b.cover.insert(beg.space, beg.offset, end.offset);
    }

    /// A basic block's first address (`BlockBasic::getStart`).
    pub fn block_start(&self, bl: BlockId) -> Address {
        match self.bl(bl).cover.ranges.first() {
            Some(r) => Address::new(r.space, r.first),
            None => Address::invalid(),
        }
    }

    pub fn block_stop(&self, bl: BlockId) -> Address {
        match self.bl(bl).cover.ranges.last() {
            Some(r) => Address::new(r.space, r.last),
            None => Address::invalid(),
        }
    }

    /// As `Funcdata::structureReset` (without jump tables yet).
    pub fn structure_reset(&mut self) -> Result<()> {
        self.flags &= !ff::BLOCKS_UNREACHABLE;
        let mut rootlist = Vec::new();
        let g = self.bblocks;
        self.blocks.structure_loops(g, &mut rootlist)?;
        self.blocks.calc_forward_dominator(g, &rootlist)?;
        if rootlist.len() > 1 {
            self.flags |= ff::BLOCKS_UNREACHABLE;
        }
        self.bl_mut(self.sblocks).list.clear();
        self.heritage.force_restructure();
        Ok(())
    }

    /// As `Funcdata::opZeroMulti`.
    pub fn op_zero_multi(&mut self, op: OpId) {
        if self.op(op).num_input() == 0 {
            let out = self.op(op).output.expect("MULTIEQUAL output");
            let (s, a) = (self.vn(out).size, self.vn(out).loc);
            let nv = self.new_varnode(s, a);
            self.op_insert_input(op, nv, 0);
            let _ = self.set_input_varnode(nv);
            self.op_set_opcode(op, Opcode::Copy);
        } else if self.op(op).num_input() == 1 {
            self.op_set_opcode(op, Opcode::Copy);
        }
    }

    fn branch_remove_internal(&mut self, bb: BlockId, num: usize) {
        if self.bl(bb).size_out() == 2 {
            if let Some(l) = self.last_op(bb) {
                self.op_destroy(l);
            }
        }
        let bbout = self.bl(bb).get_out(num);
        let blocknum = self.bl(bbout).get_in_index(bb);
        self.blocks.remove_edge(bb, bbout);
        for op in self.block_ops(bbout) {
            if self.op(op).opcode != Opcode::MultiEqual {
                continue;
            }
            self.op_remove_input(op, blocknum as usize);
            self.op_zero_multi(op);
        }
    }

    fn block_remove_internal(&mut self, bb: BlockId, unreachable: bool) {
        if !unreachable {
            // pushMultiequals and MULTIEQUAL patching come with
            // removeDoNothingBlock; only unreachable removal is used so far.
        }
        for op in self.block_ops(bb) {
            // Ops may refer to each other; unlink everything first.
            let _ = op;
        }
        let ops = self.block_ops(bb);
        for &op in &ops {
            if let Some(out) = self.op(op).output {
                let desc = self.vn(out).descend.clone();
                for d in desc {
                    let p = self.op(d).parent;
                    let outside = p.is_some_and(|p| !self.bl(p).is_dead());
                    if outside {
                        // Replace readers outside with a free varnode.
                        let (s, a) = (self.vn(out).size, self.vn(out).loc);
                        let nv = self.new_varnode(s, a);
                        if let Some(slot) = self.op(d).slot(out) {
                            self.op_set_input(d, nv, slot);
                        }
                    }
                }
            }
        }
        for &op in &ops {
            self.op_destroy(op);
        }
        let g = self.bblocks;
        self.blocks.remove_block(g, bb);
    }

    /// As `Funcdata::removeUnreachableBlocks`.
    pub fn remove_unreachable_blocks(&mut self, issuewarning: bool, checkexistence: bool) -> bool {
        let list = self.basic_blocks().to_vec();
        if checkexistence {
            let mut all = true;
            for &b in &list {
                if self.bl(b).is_entry_point() {
                    continue;
                }
                if self.bl(b).immed_dom.is_none() {
                    all = false;
                    break;
                }
            }
            if all {
                return false;
            }
        } else if !self.has_unreachable_blocks() {
            return false;
        }
        let Some(entry) = list.iter().copied().find(|b| self.bl(*b).is_entry_point()) else {
            return false;
        };
        let g = self.bblocks;
        let unreach = self.blocks.collect_reachable(g, entry, true);
        for &b in &unreach {
            self.bl_mut(b).flags |= F_DEAD;
            if issuewarning {
                let st = self.block_start(b);
                let mut s = format!("Removing unreachable block ({},", self.space(st.space).name);
                self.glb.print_raw_addr(&mut s, &st);
                s.push(')');
                self.warning_header(&s);
            }
        }
        for &b in &unreach {
            while self.bl(b).size_out() > 0 {
                self.branch_remove_internal(b, 0);
            }
        }
        for &b in &unreach {
            self.block_remove_internal(b, true);
        }
        let _ = self.structure_reset();
        true
    }

    // --- Raw printing (printRaw) ---

    /// As `Varnode::printRawNoMarkup`; returns the expected size.
    pub fn print_vn_no_markup(&self, s: &mut String, v: VarnodeId) -> i32 {
        let vn = self.vn(v);
        let sp = self.space(vn.loc.space);
        if let Some(name) = self.glb.register_name(vn.loc.space, vn.loc.offset, vn.size) {
            let point = self.glb.register(name).expect("register");
            s.push_str(name);
            let off = vn.loc.offset - point.offset;
            if off != 0 {
                s.push_str(&format!("+{off}"));
            }
            return point.size as i32;
        }
        s.push(sp.shortcut);
        match sp.kind {
            SpaceType::Iop => self.print_iop(s, vn.loc.offset as OpId),
            SpaceType::Fspec => {
                let Some(k) = self.call_by_id(vn.loc.offset as usize) else {
                    s.push_str("func_?");
                    return self.glb.default_size;
                };
                let fc = &self.qlst[k];
                if !fc.name.is_empty() {
                    s.push_str(&fc.name);
                } else {
                    s.push_str("func_");
                    self.glb.print_raw_addr(s, &fc.entryaddress);
                }
            }
            _ => self.glb.print_raw_addr(s, &vn.loc),
        }
        self.glb.default_size
    }

    fn print_iop(&self, s: &mut String, op: OpId) {
        let o = self.op(op);
        if !o.is_branch() {
            self.print_seq(s, &o.start);
            return;
        }
        let Some(bs) = o.parent else {
            self.print_seq(s, &o.start);
            return;
        };
        let bl = if self.bl(bs).size_out() == 2 {
            if o.is_fallthru_true() {
                self.bl(bs).get_out(0)
            } else {
                self.bl(bs).get_out(1)
            }
        } else {
            self.bl(bs).get_out(0)
        };
        s.push_str("code_");
        let st = self.block_start(bl);
        s.push(self.space(st.space).shortcut);
        self.glb.print_raw_addr(s, &st);
    }

    pub fn print_seq(&self, s: &mut String, sq: &SeqNum) {
        self.glb.print_raw_addr(s, &sq.pc);
        s.push_str(&format!(":{:x}", sq.uniq));
    }

    /// As `Varnode::printRaw`.
    pub fn print_vn(&self, s: &mut String, v: Option<VarnodeId>) {
        let Some(v) = v else {
            s.push_str("<null>");
            return;
        };
        let expect = self.print_vn_no_markup(s, v);
        let vn = self.vn(v);
        if expect != vn.size {
            // The stream is still in hex from the address.
            s.push_str(&format!(":{:x}", vn.size));
        }
        if vn.flags & vf::INPUT != 0 {
            s.push_str("(i)");
        }
        if vn.is_written() {
            s.push('(');
            self.print_seq(s, &self.op(vn.def.unwrap()).start);
            s.push(')');
        }
        if vn.flags & (vf::INSERT | vf::CONSTANT) == 0 {
            s.push_str("(free)");
        }
    }

    /// `Block_N:addr`, as `FlowBlock::printShortHeader`.
    pub fn print_short_header(&self, s: &mut String, bl: BlockId) {
        s.push_str(&format!("Block_{}", self.bl(bl).index));
        let st = self.block_start(bl);
        if !st.is_invalid() {
            s.push(':');
            self.glb.print_raw_addr(s, &st);
        }
    }

    /// As `PcodeOp::printRaw` (each TypeOp's printRaw).
    pub fn print_op(&self, s: &mut String, op: OpId) {
        crate::typeop::print_raw(self, s, op)
    }

    /// As `Funcdata::printRaw`.
    pub fn print_raw(&self) -> Result<String> {
        let mut s = String::new();
        let list = self.basic_blocks().to_vec();
        if list.is_empty() {
            if self.obank.optree.is_empty() {
                return Err("No operations to print".into());
            }
            s.push_str("Raw operations: \n");
            for &op in self.obank.optree.values() {
                self.print_seq(&mut s, &self.op(op).start);
                s.push_str(":\t");
                self.print_op(&mut s, op);
                s.push('\n');
            }
            return Ok(s);
        }
        // BlockGraph::printRaw: its header, then each block.
        s.push_str(&format!("{}\n", self.bl(self.bblocks).index));
        for (k, &bl) in list.iter().enumerate() {
            if k > 0 {
                self.print_raw_implied_goto(&mut s, list[k - 1], bl);
            }
            s.push_str("Basic Block ");
            s.push_str(&format!("{}", self.bl(bl).index));
            let (st, sp) = (self.block_start(bl), self.block_stop(bl));
            if !st.is_invalid() && !sp.is_invalid() {
                s.push(' ');
                self.glb.print_raw_addr(&mut s, &st);
                s.push('-');
                self.glb.print_raw_addr(&mut s, &sp);
            }
            s.push('\n');
            for op in self.block_ops(bl) {
                self.print_seq(&mut s, &self.op(op).start);
                s.push_str(":\t");
                self.print_op(&mut s, op);
                s.push('\n');
            }
        }
        Ok(s)
    }

    fn print_raw_implied_goto(&self, s: &mut String, bl: BlockId, next: BlockId) {
        if self.bl(bl).size_out() != 1 {
            return;
        }
        let out = self.bl(bl).get_out(0);
        if out == next {
            return;
        }
        if let Some(l) = self.last_op(bl) {
            if self.op(l).is_branch() {
                return;
            }
        }
        let stop = self.block_stop(bl);
        self.glb.print_raw_addr(s, &stop);
        s.push_str(":   \t[ goto ");
        self.print_short_header(s, out);
        s.push_str(" ]\n");
    }
}
