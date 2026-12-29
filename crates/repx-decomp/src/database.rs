// Ported from Ghidra 12.0.3's database.hh and database.cc (symbols, their
// storage entries, scopes and the database of scopes), rangemap.hh (the
// address map of a scope), crc32.cc and the parts of varmap.cc that make a
// function's local scope a scope (ScopeLocal's constructor,
// resetLocalWindow, markNotMapped, isUnmappedUnaliased and
// buildVariableName) (Apache-2.0); see third_party/ghidra/NOTICE.
//! Symbols and scopes: what has a name, where it lives, and the default
//! names (`uVar1`, `param_2`, `iStack_10`, `DAT_...`) the decompiler gives
//! what has none.
//!
//! Scopes, symbols and their entries live in arenas of the [`Database`],
//! which the architecture owns; ids stand for Ghidra's pointers.

use crate::address::*;
use crate::arch::Architecture;
use crate::ir::vf;
use crate::types::{Meta, TypeId};
use std::collections::BTreeMap;

pub type ScopeId = u32;
pub type SymbolId = u32;
pub type EntryId = u32;

/// `Symbol::ID_BASE`.
pub const ID_BASE: u64 = 0x4000000000000000;

// Symbol display flags.
pub mod disp {
    pub const FORCE_HEX: u32 = 1;
    pub const FORCE_DEC: u32 = 2;
    pub const FORCE_OCT: u32 = 3;
    pub const FORCE_BIN: u32 = 4;
    pub const FORCE_CHAR: u32 = 5;
    pub const SIZE_TYPELOCK: u32 = 8;
    pub const ISOLATE: u32 = 16;
    pub const MERGE_PROBLEMS: u32 = 32;
    pub const IS_THIS_PTR: u32 = 64;
}

// Symbol categories.
pub mod cat {
    pub const NO_CATEGORY: i16 = -1;
    pub const FUNCTION_PARAMETER: i16 = 0;
    pub const EQUATE: i16 = 1;
    pub const UNION_FACET: i16 = 2;
    pub const FAKE_INPUT: i16 = 3;
}

/// The CRC-32 table (crc32.cc).
fn crc32tab() -> &'static [u32; 256] {
    use std::sync::OnceLock;
    static T: OnceLock<[u32; 256]> = OnceLock::new();
    T.get_or_init(|| {
        let mut t = [0u32; 256];
        for (n, e) in t.iter_mut().enumerate() {
            let mut c = n as u32;
            for _ in 0..8 {
                c = if c & 1 != 0 {
                    0xEDB88320 ^ (c >> 1)
                } else {
                    c >> 1
                };
            }
            *e = c;
        }
        t
    })
}

/// `crc_update`.
pub fn crc_update(reg: u32, val: u32) -> u32 {
    crc32tab()[((reg ^ val) & 0xff) as usize] ^ (reg >> 8)
}

/// One place a symbol is stored (`SymbolEntry`).
#[derive(Clone, Debug)]
pub struct SymbolEntry {
    pub symbol: SymbolId,
    pub extraflags: u32,
    /// Invalid for a dynamic entry.
    pub addr: Address,
    pub hash: u64,
    pub offset: i32,
    pub size: i32,
    pub uselimit: RangeList,
    pub live: bool,
}

impl SymbolEntry {
    pub fn is_piece(&self) -> bool {
        self.extraflags & (vf::PRECISLO | vf::PRECISHI) != 0
    }
    pub fn is_dynamic(&self) -> bool {
        self.addr.is_invalid()
    }
    pub fn is_invalid(&self) -> bool {
        self.addr.is_invalid() && self.hash == 0
    }
    pub fn first(&self) -> u64 {
        self.addr.offset
    }
    pub fn last(&self) -> u64 {
        self.addr.offset.wrapping_add((self.size - 1) as i64 as u64)
    }
    /// `getFirstUseAddress`.
    pub fn first_use_address(&self) -> Address {
        match self.uselimit.ranges.first() {
            Some(r) => Address::new(r.space, r.first),
            None => Address::invalid(),
        }
    }
}

/// What kind of symbol (Ghidra's Symbol subclasses).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SymKind {
    Plain,
    /// A function, by the entry of its body.
    Function {
        consume_size: i32,
    },
    Equate {
        value: u64,
    },
    UnionFacet {
        field_num: i32,
    },
    Label,
    ExternRef {
        refaddr: Address,
    },
}

/// A name with a type in a scope (`Symbol`).
#[derive(Clone, Debug)]
pub struct Symbol {
    pub scope: ScopeId,
    pub name: String,
    pub display_name: String,
    pub ty: TypeId,
    pub name_dedup: u32,
    pub flags: u32,
    pub dispflags: u32,
    pub category: i16,
    pub catindex: u16,
    pub symbol_id: u64,
    pub mapentry: Vec<EntryId>,
    pub whole_count: u32,
    pub kind: SymKind,
    pub live: bool,
}

impl Symbol {
    pub fn is_type_locked(&self) -> bool {
        self.flags & vf::TYPELOCK != 0
    }
    pub fn is_name_locked(&self) -> bool {
        self.flags & vf::NAMELOCK != 0
    }
    pub fn is_size_type_locked(&self) -> bool {
        self.dispflags & disp::SIZE_TYPELOCK != 0
    }
    pub fn is_volatile(&self) -> bool {
        self.flags & vf::VOLATIL != 0
    }
    pub fn is_this_pointer(&self) -> bool {
        self.dispflags & disp::IS_THIS_PTR != 0
    }
    pub fn is_indirect_storage(&self) -> bool {
        self.flags & vf::INDIRECTSTORAGE != 0
    }
    pub fn is_hidden_return(&self) -> bool {
        self.flags & vf::HIDDENRETPARM != 0
    }
    /// `isNameUndefined`: a `$$undef` name.
    pub fn is_name_undefined(&self) -> bool {
        self.name.len() == 15 && self.name.starts_with("$$undef")
    }
    pub fn is_multi_entry(&self) -> bool {
        self.whole_count > 1
    }
    pub fn has_merge_problems(&self) -> bool {
        self.dispflags & disp::MERGE_PROBLEMS != 0
    }
    pub fn is_isolated(&self) -> bool {
        self.dispflags & disp::ISOLATE != 0
    }
    pub fn display_format(&self) -> u32 {
        self.dispflags & 7
    }
    pub fn num_entries(&self) -> usize {
        self.mapentry.len()
    }
}

/// What makes a function's scope a local one (ScopeLocal's fields).
#[derive(Clone, Debug)]
pub struct LocalScope {
    /// The stack space, if any.
    pub space: Option<SpaceId>,
    pub min_param_offset: u64,
    pub max_param_offset: u64,
    pub stack_grows_negative: bool,
    pub range_locked: bool,
    pub overlap_problems: bool,
    /// The prototype's local range (`getFuncProto().getLocalRange()`).
    pub local_range: RangeList,
    /// Name recommendations: address, use point, size, name, symbol id.
    pub name_recommend: Vec<(Address, Address, i32, String, u64)>,
    /// Dynamic name recommendations: use point, hash, name, symbol id.
    pub dyn_recommend: Vec<(Address, u64, String, u64)>,
    /// Type recommendations: address, type.
    pub type_recommend: Vec<(Address, TypeId)>,
}

/// A scope (`Scope`, `ScopeInternal`, and `ScopeLocal` when `local` is
/// set).
#[derive(Clone, Debug)]
pub struct Scope {
    pub name: String,
    pub display_name: String,
    pub parent: Option<ScopeId>,
    pub children: BTreeMap<u64, ScopeId>,
    pub unique_id: u64,
    /// The function this is the local scope of (its entry address).
    pub fd: Option<Address>,
    pub rangetree: RangeList,
    /// Entries by space, ordered as rangemap's record list: by last
    /// offset, then sub-sort, a new record before equal ones.
    pub maptable: BTreeMap<SpaceId, Vec<EntryId>>,
    pub dynamicentry: Vec<EntryId>,
    /// Symbols by name and deduplication id (`nametree`).
    pub nametree: BTreeMap<(String, u32), SymbolId>,
    pub category: Vec<Vec<Option<SymbolId>>>,
    pub next_unique_id: u64,
    pub local: Option<LocalScope>,
    pub live: bool,
}

impl Scope {
    pub fn is_global(&self) -> bool {
        self.fd.is_none()
    }
}

/// Every scope and symbol of a program (`Database`).
#[derive(Clone, Debug, Default)]
pub struct Database {
    pub scopes: Vec<Scope>,
    pub symbols: Vec<Symbol>,
    pub entries: Vec<SymbolEntry>,
    pub global: Option<ScopeId>,
    pub idmap: BTreeMap<u64, ScopeId>,
    /// Namespace scopes owning ranges (`resolvemap`).
    pub resolvemap: Vec<(Range, ScopeId)>,
    /// Global properties by address (`flagbase`, a partmap): the value
    /// at each split point holds up to the next.
    pub flagbase: BTreeMap<Address, u32>,
    pub id_by_name_hash: bool,
}

/// `EntrySubsort`: the sort key for entries at the same place.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub struct Subsort {
    pub useindex: u32,
    pub useoffset: u64,
}

impl Subsort {
    pub const MIN: Subsort = Subsort {
        useindex: 0,
        useoffset: 0,
    };
    pub const MAX: Subsort = Subsort {
        useindex: 0xffff,
        useoffset: 0,
    };
    pub fn of(addr: &Address) -> Subsort {
        Subsort {
            useindex: addr.space as u32,
            useoffset: addr.offset,
        }
    }
}

impl Database {
    pub fn new(id_by_name_hash: bool) -> Database {
        Database {
            id_by_name_hash,
            ..Database::default()
        }
    }

    pub fn scope(&self, s: ScopeId) -> &Scope {
        &self.scopes[s as usize]
    }
    pub fn scope_mut(&mut self, s: ScopeId) -> &mut Scope {
        &mut self.scopes[s as usize]
    }
    pub fn sym(&self, s: SymbolId) -> &Symbol {
        &self.symbols[s as usize]
    }
    pub fn sym_mut(&mut self, s: SymbolId) -> &mut Symbol {
        &mut self.symbols[s as usize]
    }
    pub fn entry(&self, e: EntryId) -> &SymbolEntry {
        &self.entries[e as usize]
    }
    pub fn entry_mut(&mut self, e: EntryId) -> &mut SymbolEntry {
        &mut self.entries[e as usize]
    }
    pub fn global_scope(&self) -> ScopeId {
        self.global.unwrap_or(0)
    }

    /// A new scope (`ScopeInternal::ScopeInternal`), not yet attached.
    pub fn new_scope(&mut self, id: u64, name: &str, fd: Option<Address>) -> ScopeId {
        let k = self.scopes.len() as ScopeId;
        self.scopes.push(Scope {
            name: name.to_string(),
            display_name: name.to_string(),
            parent: None,
            children: BTreeMap::new(),
            unique_id: id,
            fd,
            rangetree: RangeList::default(),
            maptable: BTreeMap::new(),
            dynamicentry: Vec::new(),
            nametree: BTreeMap::new(),
            category: Vec::new(),
            next_unique_id: 0,
            local: None,
            live: true,
        });
        k
    }

    /// As `Database::attachScope`.
    pub fn attach_scope(
        &mut self,
        newscope: ScopeId,
        parent: Option<ScopeId>,
    ) -> Result<(), String> {
        let id = self.scope(newscope).unique_id;
        match parent {
            None => {
                if self.global.is_some() {
                    return Err("Multiple global scopes".into());
                }
                if !self.scope(newscope).name.is_empty() {
                    return Err("Global scope does not have empty name".into());
                }
                self.global = Some(newscope);
                self.idmap.insert(id, newscope);
                Ok(())
            }
            Some(p) => {
                if self.scope(newscope).name.is_empty() {
                    return Err("Non-global scope has empty name".into());
                }
                if self.idmap.contains_key(&id) {
                    self.scope_mut(newscope).live = false;
                    return Err(format!(
                        "Duplicate scope id: {}",
                        self.get_full_name(newscope)
                    ));
                }
                self.idmap.insert(id, newscope);
                self.scope_mut(newscope).parent = Some(p);
                self.scope_mut(p).children.insert(id, newscope);
                Ok(())
            }
        }
    }

    fn clear_resolve(&mut self, scope: ScopeId) {
        if Some(scope) == self.global || self.scope(scope).fd.is_some() {
            return;
        }
        self.resolvemap.retain(|(_, s)| *s != scope);
    }

    fn fill_resolve(&mut self, scope: ScopeId) {
        if Some(scope) == self.global || self.scope(scope).fd.is_some() {
            return;
        }
        let ranges = self.scope(scope).rangetree.ranges.clone();
        for r in ranges {
            self.resolvemap.push((r, scope));
        }
    }

    /// As `Database::setRange`.
    pub fn set_range(&mut self, scope: ScopeId, rlist: RangeList) {
        self.clear_resolve(scope);
        self.scope_mut(scope).rangetree = rlist;
        self.fill_resolve(scope);
    }

    /// As `Database::addRange`.
    pub fn add_range(&mut self, scope: ScopeId, spc: SpaceId, first: u64, last: u64) {
        self.clear_resolve(scope);
        self.scope_mut(scope).rangetree.insert(spc, first, last);
        self.fill_resolve(scope);
    }

    /// As `Database::removeRange`.
    pub fn remove_range(&mut self, scope: ScopeId, spc: SpaceId, first: u64, last: u64) {
        self.clear_resolve(scope);
        self.scope_mut(scope).rangetree.remove(spc, first, last);
        self.fill_resolve(scope);
    }

    /// As `Database::resolveScope(id)`.
    pub fn resolve_scope_id(&self, id: u64) -> Option<ScopeId> {
        self.idmap.get(&id).copied()
    }

    /// As `Scope::hashScopeName`.
    pub fn hash_scope_name(base_id: u64, nm: &str) -> u64 {
        let mut reg1 = (base_id >> 32) as u32;
        let mut reg2 = base_id as u32;
        reg1 = crc_update(reg1, 0xa9);
        reg2 = crc_update(reg2, reg1);
        for b in nm.bytes() {
            let val = b as i8 as i32 as u32;
            reg1 = crc_update(reg1, val);
            reg2 = crc_update(reg2, reg1);
        }
        ((reg1 as u64) << 32) | reg2 as u64
    }

    /// As `Scope::resolveScope`: a child scope by name.
    pub fn resolve_child(&self, scope: ScopeId, nm: &str, strategy: bool) -> Option<ScopeId> {
        let sc = self.scope(scope);
        if strategy {
            let key = Self::hash_scope_name(sc.unique_id, nm);
            let c = *sc.children.get(&key)?;
            if self.scope(c).name == nm {
                return Some(c);
            }
            return None;
        }
        if nm.as_bytes().first().is_some_and(|c| c.is_ascii_digit()) {
            let key = crate::arch::read_int(nm)?;
            return sc.children.get(&key).copied();
        }
        sc.children
            .values()
            .copied()
            .find(|c| self.scope(*c).name == nm)
    }

    /// As `Database::findCreateScope`.
    pub fn find_create_scope(
        &mut self,
        id: u64,
        nm: &str,
        parent: ScopeId,
    ) -> Result<ScopeId, String> {
        if let Some(s) = self.resolve_scope_id(id) {
            return Ok(s);
        }
        let s = self.new_scope(id, nm, None);
        self.attach_scope(s, Some(parent))?;
        Ok(s)
    }

    /// As `Database::resolveScopeFromSymbolName`.
    pub fn resolve_scope_from_symbol_name(
        &self,
        fullname: &str,
        delim: &str,
        start: Option<ScopeId>,
    ) -> Option<(ScopeId, String)> {
        let mut start = start.unwrap_or(self.global_scope());
        let mut mark = 0usize;
        while let Some(rel) = fullname[mark..].find(delim) {
            let endmark = mark + rel;
            if endmark == 0 {
                start = self.global_scope();
            } else {
                let scopename = &fullname[mark..endmark];
                start = self.resolve_child(start, scopename, self.id_by_name_hash)?;
            }
            mark = endmark + delim.len();
        }
        Some((start, fullname[mark..].to_string()))
    }

    /// As `Database::findCreateScopeFromSymbolName`.
    pub fn find_create_scope_from_symbol_name(
        &mut self,
        fullname: &str,
        delim: &str,
        start: Option<ScopeId>,
    ) -> Result<(ScopeId, String), String> {
        let mut start = start.unwrap_or(self.global_scope());
        let mut mark = 0usize;
        while let Some(rel) = fullname[mark..].find(delim) {
            let endmark = mark + rel;
            if !self.id_by_name_hash {
                return Err("Scope name hashes not allowed".into());
            }
            let scopename = fullname[mark..endmark].to_string();
            let name_id = Self::hash_scope_name(self.scope(start).unique_id, &scopename);
            start = self.find_create_scope(name_id, &scopename, start)?;
            mark = endmark + delim.len();
        }
        Ok((start, fullname[mark..].to_string()))
    }

    /// As `Database::mapScope`.
    pub fn map_scope(&self, qpoint: ScopeId, addr: &Address) -> ScopeId {
        if self.resolvemap.is_empty() {
            return qpoint;
        }
        for (r, s) in &self.resolvemap {
            if r.contains(addr) {
                return *s;
            }
        }
        qpoint
    }

    /// As `Database::getProperty`.
    pub fn get_property(&self, addr: &Address) -> u32 {
        self.flagbase
            .range(..=*addr)
            .next_back()
            .map(|(_, v)| *v)
            .unwrap_or(0)
    }

    fn split(&mut self, a: Address) {
        if !self.flagbase.contains_key(&a) {
            let v = self.get_property(&a);
            self.flagbase.insert(a, v);
        }
    }

    /// As `Database::setPropertyRange` (and `clearPropertyRange` with
    /// `set` false).
    pub fn set_property_range(
        &mut self,
        spaces: &SpaceManager,
        flags: u32,
        range: &Range,
        set: bool,
    ) {
        let addr1 = Address::new(range.space, range.first);
        // Range::getLastAddrOpen
        let sp = spaces.get(range.space);
        let addr2 = if range.last == sp.highest {
            let next = (range.space as usize + 1..spaces.spaces.len())
                .map(|k| k as SpaceId)
                .next();
            match next {
                Some(n) => Address::new(n, 0),
                None => Address::maximal(),
            }
        } else {
            Address::new(range.space, range.last + 1)
        };
        self.split(addr1);
        if !addr2.is_invalid() {
            self.split(addr2);
        }
        let keys: Vec<Address> = self.flagbase.range(addr1..addr2).map(|(k, _)| *k).collect();
        for k in keys {
            let v = self.flagbase.get_mut(&k).unwrap();
            if set {
                *v |= flags;
            } else {
                *v &= !flags;
            }
        }
    }

    // --- Scope paths ---

    /// As `Scope::getFullName`.
    pub fn get_full_name(&self, s: ScopeId) -> String {
        let sc = self.scope(s);
        let Some(mut p) = sc.parent else {
            return String::new();
        };
        let mut fname = sc.name.clone();
        while let Some(pp) = self.scope(p).parent {
            fname = format!("{}::{}", self.scope(p).name, fname);
            p = pp;
        }
        fname
    }

    /// As `Scope::getScopePath`.
    pub fn get_scope_path(&self, s: ScopeId) -> Vec<ScopeId> {
        let mut v = Vec::new();
        let mut cur = Some(s);
        while let Some(c) = cur {
            v.push(c);
            cur = self.scope(c).parent;
        }
        v.reverse();
        v
    }

    /// As `Scope::isSubScope`.
    pub fn is_sub_scope(&self, s: ScopeId, scp: ScopeId) -> bool {
        let mut tmp = Some(s);
        while let Some(t) = tmp {
            if t == scp {
                return true;
            }
            tmp = self.scope(t).parent;
        }
        false
    }

    /// As `Scope::findDistinguishingScope`.
    pub fn find_distinguishing_scope(&self, this: ScopeId, op2: ScopeId) -> Option<ScopeId> {
        if this == op2 {
            return None;
        }
        if self.scope(this).parent == Some(op2) {
            return Some(this);
        }
        if self.scope(op2).parent == Some(this) {
            return None;
        }
        if self.scope(this).parent == self.scope(op2).parent {
            return Some(this);
        }
        let tp = self.get_scope_path(this);
        let op = self.get_scope_path(op2);
        let min = tp.len().min(op.len());
        for i in 0..min {
            if tp[i] != op[i] {
                return Some(tp[i]);
            }
        }
        if min < tp.len() {
            return Some(tp[min]);
        }
        if min < op.len() {
            return None;
        }
        Some(this)
    }

    /// As `Symbol::getResolutionDepth` (without the cache).
    pub fn get_resolution_depth(&self, sym: SymbolId, use_scope: Option<ScopeId>) -> i32 {
        let scope = self.sym(sym).scope;
        if Some(scope) == use_scope {
            return 0;
        }
        let Some(use_scope) = use_scope else {
            let mut count = 0;
            let mut point = Some(scope);
            while let Some(p) = point {
                count += 1;
                point = self.scope(p).parent;
            }
            return count - 1;
        };
        let distinguish = self.find_distinguishing_scope(scope, use_scope);
        let mut depth = 0;
        let (dname, terminating) = match distinguish {
            None => (self.sym(sym).name.clone(), Some(scope)),
            Some(d) => {
                let mut cur = scope;
                while cur != d {
                    depth += 1;
                    cur = self.scope(cur).parent.unwrap_or(d);
                }
                depth += 1;
                (self.scope(d).name.clone(), self.scope(d).parent)
            }
        };
        if self.is_name_used(use_scope, &dname, terminating) {
            depth += 1;
        }
        depth
    }

    // --- Symbols ---

    /// A symbol not yet in a scope (`Symbol::Symbol`).
    pub fn new_symbol(
        &mut self,
        scope: ScopeId,
        name: &str,
        ty: TypeId,
        kind: SymKind,
    ) -> SymbolId {
        let k = self.symbols.len() as SymbolId;
        let category = match kind {
            SymKind::Equate { .. } => cat::EQUATE,
            SymKind::UnionFacet { .. } => cat::UNION_FACET,
            _ => cat::NO_CATEGORY,
        };
        self.symbols.push(Symbol {
            scope,
            name: name.to_string(),
            display_name: name.to_string(),
            ty,
            name_dedup: 0,
            flags: 0,
            dispflags: 0,
            category,
            catindex: 0,
            symbol_id: 0,
            mapentry: Vec::new(),
            whole_count: 0,
            kind,
            live: true,
        });
        k
    }

    /// As `Symbol::checkSizeTypeLock`.
    pub fn check_size_type_lock(&mut self, glb: &Architecture, sym: SymbolId) {
        let ty = self.sym(sym).ty;
        let unknown = glb.types.borrow().meta(ty) == Meta::Unknown;
        let s = self.sym_mut(sym);
        s.dispflags &= !disp::SIZE_TYPELOCK;
        if s.is_type_locked() && unknown {
            s.dispflags |= disp::SIZE_TYPELOCK;
        }
    }

    /// As `Symbol::setThisPointer`.
    pub fn set_this_pointer(&mut self, sym: SymbolId, val: bool) {
        let s = self.sym_mut(sym);
        if val {
            s.dispflags |= disp::IS_THIS_PTR;
        } else {
            s.dispflags &= !disp::IS_THIS_PTR;
        }
    }

    /// As `Symbol::setIsolated`.
    pub fn set_isolated(&mut self, glb: &Architecture, sym: SymbolId, val: bool) {
        if val {
            self.sym_mut(sym).dispflags |= disp::ISOLATE;
            self.sym_mut(sym).flags |= vf::TYPELOCK;
            self.check_size_type_lock(glb, sym);
        } else {
            self.sym_mut(sym).dispflags &= !disp::ISOLATE;
        }
    }

    /// As `Symbol::getFirstWholeMap`.
    pub fn first_whole_map(&self, sym: SymbolId) -> Option<EntryId> {
        self.sym(sym).mapentry.first().copied()
    }

    /// As `Symbol::getMapEntry(addr)`.
    pub fn get_map_entry_at(&self, sym: SymbolId, addr: &Address) -> Option<EntryId> {
        for &e in &self.sym(sym).mapentry {
            let en = self.entry(e);
            if addr.space != en.addr.space || addr.offset < en.addr.offset {
                continue;
            }
            let diff = (addr.offset - en.addr.offset) as i64;
            if diff >= en.size as i64 {
                continue;
            }
            return Some(e);
        }
        None
    }

    /// As `Symbol::getMapEntryPosition`.
    pub fn get_map_entry_position(&self, glb: &Architecture, sym: SymbolId, entry: EntryId) -> i32 {
        let tsize = glb.types.borrow().size(self.sym(sym).ty);
        let mut pos = 0;
        for &e in &self.sym(sym).mapentry {
            if e == entry {
                return pos;
            }
            if self.entry(entry).size == tsize {
                pos += 1;
            }
        }
        -1
    }

    /// As `Symbol::getBytesConsumed`.
    pub fn bytes_consumed(&self, glb: &Architecture, sym: SymbolId) -> i32 {
        match self.sym(sym).kind {
            SymKind::Function { consume_size } => consume_size,
            _ => glb.types.borrow().size(self.sym(sym).ty),
        }
    }

    /// As `SymbolEntry::getAllFlags`.
    pub fn entry_all_flags(&self, e: EntryId) -> u32 {
        let en = self.entry(e);
        en.extraflags | self.sym(en.symbol).flags
    }

    /// As `SymbolEntry::isAddrTied`.
    pub fn entry_is_addr_tied(&self, e: EntryId) -> bool {
        self.sym(self.entry(e).symbol).flags & vf::ADDRTIED != 0
    }

    /// As `SymbolEntry::inUse`.
    pub fn entry_in_use(&self, e: EntryId, usepoint: &Address) -> bool {
        if self.entry_is_addr_tied(e) {
            return true;
        }
        if usepoint.is_invalid() {
            return false;
        }
        self.entry(e).uselimit.in_range(usepoint, 1)
    }

    /// As `SymbolEntry::getSubsort`.
    fn entry_subsort(&self, e: EntryId) -> Subsort {
        if self.entry_is_addr_tied(e) {
            return Subsort::MIN;
        }
        match self.entry(e).uselimit.ranges.first() {
            Some(r) => Subsort {
                useindex: r.space as u32,
                useoffset: r.first,
            },
            None => Subsort::MIN,
        }
    }

    /// As `SymbolEntry::getSizedType`.
    pub fn entry_sized_type(
        &self,
        glb: &Architecture,
        e: EntryId,
        inaddr: &Address,
        sz: i32,
    ) -> Option<TypeId> {
        let en = self.entry(e);
        let off = if en.is_dynamic() {
            en.offset
        } else {
            (inaddr.offset.wrapping_sub(en.addr.offset)) as i32 + en.offset
        };
        let cur = self.sym(en.symbol).ty;
        glb.types.borrow_mut().get_exact_piece(cur, off, sz)
    }

    // --- ScopeInternal: adding ---

    /// As `ScopeInternal::insertNameTree`.
    fn insert_name_tree(&mut self, scope: ScopeId, sym: SymbolId) -> Result<(), String> {
        let name = self.sym(sym).name.clone();
        self.sym_mut(sym).name_dedup = 0;
        if !self.scope(scope).nametree.contains_key(&(name.clone(), 0)) {
            self.scope_mut(scope).nametree.insert((name, 0), sym);
            return Ok(());
        }
        let last = self
            .scope(scope)
            .nametree
            .range((name.clone(), 0)..=(name.clone(), u32::MAX))
            .next_back()
            .map(|(k, _)| k.1)
            .unwrap_or(0);
        let d = last.wrapping_add(1);
        if self.scope(scope).nametree.contains_key(&(name.clone(), d)) {
            return Err(format!("Could  not deduplicate symbol: {name}"));
        }
        self.sym_mut(sym).name_dedup = d;
        self.scope_mut(scope).nametree.insert((name, d), sym);
        Ok(())
    }

    /// As `ScopeInternal::findFirstByName`.
    pub fn find_first_by_name(&self, scope: ScopeId, nm: &str) -> Option<SymbolId> {
        let (k, v) = self
            .scope(scope)
            .nametree
            .range((nm.to_string(), 0)..)
            .next()?;
        if k.0 != nm {
            return None;
        }
        Some(*v)
    }

    /// As `ScopeInternal::addSymbolInternal`.
    pub fn add_symbol_internal(
        &mut self,
        glb: &Architecture,
        scope: ScopeId,
        sym: SymbolId,
    ) -> Result<(), String> {
        if self.sym(sym).symbol_id == 0 {
            let sc = self.scope(scope);
            let id = ID_BASE + ((sc.unique_id & 0xffff) << 40) + sc.next_unique_id;
            self.scope_mut(scope).next_unique_id += 1;
            self.sym_mut(sym).symbol_id = id;
        }
        if self.sym(sym).name.is_empty() {
            let n = self.build_undefined_name(scope)?;
            self.sym_mut(sym).name = n.clone();
            self.sym_mut(sym).display_name = n;
        }
        if glb.types.borrow().size(self.sym(sym).ty) < 1 {
            self.sym_mut(sym).live = false;
            return Err(format!(
                "{} symbol created with zero size type",
                self.sym(sym).name
            ));
        }
        self.insert_name_tree(scope, sym)?;
        let c = self.sym(sym).category;
        if c >= 0 {
            let c = c as usize;
            let sc = self.scope_mut(scope);
            while sc.category.len() <= c {
                sc.category.push(Vec::new());
            }
            if c > 0 {
                let len = sc.category[c].len() as u16;
                self.sym_mut(sym).catindex = len;
            }
            let ci = self.sym(sym).catindex as usize;
            let list = &mut self.scope_mut(scope).category[c];
            while list.len() <= ci {
                list.push(None);
            }
            list[ci] = Some(sym);
        }
        Ok(())
    }

    fn new_entry(&mut self, e: SymbolEntry) -> EntryId {
        let k = self.entries.len() as EntryId;
        self.entries.push(e);
        k
    }

    /// As `ScopeInternal::addMapInternal` (rangemap::insert).
    pub fn add_map_internal(
        &mut self,
        glb: &Architecture,
        scope: ScopeId,
        sym: SymbolId,
        exfl: u32,
        addr: Address,
        off: i32,
        sz: i32,
        uselim: &RangeList,
    ) -> Result<EntryId, String> {
        let last = glb.spaces.add(&addr, (sz - 1) as i64);
        if last.offset < addr.offset {
            return Err(format!(
                "Symbol {} extends beyond the end of the address space",
                self.sym(sym).name
            ));
        }
        let e = self.new_entry(SymbolEntry {
            symbol: sym,
            extraflags: exfl,
            addr,
            hash: 0,
            offset: off,
            size: sz,
            uselimit: uselim.clone(),
            live: true,
        });
        let key = (self.entry(e).last(), self.entry_subsort(e));
        let list = self.scopes[scope as usize]
            .maptable
            .entry(addr.space)
            .or_default()
            .clone();
        // The record list: by (last, subsort), a new record before equal
        // ones (record.splice before lower_bound).
        let pos = list
            .iter()
            .position(|&x| (self.entry(x).last(), self.entry_subsort(x)) >= key)
            .unwrap_or(list.len());
        self.scope_mut(scope)
            .maptable
            .get_mut(&addr.space)
            .unwrap()
            .insert(pos, e);
        self.sym_mut(sym).mapentry.push(e);
        let tsize = glb.types.borrow().size(self.sym(sym).ty);
        if sz == tsize {
            self.sym_mut(sym).whole_count += 1;
        }
        Ok(e)
    }

    /// As `ScopeInternal::addDynamicMapInternal`.
    pub fn add_dynamic_map_internal(
        &mut self,
        glb: &Architecture,
        scope: ScopeId,
        sym: SymbolId,
        exfl: u32,
        hash: u64,
        off: i32,
        sz: i32,
        uselim: &RangeList,
    ) -> EntryId {
        let e = self.new_entry(SymbolEntry {
            symbol: sym,
            extraflags: exfl,
            addr: Address::invalid(),
            hash,
            offset: off,
            size: sz,
            uselimit: uselim.clone(),
            live: true,
        });
        self.scope_mut(scope).dynamicentry.push(e);
        self.sym_mut(sym).mapentry.push(e);
        let tsize = glb.types.borrow().size(self.sym(sym).ty);
        if sz == tsize {
            self.sym_mut(sym).whole_count += 1;
        }
        e
    }

    /// As `Scope::addMap`: an entry for a symbol, with the properties the
    /// scope gives it.
    pub fn add_map(
        &mut self,
        glb: &Architecture,
        scope: ScopeId,
        sym: SymbolId,
        addr: Address,
        hash: u64,
        mut uselimit: RangeList,
    ) -> Result<EntryId, String> {
        if self.scope(scope).is_global() {
            self.sym_mut(sym).flags |= vf::PERSIST;
        } else if !addr.is_invalid() {
            let g = self.global_scope();
            if self.in_scope(g, &addr, 1, &Address::invalid()) {
                self.sym_mut(sym).flags |= vf::PERSIST;
                uselimit = RangeList::default();
            }
        }
        let consume = self.bytes_consumed(glb, sym);
        if addr.is_invalid() {
            return Ok(self.add_dynamic_map_internal(
                glb,
                scope,
                sym,
                vf::MAPPED,
                hash,
                0,
                consume,
                &uselimit,
            ));
        }
        if uselimit.is_empty() {
            self.sym_mut(sym).flags |= vf::ADDRTIED;
            let p = self.get_property(&addr);
            self.sym_mut(sym).flags |= p;
        }
        let res =
            self.add_map_internal(glb, scope, sym, vf::MAPPED, addr, 0, consume, &uselimit)?;
        if addr.space == glb.spaces.join {
            if let Some(rec) = glb.find_join(addr.offset) {
                let num = rec.pieces.len();
                let mut off = 0;
                let bigendian = glb.spaces.get(addr.space).is_big_endian();
                for j in 0..num {
                    let i = if bigendian { j } else { num - 1 - j };
                    let vdat = rec.pieces[i];
                    let exfl = if i == 0 {
                        vf::PRECISHI
                    } else if i == num - 1 {
                        vf::PRECISLO
                    } else {
                        vf::PRECISLO | vf::PRECISHI
                    };
                    self.add_map_internal(
                        glb,
                        scope,
                        sym,
                        exfl,
                        Address::new(vdat.space, vdat.offset),
                        off,
                        vdat.size as i32,
                        &uselimit,
                    )?;
                    off += vdat.size as i32;
                }
            }
        }
        Ok(res)
    }

    /// As `Scope::addMapPoint`.
    pub fn add_map_point(
        &mut self,
        glb: &Architecture,
        scope: ScopeId,
        sym: SymbolId,
        addr: Address,
        usepoint: Address,
    ) -> Result<EntryId, String> {
        let mut ul = RangeList::default();
        if !usepoint.is_invalid() {
            ul.insert(usepoint.space, usepoint.offset, usepoint.offset);
        }
        self.add_map(glb, scope, sym, addr, 0, ul)
    }

    /// As `Scope::addSymbol(name, type, addr, usepoint)`.
    pub fn add_symbol(
        &mut self,
        glb: &Architecture,
        scope: ScopeId,
        nm: &str,
        ct: TypeId,
        addr: Address,
        usepoint: Address,
    ) -> Result<EntryId, String> {
        let ct = {
            let t = glb.types.borrow();
            let d = t.get(ct);
            if d.has_stripped() {
                d.stripped().unwrap_or(ct)
            } else {
                ct
            }
        };
        let sym = self.new_symbol(scope, nm, ct, SymKind::Plain);
        self.add_symbol_internal(glb, scope, sym)?;
        self.add_map_point(glb, scope, sym, addr, usepoint)
    }

    /// As `Scope::addSymbol(name, type)`: a symbol with no storage yet.
    pub fn add_symbol_nomap(
        &mut self,
        glb: &Architecture,
        scope: ScopeId,
        nm: &str,
        ct: TypeId,
    ) -> Result<SymbolId, String> {
        let sym = self.new_symbol(scope, nm, ct, SymKind::Plain);
        self.add_symbol_internal(glb, scope, sym)?;
        Ok(sym)
    }

    /// As `Scope::addFunction`.
    pub fn add_function(
        &mut self,
        glb: &Architecture,
        scope: ScopeId,
        addr: Address,
        nm: &str,
    ) -> Result<SymbolId, String> {
        let code = glb.types.borrow_mut().get_type_code();
        let sym = self.new_symbol(
            scope,
            nm,
            code,
            SymKind::Function {
                consume_size: glb.min_funcsymbol_size(),
            },
        );
        self.sym_mut(sym).flags |= vf::NAMELOCK | vf::TYPELOCK;
        self.add_symbol_internal(glb, scope, sym)?;
        self.add_map_point(glb, scope, sym, addr, Address::invalid())?;
        Ok(sym)
    }

    /// As `Scope::addExternalRef`.
    pub fn add_external_ref(
        &mut self,
        glb: &Architecture,
        scope: ScopeId,
        addr: Address,
        refaddr: Address,
        nm: &str,
    ) -> Result<SymbolId, String> {
        let ty = {
            let mut t = glb.types.borrow_mut();
            let code = t.get_type_code();
            let sp = glb.spaces.get(refaddr.space);
            t.get_type_pointer(sp.addr_size as i32, code, sp.word_size)
        };
        let mut name = nm.to_string();
        if name.is_empty() {
            let mut s = String::new();
            s.push(glb.spaces.get(refaddr.space).shortcut);
            glb.print_raw_addr(&mut s, &refaddr);
            s.push_str("_exref");
            name = s;
        }
        let sym = self.new_symbol(scope, &name, ty, SymKind::ExternRef { refaddr });
        self.sym_mut(sym).flags |= vf::EXTERNREF | vf::TYPELOCK;
        self.add_symbol_internal(glb, scope, sym)?;
        self.add_map_point(glb, scope, sym, addr, Address::invalid())?;
        self.sym_mut(sym).flags &= !vf::READONLY;
        Ok(sym)
    }

    /// As `Scope::addCodeLabel`.
    pub fn add_code_label(
        &mut self,
        glb: &Architecture,
        scope: ScopeId,
        addr: Address,
        nm: &str,
    ) -> Result<SymbolId, String> {
        let ty = glb.types.borrow_mut().get_base(1, Meta::Unknown);
        let sym = self.new_symbol(scope, nm, ty, SymKind::Label);
        self.add_symbol_internal(glb, scope, sym)?;
        self.add_map_point(glb, scope, sym, addr, Address::invalid())?;
        Ok(sym)
    }

    /// As `Scope::addDynamicSymbol`.
    pub fn add_dynamic_symbol(
        &mut self,
        glb: &Architecture,
        scope: ScopeId,
        nm: &str,
        ct: TypeId,
        caddr: Address,
        hash: u64,
    ) -> Result<SymbolId, String> {
        let sym = self.new_symbol(scope, nm, ct, SymKind::Plain);
        self.add_symbol_internal(glb, scope, sym)?;
        let mut rl = RangeList::default();
        if !caddr.is_invalid() {
            rl.insert(caddr.space, caddr.offset, caddr.offset);
        }
        let sz = glb.types.borrow().size(ct);
        self.add_dynamic_map_internal(glb, scope, sym, vf::MAPPED, hash, 0, sz, &rl);
        Ok(sym)
    }

    /// As `Scope::addEquateSymbol`.
    pub fn add_equate_symbol(
        &mut self,
        glb: &Architecture,
        scope: ScopeId,
        nm: &str,
        format: u32,
        value: u64,
        addr: Address,
        hash: u64,
    ) -> Result<SymbolId, String> {
        let ty = glb.types.borrow_mut().get_base(1, Meta::Unknown);
        let sym = self.new_symbol(scope, nm, ty, SymKind::Equate { value });
        self.sym_mut(sym).dispflags |= format;
        self.add_symbol_internal(glb, scope, sym)?;
        let mut rl = RangeList::default();
        if !addr.is_invalid() {
            rl.insert(addr.space, addr.offset, addr.offset);
        }
        self.add_dynamic_map_internal(glb, scope, sym, vf::MAPPED, hash, 0, 1, &rl);
        Ok(sym)
    }

    /// As `Scope::addUnionFacetSymbol`.
    #[allow(clippy::too_many_arguments)]
    pub fn add_union_facet_symbol(
        &mut self,
        glb: &Architecture,
        scope: ScopeId,
        nm: &str,
        dt: TypeId,
        field_num: i32,
        addr: Address,
        hash: u64,
    ) -> Result<SymbolId, String> {
        let sym = self.new_symbol(scope, nm, dt, SymKind::UnionFacet { field_num });
        self.add_symbol_internal(glb, scope, sym)?;
        let mut rl = RangeList::default();
        if !addr.is_invalid() {
            rl.insert(addr.space, addr.offset, addr.offset);
        }
        self.add_dynamic_map_internal(glb, scope, sym, vf::MAPPED, hash, 0, 1, &rl);
        Ok(sym)
    }

    // --- ScopeInternal: removing and changing ---

    /// As `ScopeInternal::removeSymbolMappings`.
    pub fn remove_symbol_mappings(&mut self, sym: SymbolId) {
        let scope = self.sym(sym).scope;
        let entries = std::mem::take(&mut self.sym_mut(sym).mapentry);
        for e in entries {
            self.entry_mut(e).live = false;
            let sp = self.entry(e).addr;
            let sc = self.scope_mut(scope);
            if sp.is_invalid() {
                sc.dynamicentry.retain(|x| *x != e);
            } else if let Some(l) = sc.maptable.get_mut(&sp.space) {
                l.retain(|x| *x != e);
            }
        }
        self.sym_mut(sym).whole_count = 0;
    }

    /// As `ScopeInternal::removeSymbol`.
    pub fn remove_symbol(&mut self, sym: SymbolId) {
        let scope = self.sym(sym).scope;
        let c = self.sym(sym).category;
        if c >= 0 {
            let ci = self.sym(sym).catindex as usize;
            if let Some(list) = self.scope_mut(scope).category.get_mut(c as usize) {
                if ci < list.len() {
                    list[ci] = None;
                }
                while list.last() == Some(&None) {
                    list.pop();
                }
            }
        }
        self.remove_symbol_mappings(sym);
        let key = (self.sym(sym).name.clone(), self.sym(sym).name_dedup);
        self.scope_mut(scope).nametree.remove(&key);
        self.sym_mut(sym).live = false;
    }

    /// As `ScopeInternal::renameSymbol`.
    pub fn rename_symbol(&mut self, sym: SymbolId, newname: &str) -> Result<(), String> {
        let scope = self.sym(sym).scope;
        let key = (self.sym(sym).name.clone(), self.sym(sym).name_dedup);
        self.scope_mut(scope).nametree.remove(&key);
        self.sym_mut(sym).name = newname.to_string();
        self.sym_mut(sym).display_name = newname.to_string();
        self.insert_name_tree(scope, sym)
    }

    /// As `ScopeInternal::retypeSymbol`.
    pub fn retype_symbol(
        &mut self,
        glb: &Architecture,
        sym: SymbolId,
        ct: TypeId,
    ) -> Result<(), String> {
        let ct = {
            let t = glb.types.borrow();
            let d = t.get(ct);
            if d.has_stripped() {
                d.stripped().unwrap_or(ct)
            } else {
                ct
            }
        };
        let (old, new) = {
            let t = glb.types.borrow();
            (t.size(self.sym(sym).ty), t.size(ct))
        };
        if old == new || self.sym(sym).mapentry.is_empty() {
            self.sym_mut(sym).ty = ct;
            self.check_size_type_lock(glb, sym);
            return Ok(());
        }
        if self.sym(sym).mapentry.len() == 1 {
            let e = self.sym(sym).mapentry[0];
            if self.entry_is_addr_tied(e) {
                let addr = self.entry(e).addr;
                let scope = self.sym(sym).scope;
                self.entry_mut(e).live = false;
                if let Some(l) = self.scope_mut(scope).maptable.get_mut(&addr.space) {
                    l.retain(|x| *x != e);
                }
                self.sym_mut(sym).mapentry.clear();
                self.sym_mut(sym).whole_count = 0;
                self.sym_mut(sym).ty = ct;
                self.check_size_type_lock(glb, sym);
                self.add_map_point(glb, scope, sym, addr, Address::invalid())?;
                return Ok(());
            }
        }
        Err(format!("Unable to retype symbol: {}", self.sym(sym).name))
    }

    const ATTR_MASK: u32 = vf::TYPELOCK
        | vf::NAMELOCK
        | vf::READONLY
        | vf::INCIDENTAL_COPY
        | vf::NOLOCALALIAS
        | vf::VOLATIL
        | vf::INDIRECTSTORAGE
        | vf::HIDDENRETPARM;

    /// As `ScopeInternal::setAttribute`.
    pub fn set_attribute(&mut self, glb: &Architecture, sym: SymbolId, attr: u32) {
        self.sym_mut(sym).flags |= attr & Self::ATTR_MASK;
        self.check_size_type_lock(glb, sym);
    }

    /// As `ScopeInternal::clearAttribute`.
    pub fn clear_attribute(&mut self, glb: &Architecture, sym: SymbolId, attr: u32) {
        self.sym_mut(sym).flags &= !(attr & Self::ATTR_MASK);
        self.check_size_type_lock(glb, sym);
    }

    /// As `Symbol::setDisplayFormat`.
    pub fn set_display_format(&mut self, sym: SymbolId, val: u32) {
        let s = self.sym_mut(sym);
        s.dispflags &= 0xfffffff8;
        s.dispflags |= val;
    }

    /// As `ScopeInternal::setCategory`.
    pub fn set_category(&mut self, sym: SymbolId, cat: i16, ind: i32) {
        let scope = self.sym(sym).scope;
        let old = self.sym(sym).category;
        if old >= 0 {
            let ci = self.sym(sym).catindex as usize;
            if let Some(list) = self.scope_mut(scope).category.get_mut(old as usize) {
                if ci < list.len() {
                    list[ci] = None;
                }
                while list.last() == Some(&None) {
                    list.pop();
                }
            }
        }
        self.sym_mut(sym).category = cat;
        self.sym_mut(sym).catindex = ind.max(0) as u16;
        if cat < 0 {
            return;
        }
        let c = cat as usize;
        let sc = self.scope_mut(scope);
        while sc.category.len() <= c {
            sc.category.push(Vec::new());
        }
        if cat > 0 {
            let len = sc.category[c].len() as u16;
            self.sym_mut(sym).catindex = len;
        }
        let ci = self.sym(sym).catindex as usize;
        let list = &mut self.scope_mut(scope).category[c];
        while list.len() <= ci {
            list.push(None);
        }
        list[ci] = Some(sym);
    }

    /// As `ScopeInternal::getCategorySize`.
    pub fn get_category_size(&self, scope: ScopeId, cat: i16) -> usize {
        if cat < 0 {
            return 0;
        }
        self.scope(scope)
            .category
            .get(cat as usize)
            .map_or(0, |l| l.len())
    }

    /// As `ScopeInternal::getCategorySymbol`.
    pub fn get_category_symbol(&self, scope: ScopeId, cat: i16, ind: i32) -> Option<SymbolId> {
        if cat < 0 || ind < 0 {
            return None;
        }
        self.scope(scope)
            .category
            .get(cat as usize)?
            .get(ind as usize)
            .copied()
            .flatten()
    }

    /// As `ScopeInternal::categorySanity`.
    pub fn category_sanity(&mut self, scope: ScopeId) {
        for i in 0..self.scope(scope).category.len() {
            let list = self.scope(scope).category[i].clone();
            if list.is_empty() {
                continue;
            }
            if list.iter().any(|s| s.is_none()) {
                for s in list.into_iter().flatten() {
                    self.set_category(s, cat::NO_CATEGORY, 0);
                }
            }
        }
    }

    /// The live symbols of a scope in name order.
    pub fn symbols_by_name(&self, scope: ScopeId) -> Vec<SymbolId> {
        self.scope(scope).nametree.values().copied().collect()
    }

    /// As `ScopeInternal::clear`.
    pub fn clear_scope(&mut self, scope: ScopeId) {
        for s in self.symbols_by_name(scope) {
            self.remove_symbol(s);
        }
        self.scope_mut(scope).next_unique_id = 0;
    }

    /// As `ScopeInternal::clearCategory`.
    pub fn clear_category(&mut self, scope: ScopeId, c: i16) {
        if c >= 0 {
            let list: Vec<SymbolId> = self
                .scope(scope)
                .category
                .get(c as usize)
                .map(|l| l.iter().flatten().copied().collect())
                .unwrap_or_default();
            for s in list {
                self.remove_symbol(s);
            }
        } else {
            for s in self.symbols_by_name(scope) {
                if self.sym(s).category >= 0 {
                    continue;
                }
                self.remove_symbol(s);
            }
        }
    }

    /// As `ScopeInternal::clearUnlocked`.
    pub fn clear_unlocked(&mut self, glb: &Architecture, scope: ScopeId) -> Result<(), String> {
        for s in self.symbols_by_name(scope) {
            if !self.sym(s).live {
                continue;
            }
            if self.sym(s).is_type_locked() {
                if !self.sym(s).is_name_locked() && !self.sym(s).is_name_undefined() {
                    let n = self.build_undefined_name(scope)?;
                    self.rename_symbol(s, &n)?;
                }
                self.clear_attribute(glb, s, vf::NOLOCALALIAS);
                if self.sym(s).is_size_type_locked() {
                    self.reset_size_lock_type(glb, s);
                }
            } else if self.sym(s).category == cat::EQUATE {
                continue;
            } else {
                self.remove_symbol(s);
            }
        }
        Ok(())
    }

    /// As `ScopeInternal::clearUnlockedCategory`.
    pub fn clear_unlocked_category(
        &mut self,
        glb: &Architecture,
        scope: ScopeId,
        c: i16,
    ) -> Result<(), String> {
        let list: Vec<SymbolId> = if c >= 0 {
            self.scope(scope)
                .category
                .get(c as usize)
                .map(|l| l.iter().flatten().copied().collect())
                .unwrap_or_default()
        } else {
            self.symbols_by_name(scope)
                .into_iter()
                .filter(|s| self.sym(*s).category < 0)
                .collect()
        };
        for s in list {
            if self.sym(s).is_type_locked() {
                if !self.sym(s).is_name_locked() && !self.sym(s).is_name_undefined() {
                    let n = self.build_undefined_name(scope)?;
                    self.rename_symbol(s, &n)?;
                }
                if c >= 0 && self.sym(s).is_size_type_locked() {
                    self.reset_size_lock_type(glb, s);
                }
            } else {
                self.remove_symbol(s);
            }
        }
        Ok(())
    }

    /// As `Scope::resetSizeLockType`.
    pub fn reset_size_lock_type(&mut self, glb: &Architecture, sym: SymbolId) {
        let ty = self.sym(sym).ty;
        let mut t = glb.types.borrow_mut();
        if t.meta(ty) == Meta::Unknown {
            return;
        }
        let sz = t.size(ty);
        let nt = t.get_base(sz, Meta::Unknown);
        drop(t);
        self.sym_mut(sym).ty = nt;
    }

    /// As `Scope::overrideSizeLockType`.
    pub fn override_size_lock_type(
        &mut self,
        glb: &Architecture,
        sym: SymbolId,
        ct: TypeId,
    ) -> Result<(), String> {
        let t = glb.types.borrow();
        if t.size(self.sym(sym).ty) == t.size(ct) {
            if !self.sym(sym).is_size_type_locked() {
                return Err("Overriding symbol that is not size locked".into());
            }
            drop(t);
            self.sym_mut(sym).ty = ct;
            return Ok(());
        }
        Err("Overriding symbol with different type size".into())
    }

    // --- ScopeInternal: finding ---

    /// The entries of `scope` in `space` containing `point` whose sub-sort
    /// is in `[s1, s2]`, in sub-sort order (`rangemap::find`).
    fn find_range(
        &self,
        scope: ScopeId,
        space: SpaceId,
        point: u64,
        s1: Subsort,
        s2: Subsort,
    ) -> Vec<EntryId> {
        let Some(list) = self.scope(scope).maptable.get(&space) else {
            return Vec::new();
        };
        let mut v: Vec<(Subsort, usize, EntryId)> = list
            .iter()
            .enumerate()
            .filter(|(_, &e)| {
                let en = self.entry(e);
                en.first() <= point && point <= en.last()
            })
            .map(|(k, &e)| (self.entry_subsort(e), k, e))
            .filter(|(s, _, _)| *s >= s1 && *s <= s2)
            .collect();
        v.sort();
        v.into_iter().map(|x| x.2).collect()
    }

    /// As `ScopeInternal::findAddr`.
    pub fn find_addr(&self, scope: ScopeId, addr: &Address, usepoint: &Address) -> Option<EntryId> {
        let s2 = if usepoint.is_invalid() {
            Subsort::MAX
        } else {
            Subsort::of(usepoint)
        };
        let res = self.find_range(scope, addr.space, addr.offset, Subsort::MIN, s2);
        res.iter()
            .rev()
            .copied()
            .find(|&e| self.entry(e).addr.offset == addr.offset && self.entry_in_use(e, usepoint))
    }

    /// As `ScopeInternal::findContainer`.
    pub fn find_container(
        &self,
        scope: ScopeId,
        addr: &Address,
        size: i32,
        usepoint: &Address,
    ) -> Option<EntryId> {
        let s2 = if usepoint.is_invalid() {
            Subsort::MAX
        } else {
            Subsort::of(usepoint)
        };
        let res = self.find_range(scope, addr.space, addr.offset, Subsort::MIN, s2);
        let mut best = None;
        let mut oldsize = -1;
        let end = addr.offset.wrapping_add((size - 1) as i64 as u64);
        for &e in res.iter().rev() {
            let en = self.entry(e);
            if en.last() >= end
                && (en.size < oldsize || oldsize == -1)
                && self.entry_in_use(e, usepoint)
            {
                best = Some(e);
                if en.size == size {
                    break;
                }
                oldsize = en.size;
            }
        }
        best
    }

    /// As `ScopeInternal::findClosestFit`.
    pub fn find_closest_fit(
        &self,
        scope: ScopeId,
        addr: &Address,
        size: i32,
        usepoint: &Address,
    ) -> Option<EntryId> {
        let s2 = if usepoint.is_invalid() {
            Subsort::MAX
        } else {
            Subsort::of(usepoint)
        };
        let res = self.find_range(scope, addr.space, addr.offset, Subsort::MIN, s2);
        let mut best = None;
        let mut olddiff = -10000;
        for &e in res.iter().rev() {
            let en = self.entry(e);
            if en.last() >= addr.offset {
                let newdiff = en.size - size;
                if ((olddiff < 0 && newdiff > olddiff)
                    || (olddiff >= 0 && newdiff >= 0 && newdiff < olddiff))
                    && self.entry_in_use(e, usepoint)
                {
                    best = Some(e);
                    if newdiff == 0 {
                        break;
                    }
                    olddiff = newdiff;
                }
            }
        }
        best
    }

    /// As `ScopeInternal::findFunction`: the function symbol at `addr`.
    pub fn find_function(&self, scope: ScopeId, addr: &Address) -> Option<SymbolId> {
        let res = self.find_range(scope, addr.space, addr.offset, Subsort::MIN, Subsort::MAX);
        for e in res {
            let en = self.entry(e);
            if en.addr.offset == addr.offset
                && matches!(self.sym(en.symbol).kind, SymKind::Function { .. })
            {
                return Some(en.symbol);
            }
        }
        None
    }

    /// As `ScopeInternal::findExternalRef`.
    pub fn find_external_ref(&self, scope: ScopeId, addr: &Address) -> Option<SymbolId> {
        let res = self.find_range(scope, addr.space, addr.offset, Subsort::MIN, Subsort::MAX);
        for e in res {
            let en = self.entry(e);
            if en.addr.offset == addr.offset {
                return match self.sym(en.symbol).kind {
                    SymKind::ExternRef { .. } => Some(en.symbol),
                    _ => None,
                };
            }
        }
        None
    }

    /// As `ScopeInternal::findCodeLabel`.
    pub fn find_code_label(&self, scope: ScopeId, addr: &Address) -> Option<SymbolId> {
        let res = self.find_range(
            scope,
            addr.space,
            addr.offset,
            Subsort::MIN,
            Subsort::of(addr),
        );
        for &e in res.iter().rev() {
            let en = self.entry(e);
            if en.addr.offset == addr.offset && self.entry_in_use(e, addr) {
                return match self.sym(en.symbol).kind {
                    SymKind::Label => Some(en.symbol),
                    _ => None,
                };
            }
        }
        None
    }

    /// As `ScopeInternal::findOverlap` (`rangemap::find_overlap`).
    pub fn find_overlap(&self, scope: ScopeId, addr: &Address, size: i32) -> Option<EntryId> {
        let list = self.scope(scope).maptable.get(&addr.space)?;
        let point = addr.offset;
        let end = point.wrapping_add((size - 1) as i64 as u64);
        let mut best: Option<(u64, Subsort, usize, EntryId)> = None;
        for (k, &e) in list.iter().enumerate() {
            let en = self.entry(e);
            if en.last() < point || en.first() > end {
                continue;
            }
            let q = en.first().max(point);
            let key = (q, self.entry_subsort(e), k, e);
            if best.is_none_or_lt(&key) {
                best = Some(key);
            }
        }
        best.map(|x| x.3)
    }

    /// As `ScopeInternal::findByName`.
    pub fn find_by_name(&self, scope: ScopeId, nm: &str) -> Vec<SymbolId> {
        self.scope(scope)
            .nametree
            .range((nm.to_string(), 0)..=(nm.to_string(), u32::MAX))
            .map(|(_, v)| *v)
            .collect()
    }

    /// As `ScopeInternal::isNameUsed`.
    pub fn is_name_used(&self, scope: ScopeId, nm: &str, op2: Option<ScopeId>) -> bool {
        if self.find_first_by_name(scope, nm).is_some() {
            return true;
        }
        let Some(par) = self.scope(scope).parent else {
            return false;
        };
        if Some(par) == op2 {
            return false;
        }
        if self.scope(par).parent.is_none() {
            return false;
        }
        self.is_name_used(par, nm, op2)
    }

    /// As `Scope::inScope` (the default: the scope's own ranges).
    pub fn in_scope(&self, scope: ScopeId, addr: &Address, size: i32, _usepoint: &Address) -> bool {
        self.scope(scope).rangetree.in_range(addr, size)
    }

    // --- Scope: queries through parents ---

    /// As `Scope::stackAddr`.
    fn stack_addr(
        &self,
        mut s1: Option<ScopeId>,
        addr: &Address,
        usepoint: &Address,
        constant: SpaceId,
    ) -> (Option<ScopeId>, Option<EntryId>) {
        if addr.space == constant {
            return (None, None);
        }
        while let Some(s) = s1 {
            if let Some(e) = self.find_addr(s, addr, usepoint) {
                return (Some(s), Some(e));
            }
            if self.in_scope(s, addr, 1, usepoint) {
                return (Some(s), None);
            }
            s1 = self.scope(s).parent;
        }
        (None, None)
    }

    /// As `Scope::stackContainer`.
    fn stack_container(
        &self,
        mut s1: Option<ScopeId>,
        addr: &Address,
        size: i32,
        usepoint: &Address,
        constant: SpaceId,
    ) -> (Option<ScopeId>, Option<EntryId>) {
        if addr.space == constant {
            return (None, None);
        }
        while let Some(s) = s1 {
            if let Some(e) = self.find_container(s, addr, size, usepoint) {
                return (Some(s), Some(e));
            }
            if self.in_scope(s, addr, size, usepoint) {
                return (Some(s), None);
            }
            s1 = self.scope(s).parent;
        }
        (None, None)
    }

    /// As `Scope::stackClosestFit`.
    fn stack_closest_fit(
        &self,
        mut s1: Option<ScopeId>,
        addr: &Address,
        size: i32,
        usepoint: &Address,
        constant: SpaceId,
    ) -> (Option<ScopeId>, Option<EntryId>) {
        if addr.space == constant {
            return (None, None);
        }
        while let Some(s) = s1 {
            if let Some(e) = self.find_closest_fit(s, addr, size, usepoint) {
                return (Some(s), Some(e));
            }
            if self.in_scope(s, addr, size, usepoint) {
                return (Some(s), None);
            }
            s1 = self.scope(s).parent;
        }
        (None, None)
    }

    /// As `Scope::queryByName`.
    pub fn query_by_name(&self, scope: ScopeId, nm: &str) -> Vec<SymbolId> {
        let res = self.find_by_name(scope, nm);
        if !res.is_empty() {
            return res;
        }
        match self.scope(scope).parent {
            Some(p) => self.query_by_name(p, nm),
            None => res,
        }
    }

    /// As `Scope::queryFunction(name)`: the function symbol.
    pub fn query_function_by_name(&self, scope: ScopeId, nm: &str) -> Option<SymbolId> {
        self.query_by_name(scope, nm)
            .into_iter()
            .find(|s| matches!(self.sym(*s).kind, SymKind::Function { .. }))
    }

    /// As `Scope::queryByAddr`.
    pub fn query_by_addr(
        &self,
        glb: &Architecture,
        scope: ScopeId,
        addr: &Address,
        usepoint: &Address,
    ) -> Option<EntryId> {
        let base = self.map_scope(scope, addr);
        self.stack_addr(Some(base), addr, usepoint, glb.spaces.constant)
            .1
    }

    /// As `Scope::queryContainer`.
    pub fn query_container(
        &self,
        glb: &Architecture,
        scope: ScopeId,
        addr: &Address,
        size: i32,
        usepoint: &Address,
    ) -> Option<EntryId> {
        let base = self.map_scope(scope, addr);
        self.stack_container(Some(base), addr, size, usepoint, glb.spaces.constant)
            .1
    }

    /// As `Scope::queryProperties`: the entry found, and the flags.
    pub fn query_properties(
        &self,
        glb: &Architecture,
        scope: ScopeId,
        addr: &Address,
        size: i32,
        usepoint: &Address,
    ) -> (Option<EntryId>, u32) {
        let base = self.map_scope(scope, addr);
        let (fin, res) =
            self.stack_container(Some(base), addr, size, usepoint, glb.spaces.constant);
        if let Some(e) = res {
            return (Some(e), self.entry_all_flags(e));
        }
        if let Some(f) = fin {
            let mut flags = vf::MAPPED | vf::ADDRTIED;
            if self.scope(f).is_global() {
                flags |= vf::PERSIST;
            }
            flags |= self.get_property(addr);
            return (None, flags);
        }
        (None, self.get_property(addr))
    }

    /// As `Scope::queryFunction(addr)`: the function symbol.
    pub fn query_function_at(
        &self,
        glb: &Architecture,
        scope: ScopeId,
        addr: &Address,
    ) -> Option<SymbolId> {
        if addr.space == glb.spaces.constant {
            return None;
        }
        let mut s1 = Some(self.map_scope(scope, addr));
        while let Some(s) = s1 {
            if let Some(f) = self.find_function(s, addr) {
                return Some(f);
            }
            if self.in_scope(s, addr, 1, &Address::invalid()) {
                return None;
            }
            s1 = self.scope(s).parent;
        }
        None
    }

    /// As `Scope::queryExternalRefFunction`: the function an external
    /// reference at `addr` points to.
    pub fn query_external_ref_function(
        &self,
        glb: &Architecture,
        scope: ScopeId,
        addr: &Address,
    ) -> Option<SymbolId> {
        if addr.space == glb.spaces.constant {
            return None;
        }
        let mut s1 = Some(self.map_scope(scope, addr));
        while let Some(s) = s1 {
            if let Some(sym) = self.find_external_ref(s, addr) {
                let SymKind::ExternRef { refaddr } = self.sym(sym).kind else {
                    return None;
                };
                return self.query_function_at(glb, s, &refaddr);
            }
            s1 = self.scope(s).parent;
        }
        None
    }

    /// As `Scope::queryCodeLabel`.
    pub fn query_code_label(
        &self,
        glb: &Architecture,
        scope: ScopeId,
        addr: &Address,
    ) -> Option<SymbolId> {
        if addr.space == glb.spaces.constant {
            return None;
        }
        let mut s1 = Some(self.map_scope(scope, addr));
        while let Some(s) = s1 {
            if let Some(l) = self.find_code_label(s, addr) {
                return Some(l);
            }
            if self.in_scope(s, addr, 1, &Address::invalid()) {
                return None;
            }
            s1 = self.scope(s).parent;
        }
        None
    }

    /// As `Scope::discoverScope`.
    pub fn discover_scope(
        &self,
        glb: &Architecture,
        scope: ScopeId,
        addr: &Address,
        sz: i32,
        usepoint: &Address,
    ) -> Option<ScopeId> {
        if addr.space == glb.spaces.constant {
            return None;
        }
        let mut base = Some(self.map_scope(scope, addr));
        while let Some(b) = base {
            if self.in_scope(b, addr, sz, usepoint) {
                return Some(b);
            }
            base = self.scope(b).parent;
        }
        None
    }

    /// As `Scope::queryClosestFit` through `stackClosestFit`.
    pub fn query_closest_fit(
        &self,
        glb: &Architecture,
        scope: ScopeId,
        addr: &Address,
        size: i32,
        usepoint: &Address,
    ) -> Option<EntryId> {
        let base = self.map_scope(scope, addr);
        self.stack_closest_fit(Some(base), addr, size, usepoint, glb.spaces.constant)
            .1
    }

    /// As `Scope::isReadOnly`.
    pub fn is_read_only(
        &self,
        glb: &Architecture,
        scope: ScopeId,
        addr: &Address,
        size: i32,
        usepoint: &Address,
    ) -> bool {
        self.query_properties(glb, scope, addr, size, usepoint).1 & vf::READONLY != 0
    }

    /// The entries of a scope in map order (`ScopeInternal::begin`..`end`):
    /// by space, then the record list.
    pub fn entries_in_order(&self, scope: ScopeId) -> Vec<EntryId> {
        let mut v = Vec::new();
        for list in self.scope(scope).maptable.values() {
            v.extend(list.iter().copied());
        }
        v
    }

    // --- Names ---

    /// As `ScopeInternal::buildUndefinedName`.
    pub fn build_undefined_name(&self, scope: ScopeId) -> Result<String, String> {
        let nt = &self.scope(scope).nametree;
        let last = nt
            .range(..("$$undefz".to_string(), 0))
            .next_back()
            .map(|(k, _)| k.0.clone());
        if let Some(symname) = last {
            if symname.len() == 15 && symname.starts_with("$$undef") {
                let Ok(uniq) = u32::from_str_radix(&symname[7..15], 16) else {
                    return Err("Error creating undefined name".into());
                };
                if uniq == u32::MAX {
                    return Err("Error creating undefined name".into());
                }
                return Ok(format!("$$undef{:08x}", uniq + 1));
            }
        }
        Ok("$$undef00000000".to_string())
    }

    /// As `ScopeInternal::makeNameUnique`.
    pub fn make_name_unique(&self, scope: ScopeId, nm: &str) -> Result<String, String> {
        if self.find_first_by_name(scope, nm).is_none() {
            return Ok(nm.to_string());
        }
        let nt = &self.scope(scope).nametree;
        let bound = (format!("{nm}_x99999"), u32::MAX);
        let candidates: Vec<String> = nt
            .range((nm.to_string(), 0)..bound)
            .map(|(k, _)| k.0.clone())
            .collect();
        let mut uniqid = u32::MAX;
        // Walk back from the last symbol whose name starts with nm.
        for bname in candidates.iter().rev() {
            if bname == nm {
                break;
            }
            uniqid = u32::MAX;
            let mut is_x = false;
            let mut dig_count = 0;
            let b = bname.as_bytes();
            if b.len() >= nm.len() + 3 && b[nm.len()] == b'_' {
                let mut i = nm.len() + 1;
                if b[i] == b'x' {
                    i += 1;
                    is_x = true;
                }
                uniqid = 0;
                while i < b.len() {
                    let dig = b[i];
                    if !dig.is_ascii_digit() {
                        uniqid = u32::MAX;
                        break;
                    }
                    uniqid = uniqid.wrapping_mul(10).wrapping_add((dig - b'0') as u32);
                    dig_count += 1;
                    i += 1;
                }
            }
            if (is_x && dig_count != 5) || (!is_x && dig_count != 2) {
                uniqid = u32::MAX;
            }
            if uniqid != u32::MAX {
                break;
            }
        }
        let res = if uniqid == u32::MAX {
            format!("{nm}_00")
        } else {
            let u = uniqid + 1;
            if u < 100 {
                format!("{nm}_{u:02}")
            } else {
                format!("{nm}_x{u:05}")
            }
        };
        if self.find_first_by_name(scope, &res).is_some() {
            return Err(format!("Unable to uniquify name: {res}"));
        }
        Ok(res)
    }

    /// As `ScopeInternal::buildVariableName` (and `ScopeLocal`'s, for the
    /// stack): a default name for a variable at `addr`.
    #[allow(clippy::too_many_arguments)]
    pub fn build_variable_name(
        &self,
        glb: &Architecture,
        scope: ScopeId,
        addr: &Address,
        pc: &Address,
        ct: Option<TypeId>,
        index: &mut i32,
        flags: u32,
    ) -> Result<String, String> {
        let _ = pc;
        let types = glb.types.borrow();
        let name_base = |s: &mut String| {
            if let Some(t) = ct {
                types.print_name_base(t, s);
            }
        };
        // ScopeLocal::buildVariableName: stack variables.
        if let Some(loc) = &self.scope(scope).local {
            if flags & (vf::ADDRTIED | vf::PERSIST) == vf::ADDRTIED
                && Some(addr.space) == loc.space
                && loc.local_range.in_range(addr, 1)
            {
                let sp = glb.spaces.get(addr.space);
                let mut start = byte_to_address(addr.offset, sp.word_size) as i64;
                start = sign_extend_bit(start, sp.addr_size as i32 * 8 - 1);
                if loc.stack_grows_negative {
                    start = start.wrapping_neg();
                }
                let mut s = String::new();
                name_base(&mut s);
                s.push_str(&capitalize(&sp.name));
                if start <= 0 {
                    s.push('X');
                    start = start.wrapping_neg();
                } else if loc.min_param_offset < loc.max_param_offset
                    && (if loc.stack_grows_negative {
                        addr.offset < loc.min_param_offset
                    } else {
                        addr.offset > loc.max_param_offset
                    })
                {
                    s.push('Y');
                }
                s.push_str(&format!("_{:x}", start));
                return self.make_name_unique(scope, &s);
            }
        }
        let sz = ct.map_or(1, |t| types.size(t));
        let mut s = String::new();
        if flags & vf::UNAFFECTED != 0 {
            if flags & vf::RETURN_ADDRESS != 0 {
                s.push_str("unaff_retaddr");
            } else {
                match glb.register_name(addr.space, addr.offset, sz) {
                    Some(r) => s.push_str(&format!("unaff_{r}")),
                    None => s.push_str(&format!("unaff_{:08x}", addr.offset)),
                }
            }
        } else if flags & vf::PERSIST != 0 {
            match glb.register_name(addr.space, addr.offset, sz) {
                Some(r) => s.push_str(r),
                None => {
                    name_base(&mut s);
                    let sp = glb.spaces.get(addr.space);
                    s.push_str(&capitalize(&sp.name));
                    let w = 2 * sp.addr_size as usize;
                    s.push_str(&format!(
                        "{:0w$x}",
                        byte_to_address(addr.offset, sp.word_size)
                    ));
                }
            }
        } else if flags & vf::INPUT != 0 && *index < 0 {
            match glb.register_name(addr.space, addr.offset, sz) {
                Some(r) => s.push_str(&format!("in_{r}")),
                None => s.push_str(&format!(
                    "in_{}_{:08x}",
                    glb.spaces.get(addr.space).name,
                    addr.offset
                )),
            }
        } else if flags & vf::INPUT != 0 {
            s.push_str(&format!("param_{}", *index));
        } else if flags & vf::ADDRTIED != 0 {
            name_base(&mut s);
            let sp = glb.spaces.get(addr.space);
            s.push_str(&capitalize(&sp.name));
            let w = 2 * sp.addr_size as usize;
            s.push_str(&format!(
                "{:0w$x}",
                byte_to_address(addr.offset, sp.word_size)
            ));
        } else if flags & vf::INDIRECT_CREATION != 0 {
            s.push_str("extraout_");
            match glb.register_name(addr.space, addr.offset, sz) {
                Some(r) => s.push_str(r),
                None => s.push_str("var"),
            }
        } else {
            name_base(&mut s);
            s.push_str(&format!("Var{}", *index));
            *index += 1;
            if self.find_first_by_name(scope, &s).is_some() {
                for _ in 0..10 {
                    let mut s2 = String::new();
                    name_base(&mut s2);
                    s2.push_str(&format!("Var{}", *index));
                    *index += 1;
                    if self.find_first_by_name(scope, &s2).is_none() {
                        return Ok(s2);
                    }
                }
            }
        }
        self.make_name_unique(scope, &s)
    }

    /// As `Scope::buildDefaultName` for a symbol with no varnode: from its
    /// first entry.
    pub fn build_default_name_entry(
        &self,
        glb: &Architecture,
        sym: SymbolId,
        base: &mut i32,
    ) -> Result<String, String> {
        let s = self.sym(sym);
        let scope = s.scope;
        if let Some(&e) = s.mapentry.first() {
            let en = self.entry(e);
            let addr = en.addr;
            let usepoint = en.first_use_address();
            let mut flags = if usepoint.is_invalid() {
                vf::ADDRTIED
            } else {
                0
            };
            if s.category == cat::FUNCTION_PARAMETER {
                flags |= vf::INPUT;
                let mut index = s.catindex as i32 + 1;
                return self.build_variable_name(
                    glb,
                    scope,
                    &addr,
                    &usepoint,
                    Some(s.ty),
                    &mut index,
                    flags,
                );
            }
            return self.build_variable_name(glb, scope, &addr, &usepoint, Some(s.ty), base, flags);
        }
        self.build_variable_name(
            glb,
            scope,
            &Address::invalid(),
            &Address::invalid(),
            Some(s.ty),
            base,
            0,
        )
    }

    /// As `ScopeInternal::assignDefaultNames`.
    pub fn assign_default_names(
        &mut self,
        glb: &Architecture,
        scope: ScopeId,
        base: &mut i32,
    ) -> Result<(), String> {
        let list: Vec<SymbolId> = self
            .scope(scope)
            .nametree
            .range(("$$undef".to_string(), u32::MAX)..)
            .map(|(_, v)| *v)
            .collect();
        for sym in list {
            if !self.sym(sym).is_name_undefined() {
                break;
            }
            let nm = self.build_default_name_entry(glb, sym, base)?;
            self.rename_symbol(sym, &nm)?;
        }
        Ok(())
    }

    // --- ScopeLocal ---

    /// As `ScopeLocal::ScopeLocal`: a function's local scope, attached to
    /// `parent`.
    pub fn new_scope_local(
        &mut self,
        id: u64,
        name: &str,
        stack: Option<SpaceId>,
        fd: Address,
        parent: ScopeId,
    ) -> Result<ScopeId, String> {
        let s = self.new_scope(id, name, Some(fd));
        self.scope_mut(s).local = Some(LocalScope {
            space: stack,
            min_param_offset: u64::MAX,
            max_param_offset: 0,
            stack_grows_negative: true,
            range_locked: false,
            overlap_problems: false,
            local_range: RangeList::default(),
            name_recommend: Vec::new(),
            dyn_recommend: Vec::new(),
            type_recommend: Vec::new(),
        });
        self.attach_scope(s, Some(parent))?;
        Ok(s)
    }

    /// As `ScopeLocal::resetLocalWindow`, given the prototype's local and
    /// parameter ranges.
    pub fn reset_local_window(
        &mut self,
        scope: ScopeId,
        grows_negative: bool,
        local_range: &RangeList,
        param_range: &RangeList,
    ) {
        {
            let loc = self.scope_mut(scope).local.as_mut().unwrap();
            loc.stack_grows_negative = grows_negative;
            loc.min_param_offset = u64::MAX;
            loc.max_param_offset = 0;
            loc.local_range = local_range.clone();
            if loc.range_locked {
                return;
            }
        }
        let mut newrange = RangeList::default();
        for r in &local_range.ranges {
            newrange.insert(r.space, r.first, r.last);
        }
        for r in &param_range.ranges {
            newrange.insert(r.space, r.first, r.last);
        }
        self.set_range(scope, newrange);
    }

    /// As `ScopeLocal::isUnmappedUnaliased`.
    pub fn is_unmapped_unaliased(&self, scope: ScopeId, space: SpaceId, offset: u64) -> bool {
        let Some(loc) = &self.scope(scope).local else {
            return false;
        };
        if Some(space) != loc.space {
            return false;
        }
        if loc.max_param_offset < loc.min_param_offset {
            return true;
        }
        offset < loc.min_param_offset || offset > loc.max_param_offset
    }

    /// As `ScopeLocal::markNotMapped`. A warning to give the function is
    /// returned.
    pub fn mark_not_mapped(
        &mut self,
        glb: &Architecture,
        scope: ScopeId,
        spc: SpaceId,
        first: u64,
        sz: i32,
        parameter: bool,
    ) -> Option<String> {
        let space = self.scope(scope).local.as_ref()?.space;
        if space != Some(spc) {
            return None;
        }
        let highest = glb.spaces.get(spc).highest;
        let mut last = first.wrapping_add((sz - 1) as i64 as u64);
        if last < first || last > highest {
            last = highest;
        }
        if parameter {
            let loc = self.scope_mut(scope).local.as_mut().unwrap();
            if first < loc.min_param_offset {
                loc.min_param_offset = first;
            }
            if last > loc.max_param_offset {
                loc.max_param_offset = last;
            }
        }
        let addr = Address::new(spc, first);
        let mut guard = 0;
        while let Some(e) = self.find_overlap(scope, &addr, sz) {
            guard += 1;
            if guard > 100000 {
                break;
            }
            let sym = self.entry(e).symbol;
            if self.sym(sym).flags & vf::TYPELOCK != 0 {
                if !parameter || self.sym(sym).category != cat::FUNCTION_PARAMETER {
                    return Some(format!(
                        "Variable defined which should be unmapped: {}",
                        self.sym(sym).name
                    ));
                }
                return None;
            } else if self.sym(sym).category == cat::FAKE_INPUT {
                return None;
            }
            self.remove_symbol(sym);
        }
        self.remove_range(scope, spc, first, last);
        None
    }
}

/// Capitalize the first letter, as `buildVariableName` does to a space
/// name.
fn capitalize(s: &str) -> String {
    let mut c = s.chars();
    match c.next() {
        Some(f) => f.to_ascii_uppercase().to_string() + c.as_str(),
        None => String::new(),
    }
}

trait LtHelper<T> {
    fn is_none_or_lt(&self, other: &T) -> bool;
}

impl<T: PartialOrd> LtHelper<T> for Option<T> {
    fn is_none_or_lt(&self, other: &T) -> bool {
        match self {
            None => true,
            Some(b) => other < b,
        }
    }
}
