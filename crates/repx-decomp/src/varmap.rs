// Ported from Ghidra 12.0.3's varmap.hh and varmap.cc (AliasChecker)
// (Apache-2.0); see third_party/ghidra/NOTICE.
//! Pointers into the stack: which stack locations something may alias.

use crate::address::*;
use crate::funcdata::Funcdata;
use crate::ir::*;
use repx_core::pcode::Opcode;
use std::collections::HashSet;

/// A pointer into the stack and its index, if any (`AliasChecker::AddBase`).
#[derive(Clone, Copy, Debug)]
pub struct AddBase {
    pub base: VarnodeId,
    pub index: Option<VarnodeId>,
}

/// As `AliasChecker`.
#[derive(Clone, Debug)]
pub struct AliasChecker {
    pub space: Option<SpaceId>,
    pub add_base: Vec<AddBase>,
    pub alias: Vec<u64>,
    pub calculated: bool,
    pub local_extreme: u64,
    pub local_boundary: u64,
    pub alias_boundary: u64,
    /// 1 for a stack growing toward smaller offsets, -1 otherwise.
    pub direction: i32,
}

impl AliasChecker {
    /// As `AliasChecker::gather` (deferred: aliases are found when first
    /// asked).
    pub fn gather(fd: &Funcdata, spc: Option<SpaceId>, defer: bool) -> AliasChecker {
        let mut a = AliasChecker {
            space: spc,
            add_base: Vec::new(),
            alias: Vec::new(),
            calculated: false,
            local_extreme: u64::MAX,
            local_boundary: 0x1000000,
            alias_boundary: u64::MAX,
            direction: 1,
        };
        if let Some(s) = spc {
            a.direction = if fd.space(s).stack_grows_negative {
                1
            } else {
                -1
            };
        }
        a.derive_boundaries(fd);
        if !defer {
            a.gather_internal(fd);
        }
        a
    }

    /// As `AliasChecker::deriveBoundaries`.
    fn derive_boundaries(&mut self, fd: &Funcdata) {
        self.local_extreme = u64::MAX;
        self.local_boundary = 0x1000000;
        if self.direction == -1 {
            self.local_extreme = self.local_boundary;
        }
        if let Some(m) = fd.funcp.model {
            let model = &fd.glb.models[m];
            let local = model.localrange.ranges.first();
            let param = model.paramrange.ranges.last();
            if let (Some(_), Some(p)) = (local, param) {
                self.local_boundary = p.last;
                if self.direction == -1 {
                    self.local_boundary = model.paramrange.ranges[0].first;
                    self.local_extreme = self.local_boundary;
                }
            }
        }
    }

    /// As `AliasChecker::gatherInternal`.
    fn gather_internal(&mut self, fd: &Funcdata) {
        self.calculated = true;
        self.alias_boundary = self.local_extreme;
        let Some(spc) = self.space else { return };
        let Some(spacebase) = fd.find_spacebase_input(spc) else {
            return;
        };
        self.add_base = gather_additive_base(fd, spacebase);
        let ws = fd.space(spc).word_size;
        for ab in self.add_base.clone() {
            let offset = address_to_byte(gather_offset(fd, ab.base, 0), ws);
            self.alias.push(offset);
            if self.direction == 1 {
                if offset < self.local_boundary {
                    continue;
                }
            } else if offset > self.local_boundary {
                continue;
            }
            if offset < self.alias_boundary {
                self.alias_boundary = offset;
            }
        }
    }

    /// As `AliasChecker::hasLocalAlias`.
    pub fn has_local_alias(&mut self, fd: &Funcdata, vn: VarnodeId) -> bool {
        if !self.calculated {
            self.gather_internal(fd);
        }
        if Some(fd.vn(vn).loc.space) != self.space {
            return false;
        }
        if self.direction == -1 {
            return false;
        }
        fd.off(vn) >= self.alias_boundary
    }

    /// As `AliasChecker::sortAlias`.
    pub fn sort_alias(&mut self) {
        self.alias.sort();
    }
}

/// As `AliasChecker::gatherAdditiveBase`.
pub fn gather_additive_base(fd: &Funcdata, startvn: VarnodeId) -> Vec<AddBase> {
    let mut addbase = Vec::new();
    let mut queue: Vec<AddBase> = vec![AddBase {
        base: startvn,
        index: None,
    }];
    let mut marked = HashSet::new();
    marked.insert(startvn);
    let mut i = 0;
    while i < queue.len() {
        let vn = queue[i].base;
        let mut indexvn = queue[i].index;
        i += 1;
        let mut nonadduse = false;
        for &op in &fd.vn(vn).descend {
            match fd.code(op) {
                Opcode::Copy => {
                    nonadduse = true;
                    let subvn = fd.outp(op);
                    if marked.insert(subvn) {
                        queue.push(AddBase {
                            base: subvn,
                            index: indexvn,
                        });
                    }
                }
                Opcode::IntSub => {
                    if vn == fd.inp(op, 1) {
                        nonadduse = true;
                        continue;
                    }
                    let other = fd.inp(op, 1);
                    if !fd.is_const(other) {
                        indexvn = Some(other);
                    }
                    let subvn = fd.outp(op);
                    if marked.insert(subvn) {
                        queue.push(AddBase {
                            base: subvn,
                            index: indexvn,
                        });
                    }
                }
                Opcode::IntAdd | Opcode::PtrAdd | Opcode::PtrSub | Opcode::SegmentOp => {
                    if matches!(fd.code(op), Opcode::IntAdd | Opcode::PtrAdd) {
                        let mut other = fd.inp(op, 1);
                        if other == vn {
                            other = fd.inp(op, 0);
                        }
                        if !fd.is_const(other) {
                            indexvn = Some(other);
                        }
                    }
                    let subvn = fd.outp(op);
                    if marked.insert(subvn) {
                        queue.push(AddBase {
                            base: subvn,
                            index: indexvn,
                        });
                    }
                }
                _ => nonadduse = true,
            }
        }
        if nonadduse {
            addbase.push(AddBase {
                base: vn,
                index: indexvn,
            });
        }
    }
    addbase
}

/// As `AliasChecker::gatherOffset`.
pub fn gather_offset(fd: &Funcdata, vn: VarnodeId, depth: u32) -> u64 {
    if fd.is_const(vn) {
        return fd.off(vn);
    }
    if depth > 1000 {
        return 0;
    }
    let Some(def) = fd.def(vn) else { return 0 };
    let retval =
        match fd.code(def) {
            Opcode::Copy => gather_offset(fd, fd.inp(def, 0), depth + 1),
            Opcode::PtrSub | Opcode::IntAdd => gather_offset(fd, fd.inp(def, 0), depth + 1)
                .wrapping_add(gather_offset(fd, fd.inp(def, 1), depth + 1)),
            Opcode::IntSub => gather_offset(fd, fd.inp(def, 0), depth + 1)
                .wrapping_sub(gather_offset(fd, fd.inp(def, 1), depth + 1)),
            Opcode::PtrAdd => {
                let other = fd.inp(def, 2);
                let mut r = gather_offset(fd, fd.inp(def, 0), depth + 1);
                if fd.is_const(fd.inp(def, 1)) {
                    r = r.wrapping_add(fd.off(fd.inp(def, 1)).wrapping_mul(fd.off(other)));
                } else if fd.off(other) == 1 {
                    r = r.wrapping_add(gather_offset(fd, fd.inp(def, 1), depth + 1));
                }
                r
            }
            Opcode::SegmentOp => gather_offset(fd, fd.inp(def, 2), depth + 1),
            _ => 0,
        };
    retval & calc_mask(fd.size(vn))
}
