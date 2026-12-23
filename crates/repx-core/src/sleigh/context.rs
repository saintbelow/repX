//! Context that flows between instructions: Ghidra's context database.
//!
//! Ported from Ghidra 12.0.3's globalcontext.cc (`ContextInternal`, its
//! split points and the `setContextChangePoint` / `setContextRegion` rules)
//! and context.cc (`ParserContext::applyCommits`) (Apache-2.0); see
//! third_party/ghidra/NOTICE.
//!
//! The address line is split at points; each piece holds a context value
//! and which bits were set there on purpose. A flowing `globalset` paints
//! its value forward until a piece where that variable was set on purpose;
//! a non-flowing one paints just the one address.

use super::decode::{Commit, Ctx};
use std::collections::BTreeMap;

/// Ghidra's `ContextInternal`, keyed by byte address in the code space.
#[derive(Clone, Debug, Default)]
pub struct ContextDb {
    /// Context before the first split point.
    default: Ctx,
    /// Split point → (value, bits set there on purpose).
    splits: BTreeMap<u64, (Ctx, Ctx)>,
}

fn bits(start: u16, end: u16) -> Ctx {
    let mut m = Ctx::default();
    m.set(start, end, u64::MAX);
    m
}

fn overlaps(a: &Ctx, b: &Ctx) -> bool {
    a.0.iter().zip(&b.0).any(|(x, y)| x & y != 0)
}

impl ContextDb {
    /// A database with a language's defaults (`<context_set>` in its
    /// `.pspec`): each `(first, last, start, end, value)` paints the
    /// variable over byte addresses `first..=last`.
    pub fn new(sets: &[(u64, u64, u16, u16, u64)]) -> ContextDb {
        let mut db = ContextDb::default();
        for &(first, last, start, end, value) in sets {
            let to = last.checked_add(1);
            db.set_region(first, to, start, end, value);
        }
        db
    }

    /// The context in force at `addr`.
    pub fn get(&self, addr: u64) -> Ctx {
        self.splits
            .range(..=addr)
            .next_back()
            .map_or(self.default, |(_, v)| v.0)
    }

    /// `partmap::split`: a piece starting at `addr`, its value copied,
    /// nothing marked as set on purpose.
    fn split(&mut self, addr: u64) {
        if !self.splits.contains_key(&addr) {
            let v = self.get(addr);
            self.splits.insert(addr, (v, Ctx::default()));
        }
    }

    /// `setContextRegion`: paint `[from, to)` (to the end when `to` is
    /// `None`).
    pub fn set_region(&mut self, from: u64, to: Option<u64>, start: u16, end: u16, value: u64) {
        self.split(from);
        if let Some(t) = to {
            self.split(t);
        }
        let m = bits(start, end);
        let keys: Vec<u64> = match to {
            Some(t) => self.splits.range(from..t).map(|(k, _)| *k).collect(),
            None => self.splits.range(from..).map(|(k, _)| *k).collect(),
        };
        for k in keys {
            if let Some((v, set)) = self.splits.get_mut(&k) {
                v.set(start, end, value);
                for (s, b) in set.0.iter_mut().zip(&m.0) {
                    *s |= b;
                }
            }
        }
    }

    /// `setContextChangePoint`: paint from `addr` until a piece where the
    /// variable was set on purpose.
    pub fn set_change_point(&mut self, addr: u64, start: u16, end: u16, value: u64) {
        self.split(addr);
        let m = bits(start, end);
        let keys: Vec<u64> = self.splits.range(addr..).map(|(k, _)| *k).collect();
        for (n, k) in keys.into_iter().enumerate() {
            let Some((v, set)) = self.splits.get_mut(&k) else {
                continue;
            };
            if n > 0 && overlaps(set, &m) {
                break;
            }
            v.set(start, end, value);
            if n == 0 {
                for (s, b) in set.0.iter_mut().zip(&m.0) {
                    *s |= b;
                }
            }
        }
    }

    /// `ParserContext::applyCommits` for one `globalset`; `word` is the
    /// code space's bytes per address.
    pub fn commit(&mut self, c: &Commit, word: u64) {
        if c.flow {
            self.set_change_point(c.addr, c.start, c.end, c.value);
        } else {
            match c.addr.checked_add(word.max(1)) {
                Some(next) => self.set_region(c.addr, Some(next), c.start, c.end, c.value),
                None => self.set_change_point(c.addr, c.start, c.end, c.value),
            }
        }
    }
}
