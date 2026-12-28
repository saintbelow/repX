//! Ghidra's Select menu and its next and previous arrows: parts of the
//! program picked by what they are or by how control and references flow, as
//! ranges of addresses that the listing marks and other tools work on.

use super::program::{joined, Item, Kind, Program};
use super::{addr, hex, num, obj, text, Reply, Workbench};
use repx_core::analysis::{Function, RefKind};
use repx_core::Json;
use std::collections::{BTreeMap, BTreeSet};

/// Ranges in one reply; a selection of more pieces says so.
const MAX_RANGES: usize = 50_000;
/// Blocks followed through calls before giving up.
const MAX_FLOW: usize = 200_000;

type Range = (u64, u64);

/// `ranges` as the page sends them: `[["0x1000","0x1010"], …]`.
pub(super) fn ranges_of(r: &Json, key: &str) -> Vec<Range> {
    let n = |v: &Json| {
        v.as_u64()
            .or_else(|| v.as_str().and_then(super::more::number))
    };
    joined(
        r.get(key)
            .and_then(Json::as_array)
            .unwrap_or(&[])
            .iter()
            .filter_map(|p| {
                let p = p.as_array()?;
                Some((n(p.first()?)?, n(p.get(1)?)?))
            })
            .collect(),
    )
}

/// `all` without what `some` covers.
fn without(all: &[Range], some: &[Range]) -> Vec<Range> {
    let mut out = Vec::new();
    for &(s, e) in all {
        let mut at = s;
        for &(a, b) in some.iter().filter(|r| r.1 > s && r.0 < e) {
            if a > at {
                out.push((at, a));
            }
            at = at.max(b);
        }
        if at < e {
            out.push((at, e));
        }
    }
    out
}

pub(super) fn overlaps(ranges: &[Range], s: u64, e: u64) -> bool {
    let i = ranges.partition_point(|r| r.1 <= s);
    ranges.get(i).is_some_and(|r| r.0 < e)
}

/// One function's blocks by where they start, and what comes before each.
struct Flow<'a> {
    f: &'a Function,
    before: BTreeMap<u64, Vec<u64>>,
}

impl<'a> Flow<'a> {
    fn new(f: &'a Function) -> Flow<'a> {
        let mut before: BTreeMap<u64, Vec<u64>> = BTreeMap::new();
        for b in &f.blocks {
            for (t, _) in &b.succ {
                before.entry(*t).or_default().push(b.start);
            }
        }
        Flow { f, before }
    }

    fn block(&self, start: u64) -> Option<&'a repx_core::analysis::Block> {
        let i = self
            .f
            .blocks
            .binary_search_by_key(&start, |b| b.start)
            .ok()?;
        self.f.blocks.get(i)
    }

    fn around(&self, a: u64) -> Option<&'a repx_core::analysis::Block> {
        self.f.blocks.iter().find(|b| b.start <= a && a < b.end)
    }

    /// Blocks reached from some, without passing through `not`.
    fn reach(&self, from: &[u64], not: Option<u64>, back: bool) -> BTreeSet<u64> {
        let mut seen = BTreeSet::new();
        let mut work: Vec<u64> = from.iter().copied().filter(|b| Some(*b) != not).collect();
        while let Some(b) = work.pop() {
            if self.block(b).is_none() || !seen.insert(b) {
                continue;
            }
            if back {
                work.extend(self.before.get(&b).into_iter().flatten());
            } else {
                work.extend(self.block(b).into_iter().flat_map(|b| &b.succ).map(|s| s.0));
            }
            work.retain(|x| Some(*x) != not);
        }
        seen
    }
}

impl Workbench {
    /// The functions some ranges touch.
    fn functions_in(&self, ranges: &[Range]) -> Vec<&Function> {
        self.a
            .functions
            .values()
            .filter(|f| f.blocks.iter().any(|b| overlaps(ranges, b.start, b.end)))
            .collect()
    }

    /// `{"do":"select","what":…,"ranges":[[from,to],…]}` (or `"addr"` for a
    /// single place): a selection made from another, or from the whole
    /// program. What: `all`, `complement`, `instructions`, `data`, `strings`,
    /// `pointers`, `undefined`, `function`, `block`, `loop`, `dead` (functions
    /// nothing refers to), `flow-from` and `flow-to` (through calls with
    /// `"calls":true`), `scope-from` (only reached through here) and
    /// `scope-to` (always leads here), `refs-from`, `refs-to`, `bytes` (`count`
    /// of them, `"back":true` for the ones before), `patched`, `edited`,
    /// `bookmarks`, `comments`, `color`, `tag`, and `callers` and `callees`
    /// (whole functions).
    pub(super) fn select(&mut self, r: &Json) -> Reply {
        let what = text(r, "what").to_string();
        let mut from = ranges_of(r, "ranges");
        if from.is_empty() && r.get("addr").is_some() {
            let a = addr(r, "addr")?;
            from.push((a, a.saturating_add(1)));
        }
        let p = self.program();
        let all: Vec<Range> = joined(
            self.a
                .image
                .regions
                .iter()
                .map(|r| (r.va, r.va.saturating_add(r.size)))
                .collect(),
        );
        // Kinds of thing are picked within the selection, if there is one.
        let ranged = r.get("ranges").is_some() && !from.is_empty();
        let of = |keep: &dyn Fn(Kind) -> bool| -> Vec<Range> {
            p.items
                .iter()
                .filter(|i| i.kind.solid() && keep(i.kind))
                .filter(|i| !ranged || overlaps(&from, i.at, i.end))
                .map(|i| (i.at, i.end))
                .collect()
        };
        let need = || -> Result<(), String> {
            if from.is_empty() {
                return Err("select something first, or give an address".into());
            }
            Ok(())
        };
        let calls = r.get("calls").and_then(Json::as_bool).unwrap_or(false);
        let code =
            |r: &repx_core::analysis::Xref| matches!(r.kind, RefKind::Call | RefKind::TailCall);
        let picked: Vec<Range> = match what.as_str() {
            "all" => all,
            "complement" => without(&all, &from),
            "instructions" => of(&|k| k.code()),
            "data" => of(&|k| k.data()),
            "strings" => of(&|k| matches!(k, Kind::Text(_))),
            "pointers" => of(&|k| k == Kind::Pointer),
            "undefined" => of(&|k| k.undefined()),
            "function" => {
                need()?;
                let f = self.functions_in(&from);
                if f.is_empty() {
                    return Err("no function is there".into());
                }
                f.iter()
                    .flat_map(|f| f.blocks.iter().map(|b| (b.start, b.end)))
                    .collect()
            }
            "block" => {
                need()?;
                self.functions_in(&from)
                    .iter()
                    .flat_map(|f| &f.blocks)
                    .filter(|b| overlaps(&from, b.start, b.end))
                    .map(|b| (b.start, b.end))
                    .collect()
            }
            "loop" => {
                need()?;
                self.loop_around(from[0].0)?
            }
            "dead" => self
                .a
                .functions
                .values()
                .filter(|f| {
                    f.thunk.is_none()
                        && Some(f.addr) != self.a.image.entry
                        && self.a.xrefs_to(f.addr).iter().all(|x| x.func == f.addr)
                })
                .flat_map(|f| f.blocks.iter().map(|b| (b.start, b.end)))
                .collect(),
            "flow-from" | "flow-to" => {
                need()?;
                self.flow(&from, what == "flow-to", calls)?
            }
            "scope-from" | "scope-to" => {
                need()?;
                self.scoped(from[0].0, what == "scope-to")?
            }
            "refs-from" => {
                need()?;
                let mut out = Vec::new();
                for f in self.functions_in(&from) {
                    for x in f
                        .refs
                        .iter()
                        .filter(|x| overlaps(&from, x.from, x.from + 1))
                    {
                        out.push(self.thing_at(&p, x.to));
                    }
                }
                for i in p.items.iter().filter(|i| i.kind == Kind::Pointer) {
                    if overlaps(&from, i.at, i.end) {
                        out.extend(self.a.image.ptr(i.at).map(|t| self.thing_at(&p, t)));
                    }
                }
                out
            }
            "refs-to" => {
                need()?;
                let mut out: Vec<Range> = self
                    .a
                    .xrefs
                    .iter()
                    .filter(|(a, _)| overlaps(&from, **a, **a + 1))
                    .flat_map(|(_, v)| v.iter().map(|x| self.thing_at(&p, x.from)))
                    .collect();
                for i in p.items.iter().filter(|i| i.kind == Kind::Pointer) {
                    let to = self.a.image.ptr(i.at);
                    if to.is_some_and(|t| overlaps(&from, t, t.saturating_add(1))) {
                        out.push((i.at, i.end));
                    }
                }
                out
            }
            "bytes" => {
                need()?;
                let n = r.get("count").and_then(Json::as_u64).unwrap_or(0);
                if n == 0 {
                    return Err("how many bytes? give a count".into());
                }
                let back = r.get("back").and_then(Json::as_bool).unwrap_or(false);
                let (s, e) = (from[0].0, from[from.len() - 1].1);
                let run = if back {
                    (e.saturating_sub(n), e)
                } else {
                    (s, s.saturating_add(n))
                };
                all.iter()
                    .map(|g| (g.0.max(run.0), g.1.min(run.1)))
                    .collect()
            }
            "patched" => self
                .patches
                .iter()
                .map(|p| (p.addr, p.addr + p.new.len() as u64))
                .collect(),
            "edited" => self
                .edited_places()
                .into_iter()
                .map(|a| self.thing_at(&p, a))
                .collect(),
            "bookmarks" => {
                let b: Vec<u64> = self.project.bookmarks.keys().copied().collect();
                b.into_iter().map(|a| self.thing_at(&p, a)).collect()
            }
            "comments" => {
                let mut c: BTreeSet<u64> = self.project.comments.keys().copied().collect();
                c.extend(self.project.notes.values().flat_map(|m| m.keys()));
                c.into_iter().map(|a| self.thing_at(&p, a)).collect()
            }
            "color" => {
                let want = text(r, "color").to_lowercase();
                self.project
                    .colors
                    .iter()
                    .filter(|(_, c)| want.is_empty() || **c == want)
                    .map(|(a, _)| self.thing_at(&p, *a))
                    .collect()
            }
            "tag" => {
                let want = text(r, "tag");
                self.project
                    .tags
                    .iter()
                    .filter(|(_, t)| t.contains(want))
                    .filter_map(|(f, _)| self.a.functions.get(f))
                    .flat_map(|f| f.blocks.iter().map(|b| (b.start, b.end)))
                    .collect()
            }
            "callers" | "callees" => {
                need()?;
                let mine: BTreeSet<u64> = self.functions_in(&from).iter().map(|f| f.addr).collect();
                let of: BTreeSet<u64> = if what == "callers" {
                    mine.iter()
                        .flat_map(|f| self.a.xrefs_to(*f))
                        .filter(|x| code(x))
                        .map(|x| x.func)
                        .collect()
                } else {
                    mine.iter()
                        .filter_map(|f| self.a.functions.get(f))
                        .flat_map(|f| f.refs.iter().filter(|x| code(x)).map(|x| x.to))
                        .collect()
                };
                of.iter()
                    .filter_map(|f| self.a.functions.get(f))
                    .flat_map(|f| f.blocks.iter().map(|b| (b.start, b.end)))
                    .collect()
            }
            w => return Err(format!("can't select {w:?}")),
        };
        let picked = joined(picked);
        let bytes: u64 = picked.iter().map(|r| r.1 - r.0).sum();
        Ok(obj(vec![
            (
                "ranges",
                Json::Array(
                    picked
                        .iter()
                        .take(MAX_RANGES)
                        .map(|r| Json::Array(vec![hex(r.0), hex(r.1)]))
                        .collect(),
                ),
            ),
            ("count", num(picked.len())),
            ("bytes", Json::U64(bytes)),
            ("more", Json::Bool(picked.len() > MAX_RANGES)),
        ]))
    }

    /// The whole instruction or piece of data at an address, or its one byte.
    fn thing_at(&self, p: &Program, a: u64) -> Range {
        let Some(i) = p.at(a).map(|i| &p.items[i]) else {
            return (a, a.saturating_add(1));
        };
        match i.kind {
            Kind::Code(_) | Kind::Loose => {
                repx_core::analysis::decode_range(&self.a.image, i.at, i.end)
                    .iter()
                    .find(|x| x.addr <= a && a < x.next())
                    .map_or((a, a + 1), |x| (x.addr, x.next()))
            }
            k if k.data() => (i.at, i.end),
            _ => (a, a.saturating_add(1)),
        }
    }

    /// Everywhere the analyst has written something.
    fn edited_places(&self) -> BTreeSet<u64> {
        let p = &self.project;
        let mut v: BTreeSet<u64> = p.names.keys().copied().collect();
        v.extend(p.comments.keys());
        v.extend(p.signatures.keys());
        v.extend(p.data.keys());
        v.extend(p.bookmarks.keys());
        v.extend(p.entries.iter());
        v.extend(p.formats.keys());
        v.extend(p.colors.keys());
        v.extend(p.manual.keys());
        v.extend(p.code.iter());
        v.extend(p.notes.values().flat_map(|m| m.keys()));
        v.extend(self.patches.iter().map(|p| p.addr));
        v
    }

    /// Code that control can get to from some places, or that can get there.
    fn flow(&self, from: &[Range], back: bool, calls: bool) -> Result<Vec<Range>, String> {
        let mut out: Vec<Range> = Vec::new();
        // (function, block, how far into it) still to follow.
        let mut work: Vec<(u64, u64, Option<u64>)> = Vec::new();
        let mut seen: BTreeSet<(u64, u64)> = BTreeSet::new();
        let mut flows: BTreeMap<u64, Flow> = BTreeMap::new();
        for f in self.functions_in(from) {
            for b in f.blocks.iter().filter(|b| overlaps(from, b.start, b.end)) {
                // Only the part of the first block that flows on (or that
                // flows here) counts.
                let edge = if back {
                    let last = self
                        .a
                        .insns(b)
                        .into_iter()
                        .rfind(|i| overlaps(from, i.addr, i.next()));
                    last.map(|i| i.next())
                } else {
                    let first = self
                        .a
                        .insns(b)
                        .into_iter()
                        .find(|i| overlaps(from, i.addr, i.next()));
                    first.map(|i| i.addr)
                };
                work.push((f.addr, b.start, edge));
            }
        }
        if work.is_empty() {
            return Err("no code is there to follow".into());
        }
        while let Some((fa, ba, edge)) = work.pop() {
            if seen.len() > MAX_FLOW {
                break;
            }
            let Some(f) = self.a.functions.get(&fa) else {
                continue;
            };
            let fl = flows.entry(fa).or_insert_with(|| Flow::new(f));
            let Some(b) = fl.block(ba) else { continue };
            let part = match (edge, back) {
                (None, _) => (b.start, b.end),
                (Some(e), false) => (e, b.end),
                (Some(e), true) => (b.start, e),
            };
            out.push(part);
            // A whole block is followed once; a part may be passed again.
            if edge.is_none() && !seen.insert((fa, ba)) {
                out.pop();
                continue;
            }
            if back {
                for t in fl.before.get(&ba).into_iter().flatten() {
                    if !seen.contains(&(fa, *t)) {
                        work.push((fa, *t, None));
                    }
                }
                if calls && ba == fa {
                    for x in self.a.xrefs_to(fa) {
                        if !matches!(x.kind, RefKind::Call | RefKind::TailCall) {
                            continue;
                        }
                        let Some(g) = self.a.functions.get(&x.func) else {
                            continue;
                        };
                        if let Some(c) = g
                            .blocks
                            .iter()
                            .find(|b| b.start <= x.from && x.from < b.end)
                        {
                            if !seen.contains(&(g.addr, c.start)) {
                                let end = self
                                    .a
                                    .insns(c)
                                    .iter()
                                    .find(|i| i.addr == x.from)
                                    .map(|i| i.next());
                                seen.insert((g.addr, c.start));
                                work.push((g.addr, c.start, end));
                            }
                        }
                    }
                }
            } else {
                for (t, _) in &b.succ {
                    if !seen.contains(&(fa, *t)) {
                        work.push((fa, *t, None));
                    }
                }
                if calls {
                    for x in f.refs.iter().filter(|x| {
                        matches!(x.kind, RefKind::Call | RefKind::TailCall)
                            && x.from >= part.0
                            && x.from < part.1
                    }) {
                        if self.a.functions.contains_key(&x.to) && !seen.contains(&(x.to, x.to)) {
                            work.push((x.to, x.to, None));
                        }
                    }
                }
            }
        }
        Ok(out)
    }

    /// The code only reached through a block (what it dominates), or that
    /// always goes on to it (what it postdominates).
    fn scoped(&self, a: u64, back: bool) -> Result<Vec<Range>, String> {
        let f = self
            .owner(a)
            .ok_or_else(|| format!("no function contains 0x{a:x}"))?;
        let fl = Flow::new(f);
        let b = fl
            .around(a)
            .ok_or_else(|| format!("0x{a:x} isn't in a block"))?
            .start;
        let inside: BTreeSet<u64> = if back {
            // What gets here, and can't leave the function another way.
            let to = fl.reach(&[b], None, true);
            let exits: Vec<u64> = f
                .blocks
                .iter()
                .filter(|x| x.succ.iter().all(|s| fl.block(s.0).is_none()))
                .map(|x| x.start)
                .collect();
            let around = fl.reach(&exits, Some(b), true);
            to.into_iter().filter(|x| !around.contains(x)).collect()
        } else {
            let past = fl.reach(&[f.addr], Some(b), false);
            fl.reach(&[b], None, false)
                .into_iter()
                .filter(|x| !past.contains(x))
                .collect()
        };
        Ok(f.blocks
            .iter()
            .filter(|x| x.start == b || inside.contains(&x.start))
            .map(|x| (x.start, x.end))
            .collect())
    }

    /// The smallest loop around an address: blocks that it reaches and that
    /// reach it, within the header that dominates them.
    fn loop_around(&self, a: u64) -> Result<Vec<Range>, String> {
        let f = self
            .owner(a)
            .ok_or_else(|| format!("no function contains 0x{a:x}"))?;
        let fl = Flow::new(f);
        let b = fl
            .around(a)
            .ok_or_else(|| format!("0x{a:x} isn't in a block"))?
            .start;
        let mut best: Option<BTreeSet<u64>> = None;
        for h in &f.blocks {
            for &t in fl.before.get(&h.start).into_iter().flatten() {
                // A back edge: its target dominates where it comes from.
                let past = fl.reach(&[f.addr], Some(h.start), false);
                if t != h.start && past.contains(&t) {
                    continue;
                }
                let mut body = fl.reach(&[t], Some(h.start), true);
                body.insert(h.start);
                if t == h.start {
                    body = BTreeSet::from([h.start]);
                }
                if body.contains(&b) && best.as_ref().map_or(true, |x| body.len() < x.len()) {
                    best = Some(body);
                }
            }
        }
        let body = best.ok_or_else(|| format!("0x{a:x} isn't in a loop"))?;
        Ok(f.blocks
            .iter()
            .filter(|x| body.contains(&x.start))
            .map(|x| (x.start, x.end))
            .collect())
    }

    /// `{"do":"seek","what":…,"addr":…,"back":false,"not":false}`: the next
    /// (or with `back` the last) place of a kind, as Ghidra's navigation
    /// arrows find it: past the run the address is in, to where the next one
    /// starts. What: `insn`, `data`, `string`, `pointer`, `undefined`,
    /// `label`, `function`, `nonfunction`, `byte` (another value than here),
    /// `bookmark`, `comment`, `color`, `section`. `not` turns the first five
    /// around: the next place that isn't one.
    pub(super) fn seek(&mut self, r: &Json) -> Reply {
        let a = addr(r, "addr")?;
        let back = r.get("back").and_then(Json::as_bool).unwrap_or(false);
        let not = r.get("not").and_then(Json::as_bool).unwrap_or(false);
        let what = text(r, "what").to_string();
        let p = self.program();
        let next_of = |v: &mut dyn Iterator<Item = u64>| -> Option<u64> {
            if back {
                v.filter(|x| *x < a).max()
            } else {
                v.filter(|x| *x > a).min()
            }
        };
        let kind: Option<fn(&Item) -> bool> = match what.as_str() {
            "insn" => Some(|i| i.kind.code()),
            "data" => Some(|i| i.kind.data()),
            "string" => Some(|i| matches!(i.kind, Kind::Text(_))),
            "pointer" => Some(|i| i.kind == Kind::Pointer),
            "undefined" => Some(|i| i.kind.undefined()),
            "nonfunction" => Some(|i| !matches!(i.kind, Kind::Code(_) | Kind::Folded(_))),
            _ => None,
        };
        let found = match (kind, what.as_str()) {
            (Some(k), _) => self.seek_run(&p, a, back, &|i| k(i) != not),
            (None, "label") => next_of(
                &mut p
                    .items
                    .iter()
                    .filter(|i| matches!(i.kind, Kind::Label | Kind::Function))
                    .map(|i| i.at),
            ),
            (None, "function") => next_of(&mut self.a.functions.keys().copied()),
            (None, "bookmark") => next_of(&mut self.project.bookmarks.keys().copied()),
            (None, "comment") => {
                let mut c: BTreeSet<u64> = self.project.comments.keys().copied().collect();
                c.extend(self.project.notes.values().flat_map(|m| m.keys()));
                next_of(&mut c.into_iter())
            }
            (None, "color") => next_of(&mut self.project.colors.keys().copied()),
            (None, "section") => next_of(&mut self.a.image.regions.iter().map(|r| r.va)),
            (None, "byte") => self.other_byte(a, back),
            (None, w) => return Err(format!("can't go to the next {w:?}")),
        };
        let at = found.ok_or_else(|| {
            let way = if back { "before" } else { "after" };
            format!("nothing of that kind {way} 0x{a:x}")
        })?;
        Ok(obj(vec![
            ("addr", hex(at)),
            ("where", Json::str(self.place(at))),
        ]))
    }

    /// Where the next run of items that `want` accepts starts, past the one
    /// that `a` is in.
    fn seek_run(
        &self,
        p: &Program,
        a: u64,
        back: bool,
        want: &dyn Fn(&Item) -> bool,
    ) -> Option<u64> {
        // Runs of one answer, joined over what takes no memory.
        let mut runs: Vec<(u64, u64, bool)> = Vec::new();
        for i in p.items.iter().filter(|i| i.kind.solid()) {
            let w = want(i);
            match runs.last_mut() {
                Some(l) if l.2 == w && l.1 == i.at => l.1 = i.end,
                _ => runs.push((i.at, i.end, w)),
            }
        }
        if back {
            runs.iter().rev().find(|r| r.2 && r.1 <= a).map(|r| r.0)
        } else {
            runs.iter().find(|r| r.2 && r.0 > a).map(|r| r.0)
        }
    }

    /// The nearest byte with another value than the one here.
    fn other_byte(&self, a: u64, back: bool) -> Option<u64> {
        let im = &self.a.image;
        let g = im.region(a)?;
        let here = *im.bytes(a).first()?;
        if back {
            let all = im.bytes(g.va);
            let at = usize::try_from(a - g.va).ok()?;
            all.get(..at)?
                .iter()
                .rposition(|b| *b != here)
                .map(|k| g.va + k as u64)
        } else {
            im.bytes(a)
                .iter()
                .position(|b| *b != here)
                .map(|k| a + k as u64)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::Workbench;
    use super::*;

    const X64: &[u8] = include_bytes!("../../../repx-core/tests/fixtures/mind_x64.o");

    fn call(w: &mut Workbench, r: &str) -> Json {
        Json::parse(&w.call_text(r)).unwrap()
    }

    fn pick(w: &mut Workbench, r: &str) -> Vec<Range> {
        let j = call(w, r);
        assert!(j.get("error").is_none(), "{r}: {j}");
        let v = ranges_of(&j, "ranges");
        let bytes: u64 = v.iter().map(|x| x.1 - x.0).sum();
        assert_eq!(j.get("bytes").and_then(Json::as_u64), Some(bytes));
        v
    }

    fn total(v: &[Range]) -> u64 {
        v.iter().map(|x| x.1 - x.0).sum()
    }

    #[test]
    fn select_by_kind_covers_the_program_once() {
        let mut w = Workbench::open("mind", X64, None).unwrap();
        let all = pick(&mut w, r#"{"do":"select","what":"all"}"#);
        let kinds: Vec<Vec<Range>> = ["instructions", "data", "undefined"]
            .iter()
            .map(|k| pick(&mut w, &format!(r#"{{"do":"select","what":"{k}"}}"#)))
            .collect();
        // They never overlap, and with the padding they are everything.
        let sum: u64 = kinds.iter().map(|k| total(k)).sum();
        let together = joined(kinds.concat());
        assert_eq!(total(&together), sum);
        assert!(sum <= total(&all) && sum * 10 > total(&all) * 9);
        // The complement of the complement is where it started.
        let one = pick(&mut w, r#"{"do":"select","what":"strings"}"#);
        assert!(!one.is_empty());
        let send = |v: &[Range]| {
            let v: Vec<String> = v
                .iter()
                .map(|r| format!(r#"["0x{:x}","0x{:x}"]"#, r.0, r.1))
                .collect();
            v.join(",")
        };
        let rest = pick(
            &mut w,
            &format!(
                r#"{{"do":"select","what":"complement","ranges":[{}]}}"#,
                send(&one)
            ),
        );
        assert_eq!(total(&rest) + total(&one), total(&all));
        let back = pick(
            &mut w,
            &format!(
                r#"{{"do":"select","what":"complement","ranges":[{}]}}"#,
                send(&rest)
            ),
        );
        assert_eq!(back, one);
        // Within a selection, a kind means that part of it.
        let f = w.a.find("tree_sum").unwrap().clone();
        let inside = pick(
            &mut w,
            &format!(
                r#"{{"do":"select","what":"instructions","ranges":[["0x{:x}","0x{:x}"]]}}"#,
                f.blocks[0].start, f.blocks[0].end
            ),
        );
        assert_eq!(inside, vec![(f.blocks[0].start, f.blocks[0].end)]);
    }

    #[test]
    fn select_follows_control_flow_and_references() {
        let mut w = Workbench::open("mind", X64, None).unwrap();
        let f = w.a.find("tree_sum").unwrap().clone();
        let whole = pick(
            &mut w,
            &format!(
                r#"{{"do":"select","what":"function","addr":"0x{:x}"}}"#,
                f.addr
            ),
        );
        assert_eq!(total(&whole), f.size());
        // From the entry, control reaches all of it.
        let from = pick(
            &mut w,
            &format!(
                r#"{{"do":"select","what":"flow-from","addr":"0x{:x}"}}"#,
                f.addr
            ),
        );
        assert_eq!(from, whole);
        // And only through the entry.
        let scope = pick(
            &mut w,
            &format!(
                r#"{{"do":"select","what":"scope-from","addr":"0x{:x}"}}"#,
                f.addr
            ),
        );
        assert_eq!(scope, whole);
        // What leads to the second instruction is the first two (tree_sum
        // calls itself, but calls aren't followed unless asked for).
        let i = w.a.insns(&f.blocks[0]);
        let to = pick(
            &mut w,
            &format!(
                r#"{{"do":"select","what":"flow-to","addr":"0x{:x}"}}"#,
                i[1].addr
            ),
        );
        assert!(to.contains(&(f.addr, i[1].next())), "{to:x?}");
        // Through calls, a function's callees come too.
        let home = w.a.find("call_home").unwrap().addr;
        let start = w.a.find("start").unwrap().addr;
        let wide = pick(
            &mut w,
            &format!(r#"{{"do":"select","what":"flow-from","calls":true,"addr":"0x{start:x}"}}"#),
        );
        assert!(overlaps(&wide, home, home + 1));
        let near = pick(
            &mut w,
            &format!(r#"{{"do":"select","what":"flow-from","addr":"0x{start:x}"}}"#),
        );
        assert!(!overlaps(&near, home, home + 1) && total(&near) < total(&wide));
        let up = pick(
            &mut w,
            &format!(r#"{{"do":"select","what":"flow-to","calls":true,"addr":"0x{home:x}"}}"#),
        );
        assert!(overlaps(&up, start, start + 1));
        // References, both ways.
        let refs = pick(
            &mut w,
            &format!(r#"{{"do":"select","what":"refs-to","addr":"0x{home:x}"}}"#),
        );
        let x = w.a.xrefs_to(home)[0].from;
        assert!(overlaps(&refs, x, x + 1));
        let there = pick(
            &mut w,
            &format!(r#"{{"do":"select","what":"refs-from","addr":"0x{x:x}"}}"#),
        );
        assert!(overlaps(&there, home, home + 1), "{there:x?}");
        // Dead code is what nothing calls; what is called is not.
        let dead = pick(&mut w, r#"{"do":"select","what":"dead"}"#);
        assert!(!overlaps(&dead, home, home + 1));
    }

    #[test]
    fn select_a_loop_and_what_always_leads_somewhere() {
        let mut w = Workbench::open("mind", X64, None).unwrap();
        // Some function with a jump backwards.
        let (f, back) =
            w.a.functions
                .values()
                .find_map(|f| {
                    let b = f
                        .blocks
                        .iter()
                        .find(|b| b.succ.iter().any(|s| s.0 <= b.start && s.0 > f.addr))?;
                    Some((f.clone(), b.clone()))
                })
                .unwrap();
        let l = pick(
            &mut w,
            &format!(
                r#"{{"do":"select","what":"loop","addr":"0x{:x}"}}"#,
                back.start
            ),
        );
        assert!(overlaps(&l, back.start, back.end));
        assert!(total(&l) < f.size());
        // Everything in the function that can get to its entry block is the
        // entry block, since nothing jumps back there.
        let before = pick(
            &mut w,
            &format!(
                r#"{{"do":"select","what":"scope-to","addr":"0x{:x}"}}"#,
                f.addr
            ),
        );
        assert_eq!(before.len(), 1);
        let none = call(
            &mut w,
            &format!(r#"{{"do":"select","what":"loop","addr":"0x{:x}"}}"#, f.addr),
        );
        assert!(none.get("error").is_some(), "{none}");
    }

    #[test]
    fn select_what_the_analyst_did() {
        let mut w = Workbench::open("mind", X64, None).unwrap();
        let f = w.a.find("tree_sum").unwrap().addr;
        for r in [
            format!(r#"{{"do":"bookmark","addr":"0x{f:x}","text":"here"}}"#),
            format!(r##"{{"do":"color","addr":"0x{f:x}","color":"#ff8800"}}"##),
            format!(r#"{{"do":"comment","addr":"0x{f:x}","text":"why"}}"#),
            format!(r#"{{"do":"tag","addr":"0x{f:x}","tag":"math"}}"#),
        ] {
            assert!(call(&mut w, &r).get("error").is_none(), "{r}");
        }
        let first = w.a.insns(&w.a.functions[&f].blocks[0])[0].clone();
        for k in ["bookmarks", "color", "comments", "edited"] {
            let v = pick(&mut w, &format!(r#"{{"do":"select","what":"{k}"}}"#));
            assert_eq!(v, vec![(first.addr, first.next())], "{k}");
        }
        let t = pick(&mut w, r#"{"do":"select","what":"tag","tag":"math"}"#);
        assert_eq!(total(&t), w.a.functions[&f].size());
        assert!(pick(&mut w, r#"{"do":"select","what":"patched"}"#).is_empty());
        call(
            &mut w,
            &format!(r#"{{"do":"patch","addr":"0x{f:x}","nop":true}}"#),
        );
        assert_eq!(
            pick(&mut w, r#"{"do":"select","what":"patched"}"#),
            vec![(first.addr, first.next())]
        );
        // So many bytes on from here, and before.
        let b = pick(
            &mut w,
            &format!(r#"{{"do":"select","what":"bytes","count":32,"addr":"0x{f:x}"}}"#),
        );
        assert_eq!(b, vec![(f, f + 32)]);
        let b = pick(
            &mut w,
            &format!(r#"{{"do":"select","what":"bytes","count":8,"back":true,"addr":"0x{f:x}"}}"#),
        );
        assert_eq!(b, vec![(f - 7, f + 1)]);
    }

    #[test]
    fn seek_steps_over_runs_both_ways() {
        let mut w = Workbench::open("mind", X64, None).unwrap();
        let go = |w: &mut Workbench, what: &str, a: u64, more: &str| -> Option<u64> {
            let j = call(
                w,
                &format!(r#"{{"do":"seek","what":"{what}","addr":"0x{a:x}"{more}}}"#),
            );
            j.get("addr")
                .and_then(Json::as_str)
                .and_then(super::super::more::number)
        };
        let f = w.a.find("tree_sum").unwrap().addr;
        let text = go(&mut w, "string", f, "").expect("a string after the code");
        assert!(w.a.image.string(text).is_some());
        // Back from the string there is code, and it starts a run.
        let code = go(&mut w, "insn", text, r#","back":true"#).unwrap();
        assert!(w.a.function_at(code).is_some());
        // Every label has one after it until the last, each further on.
        let (mut at, mut n) = (0, 0);
        while let Some(x) = go(&mut w, "label", at, "") {
            assert!(x > at);
            (at, n) = (x, n + 1);
        }
        assert!(n > 10);
        let next = go(&mut w, "function", f, "").unwrap();
        assert_eq!(go(&mut w, "function", next, r#","back":true"#), Some(f));
        // Another byte value than this one.
        let b = go(&mut w, "byte", f, "").unwrap();
        assert_ne!(w.a.image.bytes(b)[0], w.a.image.bytes(f)[0]);
        // Turned around: the next place that isn't code.
        let other = go(&mut w, "insn", f, r#","not":true"#).unwrap();
        assert!(w.a.function_at(other).is_none());
        assert_eq!(go(&mut w, "bookmark", f, ""), None);
        assert!(go(&mut w, "nothing", f, "").is_none());
    }

    #[test]
    fn hostile_selections_are_answered() {
        let mut w = Workbench::open("mind", X64, None).unwrap();
        for k in [
            "function",
            "block",
            "loop",
            "flow-from",
            "flow-to",
            "scope-from",
            "scope-to",
            "refs-from",
            "refs-to",
            "bytes",
            "complement",
            "instructions",
            "callers",
            "callees",
        ] {
            for more in [
                "",
                r#","addr":"0xffffffffffffffff""#,
                r#","ranges":[["0x5","0x1"],["x"],[],3,["0x0","0xffffffffffffffff"]]"#,
                r#","addr":"0x1","count":18446744073709551615"#,
            ] {
                call(&mut w, &format!(r#"{{"do":"select","what":"{k}"{more}}}"#));
            }
        }
        assert!(call(&mut w, r#"{"do":"select","what":"nope"}"#)
            .get("error")
            .is_some());
    }
}
