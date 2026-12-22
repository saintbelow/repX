//! The analyst's word on where functions are: functions deleted, ends moved
//! and tails appended, as IDA's Edit ▸ Functions menu and Ghidra's Set
//! Function Body do. Analysis runs first; this then reshapes what it found,
//! so the same edits apply again after every reanalysis.

use crate::project::Project;
use repx_core::analysis::{decode_range, Analysis, Block, Function, RefKind, Xref};
use repx_core::disasm::Flow;
use repx_core::ir::EdgeKind;
use std::collections::HashMap;

/// The most code an appended tail or a moved end may add.
pub const MAX_ADDED: u64 = 1 << 20;

/// Reshape `a` as `p` says, and rebuild the cross-references.
pub fn shape(a: &mut Analysis, p: &Project) {
    if p.deleted.is_empty() && p.bounds.is_empty() && p.tails.is_empty() {
        return;
    }
    for d in &p.deleted {
        a.functions.remove(d);
    }
    for (&f, &end) in &p.bounds {
        let image = &a.image;
        let Some(func) = a.functions.get_mut(&f) else {
            continue;
        };
        if end <= f {
            continue;
        }
        let last = func.blocks.iter().map(|b| b.end).max().unwrap_or(f);
        func.blocks.retain(|b| b.start < end);
        for b in &mut func.blocks {
            if b.end > end {
                b.end = end;
                b.insns = decode_range(image, b.start, end).len() as u32;
                b.succ.clear();
            }
        }
        if end > last && end - last <= MAX_ADDED {
            add_block(image, func, last, end);
        }
        func.refs.retain(|r| r.from < end);
        let starts: Vec<u64> = func.blocks.iter().map(|b| b.start).collect();
        for b in &mut func.blocks {
            b.succ.retain(|(t, _)| starts.contains(t));
        }
    }
    for (&f, tails) in &p.tails {
        let image = &a.image;
        let Some(func) = a.functions.get_mut(&f) else {
            continue;
        };
        for (&start, &end) in tails {
            if end > start && end - start <= MAX_ADDED && !func.contains(start) {
                add_block(image, func, start, end);
            }
        }
    }
    let mut xrefs: HashMap<u64, Vec<Xref>> = HashMap::new();
    for f in a.functions.values() {
        for r in &f.refs {
            xrefs.entry(r.to).or_default().push(*r);
        }
    }
    a.xrefs = xrefs;
}

/// Decode `[start, end)` as one more block of `f`, with what it calls.
fn add_block(image: &repx_core::image::Image, f: &mut Function, start: u64, end: u64) {
    let insns = decode_range(image, start, end);
    let Some(last) = insns.last() else { return };
    let mut succ = Vec::new();
    if last.flow == Flow::Next && last.next() == end {
        succ.push((end, EdgeKind::Fallthrough));
    }
    for i in &insns {
        if let (Flow::Call, Some(t)) = (i.flow, i.target) {
            f.refs.push(Xref {
                from: i.addr,
                func: f.addr,
                to: t,
                kind: RefKind::Call,
            });
        }
    }
    let end = last.next();
    f.blocks.push(Block {
        start,
        end,
        insns: insns.len() as u32,
        succ,
    });
    f.blocks.sort_by_key(|b| b.start);
    f.blocks.dedup_by_key(|b| b.start);
    f.refs.sort_by_key(|r| (r.from, r.to));
    let starts: Vec<u64> = f.blocks.iter().map(|b| b.start).collect();
    // A block that ran off its end now runs into this one.
    for b in &mut f.blocks {
        if b.end == start && b.succ.is_empty() && b.start != start {
            let falls = decode_range(image, b.start, b.end)
                .last()
                .is_some_and(|i| matches!(i.flow, Flow::Next | Flow::Call));
            if falls {
                b.succ.push((start, EdgeKind::Fallthrough));
            }
        }
        b.succ.retain(|(t, _)| starts.contains(t));
    }
}
