//! Text without terminators. Rust and Go keep their literals end to end and
//! say how long each is beside its address: read to the next zero, as C's
//! strings are, one literal runs through all that follow it.
//!
//! A pointer in data has the length in the next word (`&str`, Go's `string`).
//! Where only code refers to a text, it ends at the latest where the next one
//! begins, as Ghidra's Rust analyzer has it.

use crate::analysis::Analysis;
use crate::arch::Endianness;
use crate::image::{Image, Text};
use crate::read::{u32_at, u64_at};
use crate::spec::noreturn::{compiler_of, Compiler};
use std::collections::{BTreeMap, BTreeSet};

/// The longest literal that a length is believed for.
const LONGEST: u64 = 1 << 20;
/// The shortest text taken for one where nothing says its length.
pub const LEAST: usize = 4;

/// The text that bytes begin with: up to the first that isn't of it.
fn text(b: &[u8]) -> &str {
    let b = &b[..b.len().min(LONGEST as usize)];
    let s = match std::str::from_utf8(b) {
        Ok(s) => s,
        // As far as it is UTF-8.
        Err(e) => std::str::from_utf8(&b[..e.valid_up_to()]).unwrap_or(""),
    };
    let end = s.find(|c: char| c.is_control() && !matches!(c, '\n' | '\t' | '\r' | '\x1b'));
    &s[..end.unwrap_or(s.len())]
}

/// Whether so many bytes at an address are text, all of them.
fn is_text(im: &Image, at: u64, n: u64) -> bool {
    let b = im.bytes(at).get(..n as usize);
    b.is_some_and(|b| std::str::from_utf8(b).is_ok() && text(b).len() == b.len())
}

/// The texts of a program whose compiler doesn't end them, by address. Empty
/// for others.
pub fn texts(a: &Analysis) -> BTreeMap<u64, Text> {
    let im = &a.image;
    let mut out = BTreeMap::new();
    // Rust without its standard library still says where it panics.
    if a.panics.is_empty() && compiler_of(&im.data, &im.program) == Compiler::Other {
        return out;
    }
    let w = im.ptr_size();
    let e = match im.program.endianness {
        Endianness::Big => Endianness::Big,
        _ => Endianness::Little,
    };
    let word = |b: &[u8], at: usize| {
        if w == 8 {
            u64_at(b, at, e)
        } else {
            u32_at(b, at, e).map(u64::from)
        }
    };
    let data = |at: u64| im.region(at).is_some_and(|r| !r.code);

    // Where something begins: what code refers to, and what pointers lead to.
    let mut starts: BTreeSet<u64> = a.xrefs.keys().copied().filter(|&x| data(x)).collect();
    let mut pair = |to: Option<u64>, n: Option<u64>| {
        let Some(to) = to.filter(|&t| t != 0 && data(t)) else {
            return;
        };
        starts.insert(to);
        if let Some(n) = n.filter(|&n| (1..=LONGEST).contains(&n) && is_text(im, to, n)) {
            // The longest, where one is the beginning of another.
            let t = out.entry(to).or_insert(Text { len: 0, sure: true });
            t.len = t.len.max(n as u32);
        }
    };
    if im.pointers.is_empty() {
        // Nothing says where pointers are: any word may be one.
        for r in im.regions.iter().filter(|r| !r.code) {
            let b = im.bytes(r.va);
            let b = &b[..b.len().min(r.len)];
            for k in (0..b.len().saturating_sub(2 * w)).step_by(w) {
                let (to, n) = (word(b, k), word(b, k + w));
                if n.is_some_and(|n| (1..=LONGEST).contains(&n)) {
                    pair(to, n);
                }
            }
        }
    } else {
        for &at in im.pointers.iter().filter(|a| !im.imports.contains_key(a)) {
            let b = im.bytes(at);
            pair(word(b, 0), word(b, w));
        }
    }

    // The rest ends where the next begins.
    let mut next = None;
    for &at in starts.iter().rev() {
        let end: Option<u64> = next.replace(at);
        if out.contains_key(&at) {
            continue;
        }
        let run = text(im.bytes(at)).len();
        let cut = end.map_or(usize::MAX, |e| (e - at).min(LONGEST) as usize);
        // One that a zero ends is C's, and read as such.
        let ended = im.bytes(at).get(run) == Some(&0);
        if run > 0 && (cut < run || (!ended && run >= 2 * LEAST)) {
            let len = run.min(cut) as u32;
            // A character may go on where the next text begins.
            let whole = im.bytes(at).get(..len as usize);
            if whole.is_some_and(|b| std::str::from_utf8(b).is_ok()) {
                out.insert(at, Text { len, sure: false });
            }
        }
    }
    out
}
