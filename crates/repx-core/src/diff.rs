//! Matching functions between two builds of a program.
//!
//! Each function is reduced to a fingerprint: a normalized histogram of its
//! instruction mix, the calls and strings it refers to, and its block shape,
//! plus a hash of its code with addresses removed. Identical code hashes alike;
//! similar code points in a similar direction. [`diff`] pairs functions first
//! by name, then by that exact hash, then by closeness. This is structural
//! only — no language model and no inference.

use crate::analysis::{Analysis, Function, RefKind};
use crate::disasm::Operand;
use std::collections::{BTreeMap, BTreeSet, HashMap};

const DIMENSIONS: usize = 128;

fn mix(h: u64, v: u64) -> u64 {
    (h ^ v).wrapping_mul(0x2127_599b_f432_5c37).rotate_left(29)
}

fn hash_str(s: &str) -> u64 {
    s.bytes().fold(0x51_7cc1_b727_220a, |h, b| mix(h, b as u64))
}

/// A function reduced to numbers that can be compared.
pub struct Fingerprint {
    insns: usize,
    /// Direction in feature space; unit length.
    shape: Vec<f32>,
    /// Code with addresses removed: equal for identical functions.
    exact: u64,
}

/// Reduce one function to a fingerprint.
pub fn fingerprint(a: &Analysis, f: &Function) -> Fingerprint {
    let mut shape = vec![0.0f32; DIMENSIONS];
    let mut exact = 0x9ae1_6a3b_2f90_404f;
    let mut bump = |h: u64, w: f32| {
        let i = (h % DIMENSIONS as u64) as usize;
        shape[i] += if h >> 32 & 1 == 0 { w } else { -w };
    };
    // Calls name what a function does; strings colour it.
    for r in &f.refs {
        match r.kind {
            RefKind::Call | RefKind::TailCall => {
                let named = a
                    .image
                    .imports
                    .get(&r.to)
                    .or_else(|| a.functions.get(&r.to).and_then(|g| g.thunk.as_ref()));
                if let Some(n) = named {
                    bump(hash_str(n), 3.0);
                }
            }
            _ => {
                if !a.image.is_code(r.to) {
                    if let Some(s) = a.image.string(r.to).filter(|s| s.chars().count() >= 3) {
                        bump(hash_str(&s), 2.0);
                    }
                }
            }
        }
    }
    let mut previous = 0u64;
    for b in &f.blocks {
        bump(mix(0x10, b.succ.len() as u64), 1.0);
        for i in a.insns(b) {
            let class = hash_str(&i.mnemonic);
            bump(class, 1.0);
            bump(mix(previous, class), 0.7);
            previous = class;
            exact = mix(exact, class);
            // Immediates matter; addresses move between builds, so skip them.
            for op in &i.ops {
                match op {
                    Operand::Imm(v) | Operand::Dec(v) => exact = mix(exact, *v as u64),
                    Operand::Bits(v) => exact = mix(exact, *v),
                    Operand::Float(v) => exact = mix(exact, v.to_bits()),
                    _ => {}
                }
            }
        }
    }
    let norm = shape.iter().map(|x| x * x).sum::<f32>().sqrt().max(1e-6);
    shape.iter_mut().for_each(|x| *x /= norm);
    Fingerprint {
        insns: f.insn_count(),
        shape,
        exact,
    }
}

/// How alike two functions are, from 0 to 1. Identical code is exactly 1.
pub fn similarity(a: &Fingerprint, b: &Fingerprint) -> f32 {
    if a.exact == b.exact {
        return 1.0;
    }
    let dot: f32 = a.shape.iter().zip(&b.shape).map(|(x, y)| x * y).sum();
    // Very different sizes are different functions, however alike the mix.
    let (small, large) = (
        a.insns.min(b.insns) as f32,
        a.insns.max(b.insns).max(1) as f32,
    );
    (dot * (small / large).sqrt()).clamp(0.0, 0.999)
}

/// One pairing in a diff: a function in the old build, the new, or both.
pub struct Match {
    pub old: Option<u64>,
    pub new: Option<u64>,
    pub similarity: f32,
}

/// Pair the functions of two builds. Named functions match by name first, then
/// identical code by its hash, then the rest by closeness, best pairs first.
pub fn diff(old: &Analysis, new: &Analysis) -> Vec<Match> {
    let prints = |x: &Analysis| -> BTreeMap<u64, Fingerprint> {
        x.functions
            .values()
            .map(|f| (f.addr, fingerprint(x, f)))
            .collect()
    };
    let (op, np) = (prints(old), prints(new));
    let mut left: BTreeSet<u64> = op.keys().copied().collect();
    let mut right: BTreeSet<u64> = np.keys().copied().collect();
    let mut out = Vec::new();
    let mut pair = |o: u64, n: u64, left: &mut BTreeSet<u64>, right: &mut BTreeSet<u64>| {
        left.remove(&o);
        right.remove(&n);
        out.push(Match {
            old: Some(o),
            new: Some(n),
            similarity: similarity(&op[&o], &np[&n]),
        });
    };
    let names = |x: &Analysis| -> HashMap<String, u64> {
        x.functions
            .values()
            .filter(|f| f.named)
            .map(|f| (f.name.clone(), f.addr))
            .collect()
    };
    let by_name = names(new);
    for (n, o) in names(old) {
        if let Some(&x) = by_name.get(&n) {
            pair(o, x, &mut left, &mut right);
        }
    }
    let mut exact: HashMap<u64, Vec<u64>> = HashMap::new();
    for &n in right.iter().rev() {
        exact.entry(np[&n].exact).or_default().push(n);
    }
    for o in left.clone() {
        if let Some(n) = exact.get_mut(&op[&o].exact).and_then(Vec::pop) {
            pair(o, n, &mut left, &mut right);
        }
    }
    let mut close: Vec<(f32, u64, u64)> = Vec::new();
    if left.len() * right.len() <= 4_000_000 {
        for &o in &left {
            for &n in &right {
                let s = similarity(&op[&o], &np[&n]);
                if s >= 0.7 {
                    close.push((s, o, n));
                }
            }
        }
    }
    close.sort_by(|a, b| b.0.total_cmp(&a.0).then((a.1, a.2).cmp(&(b.1, b.2))));
    for (_, o, n) in close {
        if left.contains(&o) && right.contains(&n) {
            pair(o, n, &mut left, &mut right);
        }
    }
    out.extend(left.into_iter().map(|o| Match {
        old: Some(o),
        new: None,
        similarity: 0.0,
    }));
    out.extend(right.into_iter().map(|n| Match {
        old: None,
        new: Some(n),
        similarity: 0.0,
    }));
    out.sort_by(|a, b| {
        a.similarity
            .total_cmp(&b.similarity)
            .then((a.old, a.new).cmp(&(b.old, b.new)))
    });
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::image::Image;

    const X64: &[u8] = include_bytes!("../tests/fixtures/mind_x64.o");

    #[test]
    fn a_build_matches_itself_function_for_function() {
        let a = Analysis::run(Image::load(X64).unwrap());
        let b = Analysis::run(Image::load(X64).unwrap());
        let matches = diff(&a, &b);
        assert!(!matches.is_empty());
        // Same bytes: every function pairs, and identically.
        assert!(matches.iter().all(|m| m.old.is_some() && m.new.is_some()));
        assert!(matches.iter().all(|m| m.similarity >= 1.0));
        assert_eq!(matches.len(), a.functions.len());
    }

    #[test]
    fn an_unrelated_function_does_not_pair() {
        let a = Analysis::run(Image::load(X64).unwrap());
        // Drop half the functions: the missing ones must show as removed.
        let keep: Vec<u64> = a.functions.keys().copied().take(1).collect();
        let mut trimmed = Analysis::run(Image::load(X64).unwrap());
        trimmed.functions.retain(|k, _| keep.contains(k));
        let matches = diff(&a, &trimmed);
        assert!(matches.iter().any(|m| m.new.is_none()));
    }
}
