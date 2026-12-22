//! A small LZ77 compressor for the embedded SLEIGH tables, so the binary
//! grows by a fraction of their encoded size. Shared by the library
//! (decompression) and the build script (compression).
//!
//! The stream is a sequence of `literal count, literals, match length,
//! match distance` groups, all counts LEB128. Decompression checks every
//! count and distance, so damaged input is an error, not a panic.

#![allow(dead_code)]

const MIN_MATCH: usize = 4;
const WINDOW: usize = 1 << 20;
const CHAIN: usize = 48;

fn put(out: &mut Vec<u8>, mut v: usize) {
    loop {
        let b = (v & 0x7f) as u8;
        v >>= 7;
        if v == 0 {
            out.push(b);
            return;
        }
        out.push(b | 0x80);
    }
}

fn get(b: &[u8], at: &mut usize) -> Option<usize> {
    let mut v = 0usize;
    let mut shift = 0;
    loop {
        let x = *b.get(*at)?;
        *at += 1;
        if shift > 56 {
            return None;
        }
        v |= ((x & 0x7f) as usize) << shift;
        if x & 0x80 == 0 {
            return Some(v);
        }
        shift += 7;
    }
}

pub fn compress(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() / 3);
    put(&mut out, data.len());
    const HASH: usize = 1 << 16;
    let mut head = vec![usize::MAX; HASH];
    let mut prev = vec![usize::MAX; data.len()];
    let hash = |i: usize| -> usize {
        let v = u32::from_le_bytes([data[i], data[i + 1], data[i + 2], data[i + 3]]);
        (v.wrapping_mul(2654435761) >> 16) as usize & (HASH - 1)
    };
    let mut lit_start = 0;
    let mut i = 0;
    while i + MIN_MATCH <= data.len() {
        let h = hash(i);
        let (mut best_len, mut best_dist) = (0, 0);
        let mut cand = head[h];
        let mut tries = 0;
        while cand != usize::MAX && i - cand <= WINDOW && tries < CHAIN {
            let mut l = 0;
            while i + l < data.len() && data[cand + l] == data[i + l] {
                l += 1;
            }
            if l > best_len {
                best_len = l;
                best_dist = i - cand;
            }
            cand = prev[cand];
            tries += 1;
        }
        prev[i] = head[h];
        head[h] = i;
        if best_len >= MIN_MATCH {
            put(&mut out, i - lit_start);
            out.extend_from_slice(&data[lit_start..i]);
            put(&mut out, best_len - MIN_MATCH);
            put(&mut out, best_dist);
            let end = (i + best_len).min(data.len().saturating_sub(MIN_MATCH - 1));
            let mut j = i + 1;
            while j < end {
                let h = hash(j);
                prev[j] = head[h];
                head[h] = j;
                j += 1;
            }
            i += best_len;
            lit_start = i;
        } else {
            i += 1;
        }
    }
    put(&mut out, data.len() - lit_start);
    out.extend_from_slice(&data[lit_start..]);
    out
}

pub fn decompress(b: &[u8]) -> Option<Vec<u8>> {
    let mut at = 0;
    let n = get(b, &mut at)?;
    // The tables are a few MB at most; refuse absurd sizes.
    if n > 64 << 20 {
        return None;
    }
    let mut out = Vec::with_capacity(n);
    loop {
        let lits = get(b, &mut at)?;
        out.extend_from_slice(b.get(at..at.checked_add(lits)?)?);
        at += lits;
        if out.len() >= n {
            return (out.len() == n && at == b.len()).then_some(out);
        }
        let len = get(b, &mut at)?.checked_add(MIN_MATCH)?;
        let dist = get(b, &mut at)?;
        if dist == 0 || dist > out.len() || out.len() + len > n {
            return None;
        }
        let from = out.len() - dist;
        for k in 0..len {
            out.push(out[from + k]);
        }
    }
}
