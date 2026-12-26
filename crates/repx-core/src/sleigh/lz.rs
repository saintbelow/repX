//! A small LZ77 compressor for the embedded SLEIGH tables, so the binary
//! grows by a fraction of their encoded size. Shared by the library
//! (decompression) and the build script (compression).
//!
//! The stream is a sequence of `literal count, literals, match length,
//! match distance` groups, all counts LEB128, then coded byte by byte with a
//! canonical Huffman code (15 bits at most). Decompression checks every
//! code, count and distance, so damaged input is an error, not a panic.

#![allow(dead_code)]

const MIN_MATCH: usize = 4;
const WINDOW: usize = 1 << 26;
const CHAIN: usize = 64;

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

/// LZ77, then Huffman.
pub fn compress(data: &[u8]) -> Vec<u8> {
    huff_encode(&lz_compress(data))
}

/// Undo [`compress`]; `None` for damaged input.
pub fn decompress(b: &[u8]) -> Option<Vec<u8>> {
    lz_decompress(&huff_decode(b)?)
}

const MAX_BITS: u32 = 15;

/// Code lengths for byte frequencies, no longer than [`MAX_BITS`]: a
/// Huffman tree, its frequencies flattened until it fits.
fn code_lengths(freq: &[u64; 256]) -> [u8; 256] {
    let mut f = *freq;
    loop {
        let mut len = [0u8; 256];
        let syms: Vec<usize> = (0..256).filter(|&i| f[i] > 0).collect();
        if syms.len() == 1 {
            len[syms[0]] = 1;
            return len;
        }
        // Nodes: leaves 0..256, then internal; parent links give depths.
        let mut weight: Vec<u64> = f.to_vec();
        let mut parent: Vec<usize> = vec![usize::MAX; 256];
        let mut heap = std::collections::BinaryHeap::new();
        for &i in &syms {
            heap.push(std::cmp::Reverse((f[i], i)));
        }
        while heap.len() > 1 {
            let std::cmp::Reverse((wa, a)) = heap.pop().unwrap();
            let std::cmp::Reverse((wb, b)) = heap.pop().unwrap();
            let n = weight.len();
            weight.push(wa + wb);
            parent.push(usize::MAX);
            parent[a] = n;
            parent[b] = n;
            heap.push(std::cmp::Reverse((wa + wb, n)));
        }
        let mut longest = 0;
        for &i in &syms {
            let (mut d, mut x) = (0u32, i);
            while parent[x] != usize::MAX {
                x = parent[x];
                d += 1;
            }
            len[i] = d as u8;
            longest = longest.max(d);
        }
        if longest <= MAX_BITS {
            return len;
        }
        for x in f.iter_mut().filter(|x| **x > 0) {
            *x = (*x >> 1) | 1;
        }
    }
}

/// Canonical codes: by length, then by symbol.
fn canonical(len: &[u8; 256]) -> [u32; 256] {
    let mut count = [0u32; MAX_BITS as usize + 1];
    for &l in len.iter() {
        count[l as usize] += 1;
    }
    count[0] = 0;
    let mut next = [0u32; MAX_BITS as usize + 2];
    let mut code = 0;
    for bits in 1..=MAX_BITS as usize {
        code = (code + count[bits - 1]) << 1;
        next[bits] = code;
    }
    let mut out = [0u32; 256];
    for s in 0..256 {
        let l = len[s] as usize;
        if l > 0 {
            out[s] = next[l];
            next[l] += 1;
        }
    }
    out
}

fn huff_encode(data: &[u8]) -> Vec<u8> {
    let mut freq = [0u64; 256];
    for &b in data {
        freq[b as usize] += 1;
    }
    let mut out = Vec::with_capacity(data.len() / 2 + 300);
    put(&mut out, data.len());
    if data.is_empty() {
        return out;
    }
    let len = code_lengths(&freq);
    out.extend_from_slice(&len);
    let code = canonical(&len);
    let (mut acc, mut nbits) = (0u64, 0u32);
    for &b in data {
        let l = len[b as usize] as u32;
        acc = (acc << l) | code[b as usize] as u64;
        nbits += l;
        while nbits >= 8 {
            nbits -= 8;
            out.push((acc >> nbits) as u8);
        }
    }
    if nbits > 0 {
        out.push((acc << (8 - nbits)) as u8);
    }
    out
}

fn huff_decode(b: &[u8]) -> Option<Vec<u8>> {
    let mut at = 0;
    let n = get(b, &mut at)?;
    if n > 128 << 20 {
        return None;
    }
    if n == 0 {
        return (at == b.len()).then(Vec::new);
    }
    let lens: [u8; 256] = b.get(at..at + 256)?.try_into().ok()?;
    at += 256;
    // A complete or under-full code, no length past the limit.
    let mut kraft = 0u64;
    for &l in &lens {
        if l as u32 > MAX_BITS {
            return None;
        }
        if l > 0 {
            kraft += 1 << (MAX_BITS - l as u32);
        }
    }
    if kraft == 0 || kraft > 1 << MAX_BITS {
        return None;
    }
    let mut count = [0u32; MAX_BITS as usize + 1];
    for &l in &lens {
        count[l as usize] += 1;
    }
    count[0] = 0;
    // Symbols in canonical order, and where each length's run starts.
    let mut syms: Vec<u8> = (0..=255u8).filter(|&s| lens[s as usize] > 0).collect();
    syms.sort_by_key(|&s| (lens[s as usize], s));
    let mut out = Vec::with_capacity(n);
    let (mut code, mut first, mut index, mut len) = (0u32, 0u32, 0u32, 0usize);
    let bits = &b[at..];
    let mut pos = 0usize;
    while out.len() < n {
        let byte = *bits.get(pos / 8)?;
        let bit = (byte >> (7 - pos % 8)) & 1;
        pos += 1;
        code = (code << 1) | bit as u32;
        len += 1;
        if len > MAX_BITS as usize {
            return None;
        }
        let c = count[len];
        if code < first + c {
            out.push(*syms.get((index + code - first) as usize)?);
            code = 0;
            first = 0;
            index = 0;
            len = 0;
            continue;
        }
        index += c;
        first = (first + c) << 1;
    }
    Some(out)
}

fn lz_compress(data: &[u8]) -> Vec<u8> {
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

fn lz_decompress(b: &[u8]) -> Option<Vec<u8>> {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sleigh_tables_compress_and_refuse_damage() {
        let mut data = Vec::new();
        for i in 0..20_000u32 {
            data.extend_from_slice(format!("op{} r{} r{};", i % 50, i % 13, i % 7).as_bytes());
        }
        let c = compress(&data);
        assert!(c.len() < data.len() / 4, "{} of {}", c.len(), data.len());
        assert_eq!(decompress(&c).as_deref(), Some(&data[..]));
        assert_eq!(decompress(&compress(&[])).as_deref(), Some(&[][..]));
        assert_eq!(
            decompress(&compress(&[7; 5])).as_deref(),
            Some(&[7u8; 5][..])
        );
        // Cut short anywhere, or with bits flipped: no panic, and never the
        // original passed off as whole when it was cut.
        for cut in (0..c.len()).step_by(97) {
            assert!(decompress(&c[..cut]).is_none_or_short(data.len()));
        }
        let mut x = 0x9e37_79b9u32;
        for _ in 0..200 {
            let mut d = c.clone();
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            let k = x as usize % d.len();
            d[k] ^= 1 << (x % 8);
            let _ = decompress(&d);
        }
    }

    trait Short {
        fn is_none_or_short(&self, n: usize) -> bool;
    }
    impl Short for Option<Vec<u8>> {
        fn is_none_or_short(&self, n: usize) -> bool {
            self.as_ref().is_none() || self.as_ref().is_some_and(|v| v.len() != n)
        }
    }
}
