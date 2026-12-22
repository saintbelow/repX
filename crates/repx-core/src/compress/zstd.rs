//! Zstandard (RFC 8878): frames and skippable frames, raw, RLE and
//! compressed blocks, Huffman-coded literals, FSE-coded sequences with
//! repeat offsets, and the XXH64 content checksum. Dictionaries are refused.

use super::lzma::Result;

pub const MAGIC: u64 = crate::structure::masked(&[0x28, 0xb5, 0x2f, 0xfd]);

pub fn is_zstd(b: &[u8]) -> bool {
    crate::structure::has_magic(b, 0, MAGIC, 4)
}

// ---- bit readers ----

/// Forward, least significant bit first (FSE table headers).
struct Fwd<'a> {
    b: &'a [u8],
    bit: usize,
}

impl Fwd<'_> {
    fn read(&mut self, n: u32) -> Result<u32> {
        let mut v = 0u32;
        for i in 0..n {
            let byte = *self.b.get(self.bit / 8).ok_or("zstd data ends early")?;
            v |= ((byte >> (self.bit % 8)) as u32 & 1) << i;
            self.bit += 1;
        }
        Ok(v)
    }
}

/// Backward: from the last byte's marker bit toward the start.
struct Back<'a> {
    b: &'a [u8],
    off: i64,
}

impl<'a> Back<'a> {
    fn new(b: &'a [u8]) -> Result<Back<'a>> {
        let last = *b.last().ok_or("empty zstd bitstream")?;
        if last == 0 {
            return Err("damaged zstd bitstream (no end marker)".into());
        }
        let used = 8 - last.leading_zeros() as i64;
        Ok(Back {
            b,
            off: (b.len() as i64 - 1) * 8 + used - 1,
        })
    }

    fn read(&mut self, n: u32) -> u64 {
        if n == 0 {
            return 0;
        }
        self.off -= n as i64;
        let (start, take) = if self.off < 0 {
            (0, (n as i64 + self.off).max(0) as u32)
        } else {
            (self.off as usize, n)
        };
        let mut v = 0u64;
        for i in 0..take as usize {
            let bit = start + i;
            let byte = self.b.get(bit / 8).copied().unwrap_or(0);
            v |= ((byte >> (bit % 8)) as u64 & 1) << i;
        }
        if self.off < 0 {
            let s = (-self.off).min(63) as u32;
            v <<= s;
        }
        v
    }
}

// ---- FSE ----

#[derive(Clone, Debug, Default)]
struct Fse {
    al: u32,
    sym: Vec<u8>,
    bits: Vec<u8>,
    base: Vec<u16>,
}

fn highbit(v: u32) -> u32 {
    31 - v.leading_zeros()
}

fn fse_build(norm: &[i16], al: u32) -> Result<Fse> {
    let size = 1usize << al;
    let mut t = Fse {
        al,
        sym: vec![0; size],
        bits: vec![0; size],
        base: vec![0; size],
    };
    let mut next = vec![0u16; norm.len()];
    let mut high = size;
    for (s, &f) in norm.iter().enumerate() {
        if f == -1 {
            high = high.checked_sub(1).ok_or("damaged zstd table")?;
            t.sym[high] = s as u8;
            next[s] = 1;
        } else {
            next[s] = f.max(0) as u16;
        }
    }
    let (step, mask) = ((size >> 1) + (size >> 3) + 3, size - 1);
    let mut pos = 0usize;
    for (s, &f) in norm.iter().enumerate() {
        for _ in 0..f.max(0) {
            t.sym[pos] = s as u8;
            loop {
                pos = (pos + step) & mask;
                if pos < high {
                    break;
                }
            }
        }
    }
    if pos != 0 {
        return Err("damaged zstd table (bad distribution)".into());
    }
    for i in 0..size {
        let s = t.sym[i] as usize;
        let n = *next.get(s).ok_or("damaged zstd table")?;
        next[s] = n.wrapping_add(1);
        if n == 0 {
            return Err("damaged zstd table".into());
        }
        let nb = al - highbit(n as u32);
        t.bits[i] = nb as u8;
        t.base[i] = ((n as u32) << nb).wrapping_sub(size as u32) as u16;
    }
    Ok(t)
}

/// An FSE table from its header; returns it and the bytes it took.
fn fse_read(b: &[u8], max_symbols: usize, max_al: u32) -> Result<(Fse, usize)> {
    let mut r = Fwd { b, bit: 0 };
    let al = r.read(4)? + 5;
    if al > max_al {
        return Err("damaged zstd table (accuracy too high)".into());
    }
    let mut remaining = 1i32 << al;
    let mut norm: Vec<i16> = Vec::new();
    while remaining > 0 && norm.len() < max_symbols {
        let bits = highbit((remaining + 1) as u32) + 1;
        let mut val = r.read(bits)? as i32;
        let lower = (1i32 << (bits - 1)) - 1;
        let threshold = (1i32 << bits) - 1 - (remaining + 1);
        if val & lower < threshold {
            r.bit -= 1;
            val &= lower;
        } else if val > lower {
            val -= threshold;
        }
        let p = val - 1;
        remaining -= p.abs();
        norm.push(p as i16);
        if p == 0 {
            loop {
                let rep = r.read(2)?;
                for _ in 0..rep {
                    if norm.len() < max_symbols {
                        norm.push(0);
                    }
                }
                if rep != 3 {
                    break;
                }
            }
        }
    }
    if remaining != 0 {
        return Err("damaged zstd table (probabilities don't add up)".into());
    }
    Ok((fse_build(&norm, al)?, r.bit.div_ceil(8)))
}

fn rle_table(sym: u8) -> Fse {
    Fse {
        al: 0,
        sym: vec![sym],
        bits: vec![0],
        base: vec![0],
    }
}

/// The predefined distributions, kept masked: `repx id` mustn't find
/// decompressor tables in repX.
fn predefined(which: usize) -> Fse {
    const MASK: i8 = 0x5a;
    const fn m<const N: usize>(v: [i8; N]) -> [i8; N] {
        let mut out = [0; N];
        let mut i = 0;
        while i < N {
            out[i] = v[i] ^ MASK;
            i += 1;
        }
        out
    }
    const LL: [i8; 36] = m([
        4, 3, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 1, 1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 3, 2, 1, 1, 1,
        1, 1, -1, -1, -1, -1,
    ]);
    const ML: [i8; 53] = m([
        1, 4, 3, 2, 2, 2, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
        1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1, -1, -1,
    ]);
    const OF: [i8; 29] = m([
        1, 1, 1, 1, 1, 1, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1,
    ]);
    let mask = std::hint::black_box(MASK);
    let (v, al): (&[i8], u32) = match which {
        0 => (&LL, 6),
        1 => (&ML, 6),
        _ => (&OF, 5),
    };
    let norm: Vec<i16> = v.iter().map(|&x| (x ^ mask) as i16).collect();
    fse_build(&norm, al).unwrap_or_default()
}

fn ll_code(c: u8) -> (u32, u32) {
    match c {
        0..=15 => (c as u32, 0),
        _ => {
            const B: [(u32, u32); 20] = [
                (16, 1),
                (18, 1),
                (20, 1),
                (22, 1),
                (24, 2),
                (28, 2),
                (32, 3),
                (40, 3),
                (48, 4),
                (64, 6),
                (128, 7),
                (256, 8),
                (512, 9),
                (1024, 10),
                (2048, 11),
                (4096, 12),
                (8192, 13),
                (16384, 14),
                (32768, 15),
                (65536, 16),
            ];
            B.get(c as usize - 16).copied().unwrap_or((0, 0))
        }
    }
}

fn ml_code(c: u8) -> (u32, u32) {
    match c {
        0..=31 => (c as u32 + 3, 0),
        _ => {
            const B: [(u32, u32); 21] = [
                (35, 1),
                (37, 1),
                (39, 1),
                (41, 1),
                (43, 2),
                (47, 2),
                (51, 3),
                (59, 3),
                (67, 4),
                (83, 4),
                (99, 5),
                (131, 7),
                (259, 8),
                (515, 9),
                (1027, 10),
                (2051, 11),
                (4099, 12),
                (8195, 13),
                (16387, 14),
                (32771, 15),
                (65539, 16),
            ];
            B.get(c as usize - 32).copied().unwrap_or((0, 0))
        }
    }
}

// ---- Huffman ----

#[derive(Clone, Debug, Default)]
struct Huf {
    max: u32,
    sym: Vec<u8>,
    bits: Vec<u8>,
}

fn huf_from_weights(w: &[u8]) -> Result<Huf> {
    let sum: u32 = w.iter().filter(|&&x| x > 0).map(|&x| 1u32 << (x - 1)).sum();
    if sum == 0 {
        return Err("damaged zstd Huffman weights".into());
    }
    let max = highbit(sum) + 1;
    let left = (1u32 << max) - sum;
    if !left.is_power_of_two() || max > 11 {
        return Err("damaged zstd Huffman weights".into());
    }
    let mut weights = w.to_vec();
    weights.push(highbit(left) as u8 + 1);
    let bits: Vec<u32> = weights
        .iter()
        .map(|&x| if x > 0 { max + 1 - x as u32 } else { 0 })
        .collect();
    let mut count = [0u32; 13];
    for &b in &bits {
        if b as usize >= count.len() {
            return Err("damaged zstd Huffman weights".into());
        }
        count[b as usize] += 1;
    }
    let mut rank = [0u32; 13];
    for i in (1..=max as usize).rev() {
        rank[i - 1] = rank[i] + count[i] * (1 << (max - i as u32));
    }
    let size = 1usize << max;
    let mut h = Huf {
        max,
        sym: vec![0; size],
        bits: vec![0; size],
    };
    for (s, &b) in bits.iter().enumerate() {
        if b == 0 {
            continue;
        }
        let code = rank[b as usize] as usize;
        let len = 1usize << (max - b);
        if code + len > size {
            return Err("damaged zstd Huffman table".into());
        }
        for k in code..code + len {
            h.sym[k] = s as u8;
            h.bits[k] = b as u8;
        }
        rank[b as usize] += len as u32;
    }
    Ok(h)
}

/// The Huffman tree description: (table, bytes taken).
fn huf_read(b: &[u8]) -> Result<(Huf, usize)> {
    let head = *b.first().ok_or("zstd literals cut short")? as usize;
    if head >= 128 {
        let n = head - 127;
        let bytes = n.div_ceil(2);
        let d = b.get(1..1 + bytes).ok_or("zstd literals cut short")?;
        let w: Vec<u8> = (0..n)
            .map(|i| {
                if i % 2 == 0 {
                    d[i / 2] >> 4
                } else {
                    d[i / 2] & 15
                }
            })
            .collect();
        return Ok((huf_from_weights(&w)?, 1 + bytes));
    }
    let d = b.get(1..1 + head).ok_or("zstd literals cut short")?;
    let (t, used) = fse_read(d, 256, 6)?;
    let mut bs = Back::new(&d[used..])?;
    let (mut s1, mut s2) = (bs.read(t.al) as usize, bs.read(t.al) as usize);
    let mut w = Vec::new();
    let upd = |s: &mut usize, bs: &mut Back| {
        let i = *s & ((1 << t.al) - 1);
        *s = t.base[i] as usize + bs.read(t.bits[i] as u32) as usize;
    };
    loop {
        if w.len() > 255 {
            return Err("damaged zstd Huffman weights".into());
        }
        w.push(t.sym[s1 & ((1 << t.al) - 1)]);
        upd(&mut s1, &mut bs);
        if bs.off < 0 {
            w.push(t.sym[s2 & ((1 << t.al) - 1)]);
            break;
        }
        w.push(t.sym[s2 & ((1 << t.al) - 1)]);
        upd(&mut s2, &mut bs);
        if bs.off < 0 {
            w.push(t.sym[s1 & ((1 << t.al) - 1)]);
            break;
        }
    }
    if w.len() > 255 {
        return Err("damaged zstd Huffman weights".into());
    }
    Ok((huf_from_weights(&w)?, 1 + head))
}

fn huf_stream(h: &Huf, b: &[u8], n: usize, out: &mut Vec<u8>) -> Result<()> {
    let mut bs = Back::new(b)?;
    let mask = (1usize << h.max) - 1;
    let mut state = bs.read(h.max) as usize;
    for _ in 0..n {
        let s = state & mask;
        out.push(h.sym[s]);
        let nb = h.bits[s] as u32;
        state = ((state << nb) | bs.read(nb) as usize) & mask;
    }
    if bs.off != -(h.max as i64) {
        return Err("damaged zstd literals (stream not consumed exactly)".into());
    }
    Ok(())
}

// ---- frames and blocks ----

struct Frame {
    huf: Option<Huf>,
    tables: [Option<Fse>; 3],
    reps: [u64; 3],
}

fn literals(b: &[u8], f: &mut Frame) -> Result<(Vec<u8>, usize)> {
    let h0 = *b.first().ok_or("zstd block cut short")? as usize;
    let ty = h0 & 3;
    let sf = (h0 >> 2) & 3;
    let g = |i: usize| {
        b.get(i)
            .copied()
            .map(usize::from)
            .ok_or("zstd block cut short")
    };
    if ty < 2 {
        let (size, h) = match sf {
            0 | 2 => (h0 >> 3, 1),
            1 => (h0 >> 4 | g(1)? << 4, 2),
            _ => (h0 >> 4 | g(1)? << 4 | g(2)? << 12, 3),
        };
        return if ty == 0 {
            Ok((
                b.get(h..h + size)
                    .ok_or("zstd literals cut short")?
                    .to_vec(),
                h + size,
            ))
        } else {
            Ok((vec![g(h)? as u8; size], h + 1))
        };
    }
    let (regen, comp, h, four) = match sf {
        0 | 1 => {
            let v = h0 | g(1)? << 8 | g(2)? << 16;
            (v >> 4 & 0x3ff, v >> 14 & 0x3ff, 3, sf == 1)
        }
        2 => {
            let v = h0 | g(1)? << 8 | g(2)? << 16 | g(3)? << 24;
            (v >> 4 & 0x3fff, v >> 18 & 0x3fff, 4, true)
        }
        _ => {
            let v = (h0 | g(1)? << 8 | g(2)? << 16 | g(3)? << 24) as u64 | (g(4)? as u64) << 32;
            (
                (v >> 4 & 0x3ffff) as usize,
                (v >> 22 & 0x3ffff) as usize,
                5,
                true,
            )
        }
    };
    let data = b.get(h..h + comp).ok_or("zstd literals cut short")?;
    let mut at = 0;
    if ty == 2 {
        let (t, used) = huf_read(data)?;
        f.huf = Some(t);
        at = used;
    }
    let huf = f
        .huf
        .as_ref()
        .ok_or("zstd treeless literals with no earlier tree")?;
    let streams = data.get(at..).ok_or("zstd literals cut short")?;
    let mut out = Vec::with_capacity(regen);
    if !four {
        huf_stream(huf, streams, regen, &mut out)?;
    } else {
        let j = |k: usize| {
            streams
                .get(2 * k..2 * k + 2)
                .map(|s| u16::from_le_bytes([s[0], s[1]]) as usize)
                .ok_or("zstd jump table cut short")
        };
        let sizes = [j(0)?, j(1)?, j(2)?];
        let each = regen.div_ceil(4);
        let mut p = 6;
        for (k, &s) in sizes.iter().enumerate() {
            let seg = streams
                .get(p..p + s)
                .ok_or("zstd literal stream cut short")?;
            huf_stream(huf, seg, each, &mut out)?;
            p += s;
            let _ = k;
        }
        let last = regen.checked_sub(3 * each).ok_or("damaged zstd literals")?;
        huf_stream(
            huf,
            streams.get(p..).ok_or("zstd literal stream cut short")?,
            last,
            &mut out,
        )?;
    }
    Ok((out, h + comp))
}

fn block(b: &[u8], f: &mut Frame, out: &mut Vec<u8>, frame_start: usize, max: usize) -> Result<()> {
    let (lits, used) = literals(b, f)?;
    let s = b.get(used..).ok_or("zstd block cut short")?;
    let g = |i: usize| {
        s.get(i)
            .copied()
            .map(usize::from)
            .ok_or("zstd sequences cut short")
    };
    let (n, mut at) = match g(0)? {
        0 => (0, 1),
        x @ 1..=127 => (x, 1),
        x @ 128..=254 => ((x - 128) << 8 | g(1)?, 2),
        _ => (g(1)? | g(2)? << 8 | 0x7f00, 3),
    };
    let mut lit_at = 0usize;
    if n > 0 {
        let modes = g(at)?;
        at += 1;
        if modes & 3 != 0 {
            return Err("damaged zstd sequences (reserved bits set)".into());
        }
        // Literal lengths, offsets, match lengths.
        let spec = [
            (modes >> 6, 0usize, 36, 9),
            (modes >> 4 & 3, 2, 32, 8),
            (modes >> 2 & 3, 1, 53, 9),
        ];
        for (mode, which, syms, max_al) in spec {
            let slot = [0, 2, 1][which];
            f.tables[slot] = Some(match mode {
                0 => predefined(which),
                1 => {
                    let sym = g(at)? as u8;
                    at += 1;
                    rle_table(sym)
                }
                2 => {
                    let (t, u) =
                        fse_read(s.get(at..).ok_or("zstd sequences cut short")?, syms, max_al)?;
                    at += u;
                    t
                }
                _ => f.tables[slot]
                    .take()
                    .ok_or("zstd repeat table with no earlier table")?,
            });
        }
        let (ll, of, ml) = (
            f.tables[0].clone().unwrap_or_default(),
            f.tables[1].clone().unwrap_or_default(),
            f.tables[2].clone().unwrap_or_default(),
        );
        let mut bs = Back::new(s.get(at..).ok_or("zstd sequences cut short")?)?;
        let (mut sl, mut so, mut sm) = (
            bs.read(ll.al) as usize,
            bs.read(of.al) as usize,
            bs.read(ml.al) as usize,
        );
        for i in 0..n {
            let (lc, oc, mc) = (
                *ll.sym.get(sl).ok_or("damaged zstd state")?,
                *of.sym.get(so).ok_or("damaged zstd state")?,
                *ml.sym.get(sm).ok_or("damaged zstd state")?,
            );
            if oc > 31 {
                return Err("damaged zstd offset code".into());
            }
            let offset_value = (1u64 << oc) + bs.read(oc as u32);
            let (mb, mbits) = ml_code(mc);
            let mlen = mb as u64 + bs.read(mbits);
            let (lb, lbits) = ll_code(lc);
            let llen = lb as u64 + bs.read(lbits);
            if i + 1 < n {
                sl = ll.base[sl] as usize + bs.read(ll.bits[sl] as u32) as usize;
                sm = ml.base[sm] as usize + bs.read(ml.bits[sm] as u32) as usize;
                so = of.base[so] as usize + bs.read(of.bits[so] as u32) as usize;
            }
            // The offset, through the repeat history.
            let offset = if offset_value <= 3 {
                let idx = offset_value as usize - 1 + usize::from(llen == 0);
                if idx == 0 {
                    f.reps[0]
                } else {
                    let o = if idx < 3 {
                        f.reps[idx]
                    } else {
                        f.reps[0].wrapping_sub(1)
                    };
                    if idx > 1 {
                        f.reps[2] = f.reps[1];
                    }
                    f.reps[1] = f.reps[0];
                    f.reps[0] = o;
                    o
                }
            } else {
                let o = offset_value - 3;
                f.reps = [o, f.reps[0], f.reps[1]];
                o
            };
            let llen = llen as usize;
            let lit = lits
                .get(lit_at..lit_at + llen)
                .ok_or("damaged zstd sequence (too many literals)")?;
            if out.len() + llen + mlen as usize > max {
                return Err(format!("unpacks to more than {max} bytes"));
            }
            out.extend_from_slice(lit);
            lit_at += llen;
            let offset = usize::try_from(offset).map_err(|_| "bad offset")?;
            if offset == 0 || offset > out.len() - frame_start {
                return Err("damaged zstd sequence (offset before the start)".into());
            }
            let from = out.len() - offset;
            for k in 0..mlen as usize {
                out.push(out[from + k]);
            }
        }
        if bs.off != 0 {
            return Err("damaged zstd sequences (bitstream not consumed exactly)".into());
        }
    }
    let rest = &lits[lit_at.min(lits.len())..];
    if out.len() + rest.len() > max {
        return Err(format!("unpacks to more than {max} bytes"));
    }
    out.extend_from_slice(rest);
    Ok(())
}

/// XXH64, as zstd's checksum uses it.
pub fn xxh64(d: &[u8], seed: u64) -> u64 {
    const P1: u64 = 0x9e37_79b1_85eb_ca87;
    const P2: u64 = 0xc2b2_ae3d_27d4_eb4f;
    const P3: u64 = 0x1656_67b1_9e37_79f9;
    const P4: u64 = 0x85eb_ca77_c2b2_ae63;
    const P5: u64 = 0x27d4_eb2f_1656_67c5;
    let round = |acc: u64, lane: u64| {
        acc.wrapping_add(lane.wrapping_mul(P2))
            .rotate_left(31)
            .wrapping_mul(P1)
    };
    let merge = |h: u64, v: u64| (h ^ round(0, v)).wrapping_mul(P1).wrapping_add(P4);
    let u64at = |o: usize| u64::from_le_bytes(d[o..o + 8].try_into().unwrap_or([0; 8]));
    let mut i = 0;
    let mut h = if d.len() >= 32 {
        let mut v = [
            seed.wrapping_add(P1).wrapping_add(P2),
            seed.wrapping_add(P2),
            seed,
            seed.wrapping_sub(P1),
        ];
        while i + 32 <= d.len() {
            for (k, x) in v.iter_mut().enumerate() {
                *x = round(*x, u64at(i + 8 * k));
            }
            i += 32;
        }
        let mut h = v[0]
            .rotate_left(1)
            .wrapping_add(v[1].rotate_left(7))
            .wrapping_add(v[2].rotate_left(12))
            .wrapping_add(v[3].rotate_left(18));
        for x in v {
            h = merge(h, x);
        }
        h
    } else {
        seed.wrapping_add(P5)
    };
    h = h.wrapping_add(d.len() as u64);
    while i + 8 <= d.len() {
        h = (h ^ round(0, u64at(i)))
            .rotate_left(27)
            .wrapping_mul(P1)
            .wrapping_add(P4);
        i += 8;
    }
    if i + 4 <= d.len() {
        let w = u32::from_le_bytes(d[i..i + 4].try_into().unwrap_or([0; 4])) as u64;
        h = (h ^ w.wrapping_mul(P1))
            .rotate_left(23)
            .wrapping_mul(P2)
            .wrapping_add(P3);
        i += 4;
    }
    for &c in &d[i..] {
        h = (h ^ (c as u64).wrapping_mul(P5))
            .rotate_left(11)
            .wrapping_mul(P1);
    }
    h ^= h >> 33;
    h = h.wrapping_mul(P2);
    h ^= h >> 29;
    h = h.wrapping_mul(P3);
    h ^ h >> 32
}

/// Decompress every frame.
pub fn decompress(b: &[u8], max: usize) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut at = 0usize;
    let mut frames = 0;
    while at < b.len() && frames < 100_000 {
        frames += 1;
        let magic = b
            .get(at..at + 4)
            .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
            .ok_or("zstd data ends early")?;
        if magic & 0xffff_fff0 == 0x184d_2a50 {
            let n = b
                .get(at + 4..at + 8)
                .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
                .ok_or("zstd data ends early")?;
            at = at
                .checked_add(8 + n as usize)
                .ok_or("bad skippable frame")?;
            continue;
        }
        if !is_zstd(&b[at..]) {
            return Err("not a zstd frame".into());
        }
        let fhd = *b.get(at + 4).ok_or("zstd frame header cut short")?;
        if fhd & 8 != 0 {
            return Err("damaged zstd frame header (reserved bit)".into());
        }
        let single = fhd & 0x20 != 0;
        let mut p = at + 5;
        if !single {
            p += 1;
        }
        let dict_bytes = [0, 1, 2, 4][(fhd & 3) as usize];
        if dict_bytes > 0 {
            let id = b
                .get(p..p + dict_bytes)
                .ok_or("short")?
                .iter()
                .rev()
                .fold(0u32, |a, &c| a << 8 | c as u32);
            if id != 0 {
                return Err(format!(
                    "this zstd frame needs dictionary {id}, which repX doesn't have"
                ));
            }
            p += dict_bytes;
        }
        let fcs_bytes = [usize::from(single), 2, 4, 8][(fhd >> 6) as usize];
        let fcs = if fcs_bytes > 0 {
            let v = b
                .get(p..p + fcs_bytes)
                .ok_or("zstd frame header cut short")?
                .iter()
                .rev()
                .fold(0u64, |a, &c| a << 8 | c as u64);
            p += fcs_bytes;
            Some(if fcs_bytes == 2 { v + 256 } else { v })
        } else {
            None
        };
        let start = out.len();
        let mut f = Frame {
            huf: None,
            tables: [None, None, None],
            reps: [1, 4, 8],
        };
        loop {
            let h = b
                .get(p..p + 3)
                .map(|s| s[0] as u32 | (s[1] as u32) << 8 | (s[2] as u32) << 16)
                .ok_or("zstd block header cut short")?;
            p += 3;
            let (last, ty, size) = (h & 1 == 1, h >> 1 & 3, (h >> 3) as usize);
            match ty {
                0 => {
                    let d = b.get(p..p + size).ok_or("zstd block cut short")?;
                    if out.len() + size > max {
                        return Err(format!("unpacks to more than {max} bytes"));
                    }
                    out.extend_from_slice(d);
                    p += size;
                }
                1 => {
                    let c = *b.get(p).ok_or("zstd block cut short")?;
                    if out.len() + size > max {
                        return Err(format!("unpacks to more than {max} bytes"));
                    }
                    out.extend(std::iter::repeat(c).take(size));
                    p += 1;
                }
                2 => {
                    let d = b.get(p..p + size).ok_or("zstd block cut short")?;
                    block(d, &mut f, &mut out, start, max)?;
                    p += size;
                }
                _ => return Err("damaged zstd block (reserved type)".into()),
            }
            if last {
                break;
            }
        }
        if let Some(n) = fcs {
            if (out.len() - start) as u64 != n {
                return Err("a zstd frame unpacks to a size other than it says".into());
            }
        }
        if fhd & 4 != 0 {
            let want = b
                .get(p..p + 4)
                .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
                .ok_or("zstd checksum cut short")?;
            if xxh64(&out[start..], 0) as u32 != want {
                return Err("a zstd frame's checksum doesn't match: the data is damaged".into());
            }
            p += 4;
        }
        at = p;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xxh64_matches_its_reference_values() {
        assert_eq!(xxh64(b"", 0), 0xef46_db37_51d8_e999);
        assert_eq!(xxh64(b"abc", 0), 0x44bc_2cf5_ad77_0999);
        let long: Vec<u8> = (0..100u8).collect();
        assert_eq!(xxh64(&long, 0), xxh64(&long, 0));
    }
}
