//! LZFSE and LZVN, Apple's compressors: what `compression_tool`, IM4P
//! payloads, kernelcaches and `bvx2` streams use. Blocks are stored
//! (`bvx-`), LZVN (`bvxn`), or LZFSE (`bvx2`): literals and
//! literal/match/distance triples, each coded with finite-state entropy
//! tables whose frequencies the block header carries.
//!
//! Ghidra 12.0.3's ghidra.file.formats.lzfse (LzfseFileSystem,
//! LzfseFileSystemFactory; Apache-2.0, see third_party/ghidra/NOTICE) hands
//! LZFSE to an external `lzfse` program. This decoder is repX's own,
//! written from the format's description; its output is capped.

pub type Result<T> = std::result::Result<T, String>;

const END: u32 = 0x2478_7662; // "bvx$"
const RAW: u32 = 0x2d78_7662; // "bvx-"
const V1: u32 = 0x3178_7662; // "bvx1"
const V2: u32 = 0x3278_7662; // "bvx2"
const LZVN: u32 = 0x6e78_7662; // "bvxn"

pub fn is_lzfse(b: &[u8]) -> bool {
    matches!(le32(b, 0), Some(RAW | V1 | V2 | LZVN))
}

fn le32(b: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        b.get(o..o.checked_add(4)?)?.try_into().ok()?,
    ))
}

fn le64(b: &[u8], o: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        b.get(o..o.checked_add(8)?)?.try_into().ok()?,
    ))
}

const L_EXTRA: [u8; 20] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 3, 5, 8];
const L_BASE: [u32; 20] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 20, 28, 60,
];
const M_EXTRA: [u8; 20] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3, 5, 8, 11];
const M_BASE: [u32; 20] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 24, 56, 312,
];
const D_EXTRA: [u8; 64] = [
    0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 6, 6, 6, 6, 7, 7, 7, 7,
    8, 8, 8, 8, 9, 9, 9, 9, 10, 10, 10, 10, 11, 11, 11, 11, 12, 12, 12, 12, 13, 13, 13, 13, 14, 14,
    14, 14, 15, 15, 15, 15,
];
const D_BASE: [u32; 64] = [
    0, 1, 2, 3, 4, 6, 8, 10, 12, 16, 20, 24, 28, 36, 44, 52, 60, 76, 92, 108, 124, 156, 188, 220,
    252, 316, 380, 444, 508, 636, 764, 892, 1020, 1276, 1532, 1788, 2044, 2556, 3068, 3580, 4092,
    5116, 6140, 7164, 8188, 10236, 12284, 14332, 16380, 20476, 24572, 28668, 32764, 40956, 49148,
    57340, 65532, 81916, 98300, 114684, 131068, 163836, 196604, 229372,
];

/// Bits read backwards from the end of a segment, as LZFSE writes them.
struct BackBits<'a> {
    b: &'a [u8],
    at: usize,
    accum: u64,
    n: u32,
}

impl<'a> BackBits<'a> {
    fn new(b: &'a [u8], extra: i32) -> Result<BackBits<'a>> {
        let bad = || "an LZFSE bit stream is damaged".to_string();
        let mut s = BackBits {
            b,
            at: b.len(),
            accum: 0,
            n: 0,
        };
        let take = if extra != 0 { 8 } else { 7 };
        s.at = s.at.checked_sub(take).ok_or_else(bad)?;
        let mut w = [0u8; 8];
        w[..take].copy_from_slice(&b[s.at..s.at + take]);
        s.accum = u64::from_le_bytes(w);
        let n = if extra != 0 { 64 + extra } else { 56 };
        if !(56..64).contains(&n) || s.accum >> n != 0 {
            return Err(bad());
        }
        s.n = n as u32;
        Ok(s)
    }

    /// Top up to at least 56 bits, a whole byte at a time.
    fn flush(&mut self) -> Result<()> {
        let bits = (63 - self.n) & !7;
        let bytes = (bits / 8) as usize;
        self.at = self
            .at
            .checked_sub(bytes)
            .ok_or("an LZFSE bit stream runs out")?;
        let mut w = [0u8; 8];
        w[..bytes].copy_from_slice(&self.b[self.at..self.at + bytes]);
        let incoming = u64::from_le_bytes(w);
        if bits > 0 {
            self.accum = self.accum << bits | (incoming & ((1u64 << bits) - 1));
        }
        self.n += bits;
        Ok(())
    }

    fn pull(&mut self, k: u32) -> Result<u64> {
        if k > self.n {
            return Err("an LZFSE bit stream runs out".into());
        }
        self.n -= k;
        let v = self.accum >> self.n;
        self.accum &= if self.n == 64 {
            u64::MAX
        } else {
            (1u64 << self.n) - 1
        };
        Ok(v)
    }
}

#[derive(Clone, Copy, Default)]
struct Entry {
    k: u32,
    delta: i32,
    symbol: u16,
    vbits: u32,
    vbase: u32,
}

/// The decoding table for `states` states and the symbols' frequencies.
fn table(states: usize, freq: &[u16], vbits: &[u8], vbase: &[u32]) -> Result<Vec<Entry>> {
    let mut t = Vec::with_capacity(states);
    let n_clz = (states as u32).leading_zeros();
    let mut sum = 0usize;
    for (i, &f) in freq.iter().enumerate() {
        let f = u32::from(f);
        if f == 0 {
            continue;
        }
        sum += f as usize;
        if sum > states {
            return Err("LZFSE frequencies add up to more than the table".into());
        }
        let k = f.leading_zeros() - n_clz;
        let j0 = ((2 * states as u32) >> k) - f;
        for j in 0..f {
            let (kk, delta) = if j < j0 {
                (k, (((f + j) << k) as i32) - states as i32)
            } else {
                (k - 1, ((j - j0) << (k - 1)) as i32)
            };
            t.push(Entry {
                k: kk,
                delta,
                symbol: i as u16,
                vbits: vbits.get(i).map_or(0, |&v| u32::from(v)),
                vbase: vbase.get(i).copied().unwrap_or(0),
            });
        }
    }
    t.resize(states, Entry::default());
    Ok(t)
}

fn literal(state: &mut usize, t: &[Entry], s: &mut BackBits) -> Result<u8> {
    let e = t[*state];
    let next = e.delta as i64 + s.pull(e.k)? as i64;
    *state = usize::try_from(next)
        .ok()
        .filter(|&n| n < t.len())
        .ok_or("LZFSE state out of range")?;
    Ok(e.symbol as u8)
}

fn value(state: &mut usize, t: &[Entry], s: &mut BackBits) -> Result<u32> {
    let e = t[*state];
    let bits = s.pull(e.k + e.vbits)?;
    let next = e.delta as i64 + (bits >> e.vbits) as i64;
    *state = usize::try_from(next)
        .ok()
        .filter(|&n| n < t.len())
        .ok_or("LZFSE state out of range")?;
    Ok(e.vbase + (bits & ((1u64 << e.vbits) - 1)) as u32)
}

/// One frequency of a v2 header's packed tables, and how many bits it took.
fn freq_value(bits: u32) -> (u16, u32) {
    const NBITS: [u8; 32] = [
        2, 3, 2, 5, 2, 3, 2, 8, 2, 3, 2, 5, 2, 3, 2, 14, 2, 3, 2, 5, 2, 3, 2, 8, 2, 3, 2, 5, 2, 3,
        2, 14,
    ];
    const VALUE: [u8; 32] = [
        0, 2, 1, 4, 0, 3, 1, 0, 0, 2, 1, 5, 0, 3, 1, 0, 0, 2, 1, 6, 0, 3, 1, 0, 0, 2, 1, 7, 0, 3,
        1, 0,
    ];
    let b = (bits & 31) as usize;
    let n = u32::from(NBITS[b]);
    match n {
        8 => (8 + (bits >> 4 & 0xf) as u16, n),
        14 => (24 + (bits >> 4 & 0x3ff) as u16, n),
        _ => (u16::from(VALUE[b]), n),
    }
}

fn field(v: u64, at: u32, n: u32) -> u64 {
    v >> at & ((1u64 << n) - 1)
}

/// An LZFSE (v2) block at `at`; returns where it ends.
fn block_v2(b: &[u8], at: usize, out: &mut Vec<u8>, max: usize) -> Result<usize> {
    let cut = || "LZFSE block header cut short".to_string();
    let raw = le32(b, at + 4).ok_or_else(cut)? as usize;
    let (v0, v1, v2) = (
        le64(b, at + 8).ok_or_else(cut)?,
        le64(b, at + 16).ok_or_else(cut)?,
        le64(b, at + 24).ok_or_else(cut)?,
    );
    let n_literals = field(v0, 0, 20) as usize;
    let lit_bytes = field(v0, 20, 20) as usize;
    let n_matches = field(v0, 40, 20) as usize;
    let lit_bits = field(v0, 60, 3) as i32 - 7;
    let lit_state = [
        field(v1, 0, 10),
        field(v1, 10, 10),
        field(v1, 20, 10),
        field(v1, 30, 10),
    ];
    let lmd_bytes = field(v1, 40, 20) as usize;
    let lmd_bits = field(v1, 60, 3) as i32 - 7;
    let head = field(v2, 0, 32) as usize;
    let (l0, m0, d0) = (field(v2, 32, 10), field(v2, 42, 10), field(v2, 52, 10));
    if out.len().saturating_add(raw) > max {
        return Err(format!("unpacks to more than {max} bytes"));
    }
    // The frequency tables, packed in variable-length codes.
    let mut freq = [0u16; 20 + 20 + 64 + 256];
    let fb = b
        .get(at + 32..at.checked_add(head).ok_or_else(cut)?)
        .ok_or_else(cut)?;
    let (mut acc, mut nacc, mut p) = (0u32, 0u32, 0usize);
    for f in freq.iter_mut() {
        while p < fb.len() && nacc + 8 <= 32 {
            acc |= u32::from(fb[p]) << nacc;
            nacc += 8;
            p += 1;
        }
        let (v, n) = freq_value(acc);
        if n > nacc {
            return Err("LZFSE frequency tables are cut short".into());
        }
        *f = v;
        acc = if n == 32 { 0 } else { acc >> n };
        nacc -= n;
    }
    let (lf, rest) = freq.split_at(20);
    let (mf, rest) = rest.split_at(20);
    let (df, litf) = rest.split_at(64);
    let lt = table(64, lf, &L_EXTRA, &L_BASE)?;
    let mt = table(64, mf, &M_EXTRA, &M_BASE)?;
    let dt = table(256, df, &D_EXTRA, &D_BASE)?;
    let litt = table(1024, litf, &[], &[])?;
    // Each bit stream is read backwards from its segment's end; the last
    // refill may reach before the segment, as the reference decoder's does
    // (it bounds reads by the start of the input only).
    let payload = at + head;
    let lits_src = b
        .get(..payload + lit_bytes)
        .ok_or("LZFSE literals cut short")?;
    let lmd_src = b
        .get(..payload + lit_bytes + lmd_bytes)
        .ok_or("LZFSE matches cut short")?;
    if n_literals > 4 * raw + 16 || n_matches > raw + 16 {
        return Err("LZFSE block counts are impossible".into());
    }
    // Literals, four interleaved states.
    let mut lits = Vec::with_capacity(n_literals + 4);
    let mut st = lit_state.map(|s| s as usize);
    if st.iter().any(|&s| s >= 1024) {
        return Err("LZFSE literal state out of range".into());
    }
    let mut bits = BackBits::new(lits_src, lit_bits)?;
    while lits.len() < n_literals {
        bits.flush()?;
        for s in st.iter_mut() {
            lits.push(literal(s, &litt, &mut bits)?);
        }
    }
    // Literal, match and distance triples.
    let (mut l, mut m, mut d) = (l0 as usize, m0 as usize, d0 as usize);
    if l >= 64 || m >= 64 || d >= 256 {
        return Err("LZFSE state out of range".into());
    }
    let mut bits = BackBits::new(lmd_src, lmd_bits)?;
    let start = out.len();
    let mut li = 0usize;
    let mut dist = 0usize;
    for _ in 0..n_matches {
        bits.flush()?;
        let nl = value(&mut l, &lt, &mut bits)? as usize;
        let nm = value(&mut m, &mt, &mut bits)? as usize;
        let nd = value(&mut d, &dt, &mut bits)? as usize;
        if nd != 0 {
            dist = nd;
        }
        let lit = lits
            .get(li..li + nl)
            .ok_or("LZFSE uses more literals than it has")?;
        if out.len() - start + nl + nm > raw {
            return Err("an LZFSE block unpacks past its size".into());
        }
        out.extend_from_slice(lit);
        li += nl;
        if nm > 0 {
            let from = out
                .len()
                .checked_sub(dist)
                .filter(|_| dist > 0)
                .ok_or("LZFSE match refers before the start")?;
            for k in 0..nm {
                out.push(out[from + k]);
            }
        }
    }
    if out.len() - start != raw {
        return Err("an LZFSE block unpacks to the wrong size".into());
    }
    Ok(payload + lit_bytes + lmd_bytes)
}

/// An LZVN block's payload, appended to `out`.
pub fn lzvn(src: &[u8], raw: usize, out: &mut Vec<u8>) -> Result<()> {
    let start = out.len();
    let mut at = 0usize;
    let mut dist = 0usize;
    let byte = |i: usize| {
        src.get(i)
            .copied()
            .map(usize::from)
            .ok_or("LZVN data cut short")
    };
    loop {
        let op = byte(at)?;
        let (l, m, d, len) = match op {
            0x06 => {
                return if out.len() - start == raw {
                    Ok(())
                } else {
                    Err("an LZVN block unpacks to the wrong size".into())
                }
            }
            0x0e | 0x16 => (0, 0, None, 1),
            0x70..=0x7f | 0xd0..=0xdf => {
                return Err(format!("LZVN opcode 0x{op:02x} is undefined"))
            }
            0x1e | 0x26 | 0x2e | 0x36 | 0x3e => {
                return Err(format!("LZVN opcode 0x{op:02x} is undefined"))
            }
            0xa0..=0xbf => {
                let (b1, b2) = (byte(at + 1)?, byte(at + 2)?);
                (
                    op >> 3 & 3,
                    ((op & 7) << 2 | b1 & 3) + 3,
                    Some(b2 << 6 | b1 >> 2),
                    3,
                )
            }
            0xe0 => (byte(at + 1)? + 16, 0, None, 2),
            0xe1..=0xef => (op & 15, 0, None, 1),
            0xf0 => (0, byte(at + 1)? + 16, Some(dist), 2),
            0xf1..=0xff => (0, op & 15, Some(dist), 1),
            _ if op & 7 == 7 => (
                op >> 6,
                (op >> 3 & 7) + 3,
                Some(byte(at + 1)? | byte(at + 2)? << 8),
                3,
            ),
            _ if op & 7 == 6 => (op >> 6, (op >> 3 & 7) + 3, Some(dist), 1),
            _ => (
                op >> 6,
                (op >> 3 & 7) + 3,
                Some((op & 7) << 8 | byte(at + 1)?),
                2,
            ),
        };
        at += len;
        let lit = src.get(at..at + l).ok_or("LZVN literals cut short")?;
        at += l;
        if out.len() - start + l + if d.is_some() { m } else { 0 } > raw {
            return Err("an LZVN block unpacks past its size".into());
        }
        out.extend_from_slice(lit);
        if let Some(d) = d {
            if m > 0 {
                let from = out
                    .len()
                    .checked_sub(d)
                    .filter(|_| d > 0)
                    .ok_or("LZVN match refers before the start")?;
                for k in 0..m {
                    out.push(out[from + k]);
                }
            }
            dist = d;
        }
    }
}

/// A whole stream: its blocks until `bvx$`.
pub fn decompress(b: &[u8], max: usize) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut at = 0usize;
    for _ in 0..1 << 20 {
        let magic = le32(b, at).ok_or("LZFSE stream ends without its end mark")?;
        match magic {
            END => return Ok(out),
            RAW => {
                let n = le32(b, at + 4).ok_or("block cut short")? as usize;
                if out.len().saturating_add(n) > max {
                    return Err(format!("unpacks to more than {max} bytes"));
                }
                out.extend_from_slice(b.get(at + 8..at + 8 + n).ok_or("stored block cut short")?);
                at += 8 + n;
            }
            V2 => at = block_v2(b, at, &mut out, max)?,
            LZVN => {
                let raw = le32(b, at + 4).ok_or("block cut short")? as usize;
                let n = le32(b, at + 8).ok_or("block cut short")? as usize;
                if out.len().saturating_add(raw) > max {
                    return Err(format!("unpacks to more than {max} bytes"));
                }
                let src = b.get(at + 12..at + 12 + n).ok_or("LZVN block cut short")?;
                lzvn(src, raw, &mut out)?;
                at += 12 + n;
            }
            V1 => return Err("LZFSE v1 blocks aren't read; Apple's tools write v2".into()),
            m => return Err(format!("unknown LZFSE block 0x{m:08x}")),
        }
    }
    Err("too many LZFSE blocks".into())
}
