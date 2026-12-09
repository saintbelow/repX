//! Quantized tensor formats and the dot-product kernels the whole model runs on.
//!
//! Weights stay quantized in memory (that is what lets a 30B-parameter model
//! fit in 18 GB). For a matrix-vector product the activation vector is
//! quantized once to 8 bits (`Q8_0` blocks of 32, or `Q8_K` blocks of 256
//! with per-16 sums), and each weight row is dotted against it with integer
//! arithmetic — the same scheme llama.cpp uses on CPUs, so results track it
//! closely. Layouts follow ggml's block definitions exactly.

use std::sync::OnceLock;

#[allow(non_camel_case_types)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum GgmlType {
    F32,
    F16,
    BF16,
    Q4_0,
    Q4_1,
    Q5_0,
    Q5_1,
    Q8_0,
    Q4_K,
    Q5_K,
    Q6_K,
}

impl GgmlType {
    pub fn from_u32(t: u32) -> Option<GgmlType> {
        Some(match t {
            0 => GgmlType::F32,
            1 => GgmlType::F16,
            2 => GgmlType::Q4_0,
            3 => GgmlType::Q4_1,
            6 => GgmlType::Q5_0,
            7 => GgmlType::Q5_1,
            8 => GgmlType::Q8_0,
            12 => GgmlType::Q4_K,
            13 => GgmlType::Q5_K,
            14 => GgmlType::Q6_K,
            30 => GgmlType::BF16,
            _ => return None,
        })
    }

    pub fn id(self) -> u32 {
        match self {
            GgmlType::F32 => 0,
            GgmlType::F16 => 1,
            GgmlType::Q4_0 => 2,
            GgmlType::Q4_1 => 3,
            GgmlType::Q5_0 => 6,
            GgmlType::Q5_1 => 7,
            GgmlType::Q8_0 => 8,
            GgmlType::Q4_K => 12,
            GgmlType::Q5_K => 13,
            GgmlType::Q6_K => 14,
            GgmlType::BF16 => 30,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            GgmlType::F32 => "F32",
            GgmlType::F16 => "F16",
            GgmlType::BF16 => "BF16",
            GgmlType::Q4_0 => "Q4_0",
            GgmlType::Q4_1 => "Q4_1",
            GgmlType::Q5_0 => "Q5_0",
            GgmlType::Q5_1 => "Q5_1",
            GgmlType::Q8_0 => "Q8_0",
            GgmlType::Q4_K => "Q4_K",
            GgmlType::Q5_K => "Q5_K",
            GgmlType::Q6_K => "Q6_K",
        }
    }

    /// Elements per block.
    pub fn block_size(self) -> usize {
        match self {
            GgmlType::F32 | GgmlType::F16 | GgmlType::BF16 => 1,
            GgmlType::Q4_0 | GgmlType::Q4_1 | GgmlType::Q5_0 | GgmlType::Q5_1 | GgmlType::Q8_0 => {
                32
            }
            GgmlType::Q4_K | GgmlType::Q5_K | GgmlType::Q6_K => 256,
        }
    }

    /// Bytes per block.
    pub fn type_size(self) -> usize {
        match self {
            GgmlType::F32 => 4,
            GgmlType::F16 | GgmlType::BF16 => 2,
            GgmlType::Q4_0 => 18,
            GgmlType::Q4_1 => 20,
            GgmlType::Q5_0 => 22,
            GgmlType::Q5_1 => 24,
            GgmlType::Q8_0 => 34,
            GgmlType::Q4_K => 144,
            GgmlType::Q5_K => 176,
            GgmlType::Q6_K => 210,
        }
    }

    pub fn row_bytes(self, n: usize) -> usize {
        n / self.block_size() * self.type_size()
    }

    /// Bits per weight, for display.
    pub fn bits(self) -> f64 {
        self.type_size() as f64 * 8.0 / self.block_size() as f64
    }

    fn act(self) -> ActKind {
        match self {
            GgmlType::F32 | GgmlType::F16 | GgmlType::BF16 => ActKind::F32,
            GgmlType::Q4_0 | GgmlType::Q4_1 | GgmlType::Q5_0 | GgmlType::Q5_1 | GgmlType::Q8_0 => {
                ActKind::Q8_0
            }
            GgmlType::Q4_K | GgmlType::Q5_K | GgmlType::Q6_K => ActKind::Q8_K,
        }
    }
}

#[allow(non_camel_case_types)]
#[derive(Clone, Copy, PartialEq, Eq)]
enum ActKind {
    F32,
    Q8_0,
    Q8_K,
}

// ---------------------------------------------------------------------------
// Half precision
// ---------------------------------------------------------------------------

fn f16_table() -> &'static [f32] {
    static T: OnceLock<Vec<f32>> = OnceLock::new();
    T.get_or_init(|| (0..=u16::MAX).map(f16_to_f32_slow).collect())
}

fn f16_to_f32_slow(h: u16) -> f32 {
    let sign = ((h >> 15) as u32) << 31;
    let exp = ((h >> 10) & 0x1f) as u32;
    let man = (h & 0x3ff) as u32;
    let bits = match exp {
        0 if man == 0 => sign,
        0 => {
            // Subnormal: shift the mantissa up until it is normalized.
            let mut e: u32 = 127 - 15 + 1;
            let mut m = man;
            while m & 0x400 == 0 {
                m <<= 1;
                e -= 1;
            }
            sign | (e << 23) | ((m & 0x3ff) << 13)
        }
        31 => sign | 0x7f80_0000 | (man << 13),
        _ => sign | ((exp + 127 - 15) << 23) | (man << 13),
    };
    f32::from_bits(bits)
}

#[inline]
pub fn f16_to_f32(h: u16) -> f32 {
    f16_table()[h as usize]
}

/// f32 → f16 bits, round to nearest even (IEEE).
pub fn f32_to_f16(x: f32) -> u16 {
    let b = x.to_bits();
    let sign = ((b >> 16) & 0x8000) as u16;
    let exp = ((b >> 23) & 0xff) as i32;
    let man = b & 0x7f_ffff;
    if exp == 0xff {
        return sign | 0x7c00 | if man != 0 { 0x200 } else { 0 };
    }
    let e = exp - 127 + 15;
    if e >= 0x1f {
        return sign | 0x7c00;
    }
    if e <= 0 {
        if e < -10 {
            return sign;
        }
        let m = man | 0x80_0000;
        let shift = (14 - e) as u32;
        let half = 1u32 << (shift - 1);
        let rest = m & ((1 << shift) - 1);
        let mut r = m >> shift;
        if rest > half || (rest == half && r & 1 == 1) {
            r += 1;
        }
        return sign | r as u16;
    }
    let mut r = ((e as u32) << 10) | (man >> 13);
    let rest = man & 0x1fff;
    if rest > 0x1000 || (rest == 0x1000 && r & 1 == 1) {
        r += 1;
    }
    sign | r as u16
}

#[inline]
fn h(b: &[u8], at: usize) -> f32 {
    f16_to_f32(u16::from_le_bytes([b[at], b[at + 1]]))
}

// ---------------------------------------------------------------------------
// Unpacking (one definition per format, shared by dequant and dot)
// ---------------------------------------------------------------------------

#[inline]
fn scale_min_k4(j: usize, q: &[u8]) -> (u8, u8) {
    if j < 4 {
        (q[j] & 63, q[j + 4] & 63)
    } else {
        (
            (q[j + 4] & 0xf) | ((q[j - 4] >> 6) << 4),
            (q[j + 4] >> 4) | ((q[j] >> 6) << 4),
        )
    }
}

/// Q4_K / Q5_K block → 256 small ints and 8 (scale, min) pairs per 32.
#[inline]
fn unpack_k45(b: &[u8], five: bool, out: &mut [u8; 256]) -> ([u8; 8], [u8; 8]) {
    let scales = &b[4..16];
    let (qh, qs) = if five {
        (&b[16..48], &b[48..176])
    } else {
        (&b[0..0], &b[16..144])
    };
    for j in 0..4 {
        let q = &qs[32 * j..32 * j + 32];
        let (lo, hi) = out[64 * j..64 * j + 64].split_at_mut(32);
        for l in 0..32 {
            lo[l] = q[l] & 0xf;
            hi[l] = q[l] >> 4;
        }
        if five {
            for l in 0..32 {
                lo[l] |= ((qh[l] >> (2 * j)) & 1) << 4;
                hi[l] |= ((qh[l] >> (2 * j + 1)) & 1) << 4;
            }
        }
    }
    let mut sc = [0u8; 8];
    let mut mn = [0u8; 8];
    for j in 0..8 {
        (sc[j], mn[j]) = scale_min_k4(j, scales);
    }
    (sc, mn)
}

/// Q6_K block → 256 signed ints in -32..31.
#[inline]
fn unpack_q6k(b: &[u8], out: &mut [i8; 256]) {
    let (ql, qh) = (&b[0..128], &b[128..192]);
    for n in 0..2 {
        let ql = &ql[64 * n..];
        let qh = &qh[32 * n..];
        let y = &mut out[128 * n..128 * n + 128];
        for l in 0..32 {
            y[l] = ((ql[l] & 0xf) | ((qh[l] & 3) << 4)) as i8 - 32;
            y[l + 32] = ((ql[l + 32] & 0xf) | (((qh[l] >> 2) & 3) << 4)) as i8 - 32;
            y[l + 64] = ((ql[l] >> 4) | (((qh[l] >> 4) & 3) << 4)) as i8 - 32;
            y[l + 96] = ((ql[l + 32] >> 4) | (((qh[l] >> 6) & 3) << 4)) as i8 - 32;
        }
    }
}

/// 32-element legacy blocks → ints (signed for _0, unsigned for _1).
#[inline]
fn unpack_32(ty: GgmlType, b: &[u8], out: &mut [i8; 32]) {
    match ty {
        GgmlType::Q8_0 => {
            for (o, &x) in out.iter_mut().zip(&b[2..34]) {
                *o = x as i8;
            }
        }
        GgmlType::Q4_0 | GgmlType::Q4_1 => {
            let qs = &b[if ty == GgmlType::Q4_0 { 2 } else { 4 }..];
            let off = if ty == GgmlType::Q4_0 { 8 } else { 0 };
            for j in 0..16 {
                out[j] = (qs[j] & 0xf) as i8 - off;
                out[j + 16] = (qs[j] >> 4) as i8 - off;
            }
        }
        GgmlType::Q5_0 | GgmlType::Q5_1 => {
            let base = if ty == GgmlType::Q5_0 { 2 } else { 4 };
            let qh = u32::from_le_bytes([b[base], b[base + 1], b[base + 2], b[base + 3]]);
            let qs = &b[base + 4..];
            let off = if ty == GgmlType::Q5_0 { 16 } else { 0 };
            for j in 0..16 {
                let h0 = (((qh >> j) << 4) & 0x10) as u8;
                let h1 = ((qh >> (j + 12)) & 0x10) as u8;
                out[j] = ((qs[j] & 0xf) | h0) as i8 - off;
                out[j + 16] = ((qs[j] >> 4) | h1) as i8 - off;
            }
        }
        _ => unreachable!("not a 32-block type"),
    }
}

// ---------------------------------------------------------------------------
// Dequantization
// ---------------------------------------------------------------------------

/// Decode one row (a whole number of blocks) to f32.
pub fn dequant_row(ty: GgmlType, b: &[u8], out: &mut [f32]) {
    match ty {
        GgmlType::F32 => {
            for (o, c) in out.iter_mut().zip(b.chunks_exact(4)) {
                *o = f32::from_le_bytes([c[0], c[1], c[2], c[3]]);
            }
        }
        GgmlType::F16 => {
            for (o, c) in out.iter_mut().zip(b.chunks_exact(2)) {
                *o = f16_to_f32(u16::from_le_bytes([c[0], c[1]]));
            }
        }
        GgmlType::BF16 => {
            for (o, c) in out.iter_mut().zip(b.chunks_exact(2)) {
                *o = f32::from_bits((u16::from_le_bytes([c[0], c[1]]) as u32) << 16);
            }
        }
        GgmlType::Q4_0 | GgmlType::Q5_0 | GgmlType::Q8_0 | GgmlType::Q4_1 | GgmlType::Q5_1 => {
            let ts = ty.type_size();
            let mut q = [0i8; 32];
            for (blk, o) in b.chunks_exact(ts).zip(out.chunks_exact_mut(32)) {
                unpack_32(ty, blk, &mut q);
                let d = h(blk, 0);
                let m = if matches!(ty, GgmlType::Q4_1 | GgmlType::Q5_1) {
                    h(blk, 2)
                } else {
                    0.0
                };
                for (o, &v) in o.iter_mut().zip(&q) {
                    *o = d * v as f32 + m;
                }
            }
        }
        GgmlType::Q4_K | GgmlType::Q5_K => {
            let mut q = [0u8; 256];
            for (blk, o) in b
                .chunks_exact(ty.type_size())
                .zip(out.chunks_exact_mut(256))
            {
                let (sc, mn) = unpack_k45(blk, ty == GgmlType::Q5_K, &mut q);
                let (d, dmin) = (h(blk, 0), h(blk, 2));
                for j in 0..8 {
                    let (a, m) = (d * sc[j] as f32, dmin * mn[j] as f32);
                    for l in 0..32 {
                        o[32 * j + l] = a * q[32 * j + l] as f32 - m;
                    }
                }
            }
        }
        GgmlType::Q6_K => {
            let mut q = [0i8; 256];
            for (blk, o) in b.chunks_exact(210).zip(out.chunks_exact_mut(256)) {
                unpack_q6k(blk, &mut q);
                let d = h(blk, 208);
                for g in 0..16 {
                    let s = d * blk[192 + g] as i8 as f32;
                    for l in 0..16 {
                        o[16 * g + l] = s * q[16 * g + l] as f32;
                    }
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Activations
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
pub struct Q8Block32 {
    pub d: f32,
    /// d × Σqs, for the `_1` formats' offset term.
    pub s: f32,
    pub qs: [i8; 32],
}

#[derive(Clone, Copy)]
pub struct Q8BlockK {
    pub d: f32,
    pub qs: [i8; 256],
    pub bsums: [i16; 16],
}

/// An activation vector plus its 8-bit quantizations, built on demand so a
/// vector multiplied by several matrices is quantized once.
#[derive(Default)]
pub struct Act {
    pub f: Vec<f32>,
    q80: Vec<Q8Block32>,
    q8k: Vec<Q8BlockK>,
    /// Q8_0 scales, contiguous (for vectorized unpacked dots).
    pub(crate) d32: Vec<f32>,
    /// Q8_K: d × (sum of each 32 quants), for the Q4_K/Q5_K min term.
    pub(crate) bs32: Vec<f32>,
    fresh80: bool,
    fresh8k: bool,
}

impl Act {
    pub fn new(n: usize) -> Act {
        Act {
            f: vec![0.0; n],
            ..Act::default()
        }
    }

    /// Replace the values (invalidates the quantizations).
    pub fn set(&mut self, x: &[f32]) {
        self.f.clear();
        self.f.extend_from_slice(x);
        self.touch();
    }

    /// Call after writing `f` directly.
    pub fn touch(&mut self) {
        self.fresh80 = false;
        self.fresh8k = false;
    }

    /// Make sure the quantization `ty` needs exists.
    pub fn prepare(&mut self, ty: GgmlType) {
        match ty.act() {
            ActKind::F32 => {}
            ActKind::Q8_0 if !self.fresh80 => {
                quantize_q8_0(&self.f, &mut self.q80);
                self.d32.clear();
                self.d32.extend(self.q80.iter().map(|b| b.d));
                self.fresh80 = true;
            }
            ActKind::Q8_K if !self.fresh8k => {
                quantize_q8_k(&self.f, &mut self.q8k);
                self.bs32.clear();
                for b in &self.q8k {
                    for g in 0..8 {
                        self.bs32
                            .push(b.d * (b.bsums[2 * g] as i32 + b.bsums[2 * g + 1] as i32) as f32);
                    }
                }
                self.fresh8k = true;
            }
            _ => {}
        }
    }
}

pub fn quantize_q8_0(x: &[f32], out: &mut Vec<Q8Block32>) {
    out.clear();
    for c in x.chunks_exact(32) {
        let amax = c.iter().fold(0f32, |a, v| a.max(v.abs()));
        let d = amax / 127.0;
        let id = if d != 0.0 { 1.0 / d } else { 0.0 };
        let mut qs = [0i8; 32];
        let mut sum = 0i32;
        for (q, v) in qs.iter_mut().zip(c) {
            *q = (v * id).round_ties_even() as i8;
            sum += *q as i32;
        }
        // Scales are stored as f16 in ggml; round the same way.
        let d = f16_to_f32(f32_to_f16(d));
        out.push(Q8Block32 {
            d,
            s: f16_to_f32(f32_to_f16(d * sum as f32)),
            qs,
        });
    }
}

pub fn quantize_q8_k(x: &[f32], out: &mut Vec<Q8BlockK>) {
    out.clear();
    for c in x.chunks_exact(256) {
        let mut amax = 0f32;
        let mut max = 0f32;
        for &v in c {
            if v.abs() > amax {
                amax = v.abs();
                max = v;
            }
        }
        let mut b = Q8BlockK {
            d: 0.0,
            qs: [0; 256],
            bsums: [0; 16],
        };
        if amax != 0.0 {
            let iscale = -127.0 / max;
            for (q, v) in b.qs.iter_mut().zip(c) {
                *q = ((iscale * v).round_ties_even() as i32).min(127) as i8;
            }
            for (g, s) in b.bsums.iter_mut().enumerate() {
                *s = b.qs[16 * g..16 * g + 16].iter().map(|&q| q as i16).sum();
            }
            b.d = 1.0 / iscale;
        }
        out.push(b);
    }
}

// ---------------------------------------------------------------------------
// Dot products
// ---------------------------------------------------------------------------

#[inline]
fn idot<const N: usize>(a: &[i8], b: &[i8]) -> i32 {
    let (a, b) = (&a[..N], &b[..N]);
    let mut s = 0i32;
    for i in 0..N {
        s += a[i] as i32 * b[i] as i32;
    }
    s
}

#[inline]
fn udot<const N: usize>(a: &[u8], b: &[i8]) -> i32 {
    let (a, b) = (&a[..N], &b[..N]);
    let mut s = 0i32;
    for i in 0..N {
        s += a[i] as i32 * b[i] as i32;
    }
    s
}

#[inline]
pub fn fdot(a: &[f32], b: &[f32]) -> f32 {
    // Eight lanes so the compiler keeps independent accumulators (SIMD).
    let mut acc = [0f32; 8];
    let (ca, cb) = (a.chunks_exact(8), b.chunks_exact(8));
    let (ra, rb) = (ca.remainder(), cb.remainder());
    for (x, y) in ca.zip(cb) {
        for i in 0..8 {
            acc[i] += x[i] * y[i];
        }
    }
    let mut s: f32 = acc.iter().sum();
    for (x, y) in ra.iter().zip(rb) {
        s += x * y;
    }
    s
}

static PRECISE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Precise mode: dequantize weights and multiply in f32 with unquantized
/// activations (slow; a reference for checking the integer kernels and for
/// comparing against GPU engines, which don't quantize activations).
pub fn set_precise(on: bool) {
    PRECISE.store(on, std::sync::atomic::Ordering::Relaxed);
}

/// Dot one weight row with a prepared activation.
pub fn dot_row(ty: GgmlType, row: &[u8], x: &Act) -> f32 {
    if PRECISE.load(std::sync::atomic::Ordering::Relaxed) {
        let bs = ty.block_size().max(32);
        let per = bs / ty.block_size() * ty.type_size();
        let mut w = [0f32; 256];
        let mut sum = 0f32;
        for (i, blk) in row.chunks(per).enumerate() {
            let n = blk.len() / ty.type_size() * ty.block_size();
            dequant_row(ty, blk, &mut w[..n]);
            sum += fdot(&w[..n], &x.f[i * bs..i * bs + n]);
        }
        return sum;
    }
    #[cfg(target_arch = "aarch64")]
    {
        if let Some(v) = crate::neon::dot_row(ty, row, x) {
            return v;
        }
    }
    #[cfg(all(target_arch = "wasm32", target_feature = "simd128"))]
    {
        if let Some(v) = crate::wsimd::dot_row(ty, row, x) {
            return v;
        }
    }
    dot_row_portable(ty, row, x)
}

/// A weight row decoded once into small ints plus per-group float scales,
/// so batched prompt processing pays for unpacking once per row instead of
/// once per (row, token).
#[derive(Default)]
pub struct Unpacked {
    pub q: Vec<i8>,
    /// Per group (16 or 32 weights): the group's scale × the block scale.
    pub scale: Vec<f32>,
    /// Q4_K/Q5_K: per 32, the offset subtracted (dmin × m).
    pub min: Vec<f32>,
    pub group: usize,
    /// Activation kind: Q8_K (true) or Q8_0.
    pub k: bool,
}

pub fn can_unpack(ty: GgmlType) -> bool {
    matches!(
        ty,
        GgmlType::Q4_K | GgmlType::Q5_K | GgmlType::Q6_K | GgmlType::Q8_0 | GgmlType::Q4_0
    )
}

pub fn unpack_row(ty: GgmlType, row: &[u8], u: &mut Unpacked) {
    let ts = ty.type_size();
    let n = row.len() / ts * ty.block_size();
    u.q.resize(n, 0);
    u.scale.clear();
    u.min.clear();
    match ty {
        GgmlType::Q4_K | GgmlType::Q5_K => {
            u.group = 32;
            u.k = true;
            let mut q = [0u8; 256];
            for (bi, blk) in row.chunks_exact(ts).enumerate() {
                let (sc, mn) = unpack_k45(blk, ty == GgmlType::Q5_K, &mut q);
                for (o, &v) in u.q[bi * 256..bi * 256 + 256].iter_mut().zip(&q) {
                    *o = v as i8;
                }
                let (d, dmin) = (h(blk, 0), h(blk, 2));
                for j in 0..8 {
                    u.scale.push(d * sc[j] as f32);
                    u.min.push(dmin * mn[j] as f32);
                }
            }
        }
        GgmlType::Q6_K => {
            u.group = 16;
            u.k = true;
            let mut q = [0i8; 256];
            for (bi, blk) in row.chunks_exact(ts).enumerate() {
                unpack_q6k(blk, &mut q);
                u.q[bi * 256..bi * 256 + 256].copy_from_slice(&q);
                let d = h(blk, 208);
                for g in 0..16 {
                    u.scale.push(d * blk[192 + g] as i8 as f32);
                }
            }
        }
        GgmlType::Q8_0 | GgmlType::Q4_0 => {
            u.group = 32;
            u.k = false;
            let mut q = [0i8; 32];
            for (bi, blk) in row.chunks_exact(ts).enumerate() {
                unpack_32(ty, blk, &mut q);
                u.q[bi * 32..bi * 32 + 32].copy_from_slice(&q);
                u.scale.push(h(blk, 0));
            }
        }
        _ => unreachable!("can_unpack() was false"),
    }
}

/// Dot an unpacked row with a prepared activation.
pub fn dot_unpacked(u: &Unpacked, x: &Act) -> f32 {
    #[cfg(target_arch = "aarch64")]
    {
        crate::neon::dot_unpacked(u, x)
    }
    #[cfg(all(target_arch = "wasm32", target_feature = "simd128"))]
    {
        crate::wsimd::dot_unpacked(u, x)
    }
    #[cfg(not(any(
        target_arch = "aarch64",
        all(target_arch = "wasm32", target_feature = "simd128")
    )))]
    {
        dot_unpacked_portable(u, x)
    }
}

pub fn dot_unpacked_portable(u: &Unpacked, x: &Act) -> f32 {
    if !u.k {
        return q80(x)
            .iter()
            .enumerate()
            .map(|(g, a)| u.scale[g] * a.d * idot::<32>(&u.q[32 * g..], &a.qs) as f32)
            .sum();
    }
    let per = 256 / u.group;
    let mut s = 0f32;
    for (bi, a) in q8k(x).iter().enumerate() {
        let mut sb = 0f32;
        for g in 0..per {
            let o = bi * 256 + g * u.group;
            let isum = if u.group == 16 {
                idot::<16>(&u.q[o..], &a.qs[g * 16..])
            } else {
                idot::<32>(&u.q[o..], &a.qs[g * 32..])
            };
            sb += u.scale[bi * per + g] * isum as f32;
        }
        s += a.d * sb;
    }
    if !u.min.is_empty() {
        s -= fdot(&u.min, &x.bs32);
    }
    s
}

pub(crate) fn q80(x: &Act) -> &[Q8Block32] {
    debug_assert!(x.fresh80);
    &x.q80
}

pub(crate) fn q8k(x: &Act) -> &[Q8BlockK] {
    debug_assert!(x.fresh8k);
    &x.q8k
}

pub fn dot_row_portable(ty: GgmlType, row: &[u8], x: &Act) -> f32 {
    match ty {
        GgmlType::F32 => {
            let mut s = 0f32;
            let mut buf = [0f32; 64];
            for (i, c) in row.chunks(256).enumerate() {
                let n = c.len() / 4;
                dequant_row(ty, c, &mut buf[..n.min(64)]);
                // chunks of 256 bytes = 64 floats
                s += fdot(&buf[..n], &x.f[64 * i..64 * i + n]);
            }
            s
        }
        GgmlType::F16 | GgmlType::BF16 => {
            let mut s = 0f32;
            let mut buf = [0f32; 64];
            for (i, c) in row.chunks(128).enumerate() {
                let n = c.len() / 2;
                dequant_row(ty, c, &mut buf[..n]);
                s += fdot(&buf[..n], &x.f[64 * i..64 * i + n]);
            }
            s
        }
        GgmlType::Q8_0 | GgmlType::Q4_0 | GgmlType::Q5_0 | GgmlType::Q4_1 | GgmlType::Q5_1 => {
            let ts = ty.type_size();
            let one = matches!(ty, GgmlType::Q4_1 | GgmlType::Q5_1);
            let mut q = [0i8; 32];
            let mut s = 0f32;
            for (blk, a) in row.chunks_exact(ts).zip(q80(x)) {
                unpack_32(ty, blk, &mut q);
                let sumi = idot::<32>(&q, &a.qs);
                s += h(blk, 0) * a.d * sumi as f32;
                if one {
                    s += h(blk, 2) * a.s;
                }
            }
            s
        }
        GgmlType::Q4_K | GgmlType::Q5_K => {
            let mut q = [0u8; 256];
            let mut s = 0f32;
            for (blk, a) in row.chunks_exact(ty.type_size()).zip(q8k(x)) {
                let (sc, mn) = unpack_k45(blk, ty == GgmlType::Q5_K, &mut q);
                let mins: i32 = mn
                    .iter()
                    .zip(a.bsums.chunks_exact(2))
                    .map(|(&m, b)| m as i32 * (b[0] as i32 + b[1] as i32))
                    .sum();
                let mut sumi = 0i32;
                for j in 0..8 {
                    sumi += sc[j] as i32 * udot::<32>(&q[32 * j..], &a.qs[32 * j..]);
                }
                s += h(blk, 0) * a.d * sumi as f32 - h(blk, 2) * a.d * mins as f32;
            }
            s
        }
        GgmlType::Q6_K => {
            let mut q = [0i8; 256];
            let mut s = 0f32;
            for (blk, a) in row.chunks_exact(210).zip(q8k(x)) {
                unpack_q6k(blk, &mut q);
                let mut sumi = 0i32;
                for g in 0..16 {
                    sumi += blk[192 + g] as i8 as i32 * idot::<16>(&q[16 * g..], &a.qs[16 * g..]);
                }
                s += h(blk, 208) * a.d * sumi as f32;
            }
            s
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Deterministic pseudo-random bytes/floats for kernel tests.
    pub struct Rng(pub u64);
    impl Rng {
        pub fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
        pub fn f(&mut self) -> f32 {
            (self.next() >> 40) as f32 / (1u64 << 24) as f32 * 2.0 - 1.0
        }
    }

    /// A random, valid row of `ty` with `n` elements (scales kept sane).
    pub fn random_row(ty: GgmlType, n: usize, rng: &mut Rng) -> Vec<u8> {
        let mut b: Vec<u8> = (0..ty.row_bytes(n)).map(|_| rng.next() as u8).collect();
        let ts = ty.type_size();
        let small = |rng: &mut Rng| f32_to_f16(rng.f() * 0.05).to_le_bytes();
        match ty {
            GgmlType::F32 => {
                for c in b.chunks_exact_mut(4) {
                    c.copy_from_slice(&rng.f().to_le_bytes());
                }
            }
            GgmlType::F16 => {
                for c in b.chunks_exact_mut(2) {
                    c.copy_from_slice(&f32_to_f16(rng.f()).to_le_bytes());
                }
            }
            GgmlType::BF16 => {
                for c in b.chunks_exact_mut(2) {
                    c.copy_from_slice(&((rng.f().to_bits() >> 16) as u16).to_le_bytes());
                }
            }
            GgmlType::Q4_0 | GgmlType::Q5_0 | GgmlType::Q8_0 => {
                for c in b.chunks_exact_mut(ts) {
                    c[0..2].copy_from_slice(&small(rng));
                }
            }
            GgmlType::Q4_1 | GgmlType::Q5_1 => {
                for c in b.chunks_exact_mut(ts) {
                    c[0..2].copy_from_slice(&small(rng));
                    c[2..4].copy_from_slice(&small(rng));
                }
            }
            GgmlType::Q4_K | GgmlType::Q5_K => {
                for c in b.chunks_exact_mut(ts) {
                    c[0..2].copy_from_slice(&small(rng));
                    c[2..4].copy_from_slice(&small(rng));
                }
            }
            GgmlType::Q6_K => {
                for c in b.chunks_exact_mut(ts) {
                    c[208..210].copy_from_slice(&small(rng));
                }
            }
        }
        b
    }

    pub const ALL: [GgmlType; 11] = [
        GgmlType::F32,
        GgmlType::F16,
        GgmlType::BF16,
        GgmlType::Q4_0,
        GgmlType::Q4_1,
        GgmlType::Q5_0,
        GgmlType::Q5_1,
        GgmlType::Q8_0,
        GgmlType::Q4_K,
        GgmlType::Q5_K,
        GgmlType::Q6_K,
    ];

    #[test]
    fn f16_roundtrip_and_specials() {
        for h in 0..=u16::MAX {
            let f = f16_to_f32(h);
            if f.is_nan() {
                assert!(f32_to_f16(f) & 0x7c00 == 0x7c00);
                continue;
            }
            assert_eq!(f32_to_f16(f), h, "h=0x{h:04x} f={f}");
        }
        assert_eq!(f16_to_f32(0x3c00), 1.0);
        assert_eq!(f16_to_f32(0xc000), -2.0);
        assert_eq!(f16_to_f32(0x0001), 5.960_464_5e-8);
        assert_eq!(f32_to_f16(65520.0), 0x7c00); // rounds to inf
        assert_eq!(f32_to_f16(1.0 + 1.0 / 2048.0), 0x3c00); // tie → even
    }

    /// Known blocks decoded by hand from ggml's definitions.
    #[test]
    fn dequant_known_blocks() {
        // Q8_0: d = 0.5, q = 0..32 → q/2.
        let mut b = f32_to_f16(0.5).to_le_bytes().to_vec();
        b.extend((0..32).map(|i| (i as i8 - 16) as u8));
        let mut o = [0f32; 32];
        dequant_row(GgmlType::Q8_0, &b, &mut o);
        assert_eq!(o[0], -8.0);
        assert_eq!(o[31], 7.5);
        // Q4_0: d = 1, byte j = (hi=j%16, lo=15-j) → x[j]=7-j, x[j+16]=j-8.
        let mut b = f32_to_f16(1.0).to_le_bytes().to_vec();
        b.extend((0..16u8).map(|j| ((j % 16) << 4) | (15 - j)));
        dequant_row(GgmlType::Q4_0, &b, &mut o);
        assert_eq!(o[0], 7.0);
        assert_eq!(o[15], -8.0);
        assert_eq!(o[16], -8.0);
        assert_eq!(o[31], 7.0);
        // Q4_K: d=1, dmin=0.5, scales: sub-block 0 scale 2 min 3; all q=5.
        let mut b = vec![0u8; 144];
        b[0..2].copy_from_slice(&f32_to_f16(1.0).to_le_bytes());
        b[2..4].copy_from_slice(&f32_to_f16(0.5).to_le_bytes());
        b[4] = 2; // scale j=0
        b[8] = 3; // min j=0
        for x in &mut b[16..144] {
            *x = 0x55;
        }
        let mut o = [0f32; 256];
        dequant_row(GgmlType::Q4_K, &b, &mut o);
        assert_eq!(o[0], 2.0 * 5.0 - 0.5 * 3.0);
        assert_eq!(o[32], 0.0); // sub-block 1: scale 0, min 0
                                // Q6_K: d=1, scale[0]=2, ql=0x21 (lo 1, hi 2), qh=0 → (1-32)*2.
        let mut b = vec![0u8; 210];
        b[..128].fill(0x21);
        b[192] = 2;
        b[208..210].copy_from_slice(&f32_to_f16(1.0).to_le_bytes());
        dequant_row(GgmlType::Q6_K, &b, &mut o);
        assert_eq!(o[0], -62.0);
        assert_eq!(o[16], 0.0); // scale[1] = 0
    }

    /// Integer dot == dequantized weights · dequantized activation, for
    /// every format, on random data (and the NEON path, where present).
    #[test]
    fn dot_matches_dequantized_reference() {
        let mut rng = Rng(0x9e3779b97f4a7c15);
        for ty in ALL {
            for n in [256usize, 512, 1024] {
                let row = random_row(ty, n, &mut rng);
                let xs: Vec<f32> = (0..n).map(|_| rng.f()).collect();
                let mut x = Act::new(n);
                x.set(&xs);
                x.prepare(ty);
                // Reference: dequantize both sides the way the kernel sees them.
                let mut w = vec![0f32; n];
                dequant_row(ty, &row, &mut w);
                let xq: Vec<f32> = match ty.act() {
                    ActKind::F32 => xs.clone(),
                    ActKind::Q8_0 => q80(&x)
                        .iter()
                        .flat_map(|b| b.qs.iter().map(move |&q| b.d * q as f32))
                        .collect(),
                    ActKind::Q8_K => q8k(&x)
                        .iter()
                        .flat_map(|b| b.qs.iter().map(move |&q| b.d * q as f32))
                        .collect(),
                };
                let want: f64 = w.iter().zip(&xq).map(|(a, b)| *a as f64 * *b as f64).sum();
                let tol = 1e-3 * (1.0 + want.abs());
                let got = dot_row_portable(ty, &row, &x) as f64;
                assert!(
                    (got - want).abs() < tol,
                    "{} n={n}: {got} vs {want}",
                    ty.name()
                );
                let fast = dot_row(ty, &row, &x) as f64;
                assert!(
                    (fast - want).abs() < tol,
                    "{} fast n={n}: {fast} vs {want}",
                    ty.name()
                );
                if can_unpack(ty) {
                    let mut u = Unpacked::default();
                    unpack_row(ty, &row, &mut u);
                    let a = dot_unpacked_portable(&u, &x) as f64;
                    let b = dot_unpacked(&u, &x) as f64;
                    assert!(
                        (a - want).abs() < tol,
                        "{} unpacked: {a} vs {want}",
                        ty.name()
                    );
                    assert!(
                        (b - want).abs() < tol,
                        "{} unpacked fast: {b} vs {want}",
                        ty.name()
                    );
                }
                // And quantizing x costs little: close to the exact product.
                let exact: f64 = w.iter().zip(&xs).map(|(a, b)| *a as f64 * *b as f64).sum();
                let scale: f64 = w.iter().map(|a| a.abs() as f64).sum::<f64>() / 64.0 + 1e-3;
                assert!(
                    (got - exact).abs() < scale,
                    "{}: {got} vs exact {exact}",
                    ty.name()
                );
            }
        }
    }
}
