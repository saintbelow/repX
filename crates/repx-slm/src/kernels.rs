//! Multiplying by weights stored in four or eight bits.
//!
//! A row is a run of blocks. Each block holds a scale and 32 whole numbers, so
//! the inner loop is whole-number arithmetic. ARM and x86 processors have
//! instructions for just this; the plain version gives the same answer and is
//! what the others are tested against.

/// Numbers that share one scale.
pub const BLOCK: usize = 32;
/// Bytes in a four-bit block: a scale, then two numbers in each byte.
pub const Q4: usize = 4 + BLOCK / 2;
/// Bytes in an eight-bit block.
pub const Q8: usize = 4 + BLOCK;

/// Input numbers rounded to eight bits, with a scale for every block.
#[derive(Default)]
pub struct Rounded {
    pub b: Vec<i8>,
    pub scale: Vec<f32>,
}

/// Round one row of input.
pub fn round(x: &[f32], b: &mut [i8], scale: &mut [f32]) {
    for ((x, b), s) in x
        .chunks_exact(BLOCK)
        .zip(b.chunks_exact_mut(BLOCK))
        .zip(scale)
    {
        let most = x.iter().fold(0f32, |m, v| m.max(v.abs()));
        *s = most / 127.0;
        let k = if most > 0.0 { 127.0 / most } else { 0.0 };
        for (b, v) in b.iter_mut().zip(x) {
            *b = (v * k).round() as i8;
        }
    }
}

fn scale_of(block: &[u8]) -> f32 {
    f32::from_le_bytes([block[0], block[1], block[2], block[3]])
}

fn plain4(row: &[u8], x: &[i8], scale: &[f32]) -> f32 {
    let mut out = 0.0;
    for ((w, x), s) in row.chunks_exact(Q4).zip(x.chunks_exact(BLOCK)).zip(scale) {
        let mut sum = 0i32;
        for (i, b) in w[4..].iter().enumerate() {
            sum += (i32::from(b & 15) - 8) * i32::from(x[i])
                + (i32::from(b >> 4) - 8) * i32::from(x[i + 16]);
        }
        out += sum as f32 * scale_of(w) * s;
    }
    out
}

fn plain8(row: &[u8], x: &[i8], scale: &[f32]) -> f32 {
    let mut out = 0.0;
    for ((w, x), s) in row.chunks_exact(Q8).zip(x.chunks_exact(BLOCK)).zip(scale) {
        let sum: i32 = w[4..]
            .iter()
            .zip(x)
            .map(|(a, b)| i32::from(*a as i8) * i32::from(*b))
            .sum();
        out += sum as f32 * scale_of(w) * s;
    }
    out
}

/// A row of weights by one row of input.
pub fn dot(four: bool, row: &[u8], x: &[i8], scale: &[f32]) -> f32 {
    let n = scale.len();
    assert!(row.len() == n * if four { Q4 } else { Q8 } && x.len() == n * BLOCK);
    #[cfg(target_arch = "aarch64")]
    if std::arch::is_aarch64_feature_detected!("dotprod") {
        // SAFETY: the processor has the instruction, and the sizes were checked.
        return unsafe { arm::dot::<1>(four, row, [x], [scale])[0] };
    }
    #[cfg(target_arch = "x86_64")]
    if std::arch::is_x86_feature_detected!("avx2") && std::arch::is_x86_feature_detected!("fma") {
        // SAFETY: as above.
        return unsafe { x86::dot(four, row, x, scale) };
    }
    if four {
        plain4(row, x, scale)
    } else {
        plain8(row, x, scale)
    }
}

/// A row of weights by four rows of input at once, which reads the weights from
/// memory once instead of four times.
pub fn dot4(four: bool, row: &[u8], x: [&[i8]; 4], scale: [&[f32]; 4]) -> [f32; 4] {
    #[cfg(target_arch = "aarch64")]
    if std::arch::is_aarch64_feature_detected!("dotprod") {
        let n = scale[0].len();
        assert!(row.len() == n * if four { Q4 } else { Q8 });
        assert!(x.iter().all(|x| x.len() == n * BLOCK) && scale.iter().all(|s| s.len() == n));
        // SAFETY: the processor has the instruction, and the sizes were checked.
        return unsafe { arm::dot::<4>(four, row, x, scale) };
    }
    [0, 1, 2, 3].map(|i| dot(four, row, x[i], scale[i]))
}

/// Whether [`dot2`] is worth calling.
pub fn pairs() -> bool {
    #[cfg(target_arch = "aarch64")]
    return std::arch::is_aarch64_feature_detected!("i8mm");
    #[cfg(not(target_arch = "aarch64"))]
    false
}

/// Put two rows of input side by side, eight numbers of each in turn, as
/// [`dot2`] reads them.
pub fn weave(a: &[i8], b: &[i8]) -> Vec<i8> {
    let mut out = Vec::with_capacity(a.len() * 2);
    for (a, b) in a.chunks_exact(8).zip(b.chunks_exact(8)) {
        out.extend_from_slice(a);
        out.extend_from_slice(b);
    }
    out
}

/// Two scales in turn for each block, as [`dot2`] reads them.
pub fn weave_scales(a: &[f32], b: &[f32]) -> Vec<f32> {
    a.iter()
        .zip(b)
        .flat_map(|(a, b)| [*a, *b, *a, *b])
        .collect()
}

/// Two rows of weights opened up, ready to be used with many rows of input.
#[derive(Default)]
pub struct Opened {
    w: Vec<i8>,
    scale: Vec<f32>,
}

impl Opened {
    pub fn set(&mut self, four: bool, rows: [&[u8]; 2]) {
        let size = if four { Q4 } else { Q8 };
        let n = rows[0].len() / size;
        self.w.resize(n * BLOCK * 2, 0);
        self.scale.resize(n * 4, 0.0);
        let blocks = rows[0].chunks_exact(size).zip(rows[1].chunks_exact(size));
        for (((a, b), w), s) in blocks
            .zip(self.w.chunks_exact_mut(BLOCK * 2))
            .zip(self.scale.chunks_exact_mut(4))
        {
            let (x, y) = (scale_of(a), scale_of(b));
            s.copy_from_slice(&[x, x, y, y]);
            // Eight of one row, then eight of the other, in turn.
            for (k, row) in [a, b].into_iter().enumerate() {
                let mut all = [0i8; BLOCK];
                if four {
                    for i in 0..16 {
                        all[i] = (row[4 + i] & 15) as i8 - 8;
                        all[i + 16] = (row[4 + i] >> 4) as i8 - 8;
                    }
                } else {
                    for i in 0..BLOCK {
                        all[i] = row[4 + i] as i8;
                    }
                }
                for g in 0..4 {
                    w[g * 16 + k * 8..][..8].copy_from_slice(&all[g * 8..][..8]);
                }
            }
        }
    }
}

/// Two rows of weights by `K` pairs of rows of input, for processors that
/// multiply small matrices. Each pair and its scales come from [`weave`] and
/// [`weave_scales`]. For each pair it returns both results of the first row of
/// weights, then both of the second.
pub fn dot2<const K: usize>(w: &Opened, x: [&[i8]; K], scale: [&[f32]; K]) -> [[f32; 4]; K] {
    assert!(
        x.iter().all(|x| x.len() == w.w.len()) && scale.iter().all(|s| s.len() == w.scale.len())
    );
    assert!(w.w.len() == w.scale.len() * 16);
    #[cfg(target_arch = "aarch64")]
    if pairs() {
        // SAFETY: the processor has the instruction, and the sizes were checked.
        return unsafe { arm::dot2(&w.w, &w.scale, x, scale) };
    }
    let mut out = [[0f32; 4]; K];
    for (out, (x, s)) in out.iter_mut().zip(x.iter().zip(scale)) {
        for (r, out) in out.iter_mut().enumerate() {
            for (n, (w8, x8)) in w.w.chunks_exact(16).zip(x.chunks_exact(16)).enumerate() {
                let (w8, x8) = (&w8[r / 2 * 8..][..8], &x8[r % 2 * 8..][..8]);
                let sum: i32 = w8
                    .iter()
                    .zip(x8)
                    .map(|(a, b)| i32::from(*a) * i32::from(*b))
                    .sum();
                *out += sum as f32 * w.scale[n / 4 * 4 + r] * s[n / 4 * 4 + r];
            }
        }
    }
    out
}

#[cfg(target_arch = "aarch64")]
mod arm {
    use super::{BLOCK, Q4, Q8};
    use std::arch::aarch64::*;
    use std::arch::asm;

    #[inline(always)]
    unsafe fn sdot(sum: int32x4_t, a: int8x16_t, b: int8x16_t) -> int32x4_t {
        let mut s = sum;
        asm!("sdot {s:v}.4s, {a:v}.16b, {b:v}.16b", s = inout(vreg) s, a = in(vreg) a, b = in(vreg) b, options(pure, nomem, nostack, preserves_flags));
        s
    }

    /// Four products of eight numbers each: two rows by two columns.
    #[inline(always)]
    unsafe fn smmla(sum: int32x4_t, a: int8x16_t, b: int8x16_t) -> int32x4_t {
        let mut s = sum;
        asm!("smmla {s:v}.4s, {a:v}.16b, {b:v}.16b", s = inout(vreg) s, a = in(vreg) a, b = in(vreg) b, options(pure, nomem, nostack, preserves_flags));
        s
    }

    #[target_feature(enable = "neon,i8mm")]
    pub unsafe fn dot2<const K: usize>(
        w: &[i8],
        ws: &[f32],
        x: [&[i8]; K],
        xs: [&[f32]; K],
    ) -> [[f32; 4]; K] {
        let mut out = [vdupq_n_f32(0.0); K];
        for i in 0..ws.len() / 4 {
            let p = w.as_ptr().add(i * BLOCK * 2);
            let w = [
                vld1q_s8(p),
                vld1q_s8(p.add(16)),
                vld1q_s8(p.add(32)),
                vld1q_s8(p.add(48)),
            ];
            let s = vld1q_f32(ws.as_ptr().add(i * 4));
            for k in 0..K {
                let p = x[k].as_ptr().add(i * BLOCK * 2);
                let mut sum = smmla(vdupq_n_s32(0), w[0], vld1q_s8(p));
                sum = smmla(sum, w[1], vld1q_s8(p.add(16)));
                sum = smmla(sum, w[2], vld1q_s8(p.add(32)));
                sum = smmla(sum, w[3], vld1q_s8(p.add(48)));
                let s = vmulq_f32(s, vld1q_f32(xs[k].as_ptr().add(i * 4)));
                out[k] = vfmaq_f32(out[k], vcvtq_f32_s32(sum), s);
            }
        }
        out.map(|v| {
            let mut r = [0f32; 4];
            vst1q_f32(r.as_mut_ptr(), v);
            r
        })
    }

    #[target_feature(enable = "neon,dotprod")]
    pub unsafe fn dot<const N: usize>(
        four: bool,
        row: &[u8],
        x: [&[i8]; N],
        scale: [&[f32]; N],
    ) -> [f32; N] {
        let mut out = [vdupq_n_f32(0.0); N];
        let size = if four { Q4 } else { Q8 };
        for i in 0..scale[0].len() {
            let w = row.as_ptr().add(i * size);
            let s = w.cast::<f32>().read_unaligned();
            let (lo, hi) = if four {
                let b = vld1q_u8(w.add(4));
                let eight = vdupq_n_s8(8);
                (
                    vsubq_s8(vreinterpretq_s8_u8(vandq_u8(b, vdupq_n_u8(15))), eight),
                    vsubq_s8(vreinterpretq_s8_u8(vshrq_n_u8::<4>(b)), eight),
                )
            } else {
                (vld1q_s8(w.add(4).cast()), vld1q_s8(w.add(20).cast()))
            };
            for k in 0..N {
                let p = x[k].as_ptr().add(i * BLOCK);
                let sum = sdot(
                    sdot(vdupq_n_s32(0), lo, vld1q_s8(p)),
                    hi,
                    vld1q_s8(p.add(16)),
                );
                out[k] = vfmaq_n_f32(out[k], vcvtq_f32_s32(sum), s * *scale[k].get_unchecked(i));
            }
        }
        out.map(|v| vaddvq_f32(v))
    }
}

#[cfg(target_arch = "x86_64")]
mod x86 {
    use super::{BLOCK, Q4, Q8};
    use std::arch::x86_64::*;

    #[target_feature(enable = "avx2,fma")]
    pub unsafe fn dot(four: bool, row: &[u8], x: &[i8], scale: &[f32]) -> f32 {
        let mut out = _mm256_setzero_ps();
        let ones = _mm256_set1_epi16(1);
        let size = if four { Q4 } else { Q8 };
        for (i, sx) in scale.iter().enumerate() {
            let w = row.as_ptr().add(i * size);
            let s = w.cast::<f32>().read_unaligned() * sx;
            let a = if four {
                let b = _mm_loadu_si128(w.add(4).cast());
                let low = _mm_set1_epi8(15);
                let both = _mm256_set_m128i(
                    _mm_and_si128(_mm_srli_epi16::<4>(b), low),
                    _mm_and_si128(b, low),
                );
                _mm256_sub_epi8(both, _mm256_set1_epi8(8))
            } else {
                _mm256_loadu_si256(w.add(4).cast())
            };
            let x = _mm256_loadu_si256(x.as_ptr().add(i * BLOCK).cast());
            // The instruction wants one side without a sign, so move it over.
            let sums = _mm256_maddubs_epi16(_mm256_sign_epi8(a, a), _mm256_sign_epi8(x, a));
            let sums = _mm256_cvtepi32_ps(_mm256_madd_epi16(sums, ones));
            out = _mm256_fmadd_ps(sums, _mm256_set1_ps(s), out);
        }
        let v = _mm_add_ps(_mm256_castps256_ps128(out), _mm256_extractf128_ps::<1>(out));
        let v = _mm_hadd_ps(v, v);
        _mm_cvtss_f32(_mm_hadd_ps(v, v))
    }
}

/// Undo the rounding of a row.
pub fn expand(four: bool, row: &[u8], out: &mut [f32]) {
    let size = if four { Q4 } else { Q8 };
    for (w, out) in row.chunks_exact(size).zip(out.chunks_exact_mut(BLOCK)) {
        let s = scale_of(w);
        for (i, o) in out.iter_mut().enumerate() {
            *o = s * if four {
                let b = w[4 + i % 16];
                f32::from((if i < 16 { b & 15 } else { b >> 4 }) as i8 - 8)
            } else {
                f32::from(w[4 + i] as i8)
            };
        }
    }
}

/// Store a row in four or eight bits, as `tools/slm/brain.py` does.
pub fn pack(four: bool, row: &[f32]) -> Vec<u8> {
    let mut out = Vec::new();
    for x in row.chunks_exact(BLOCK) {
        // The largest number sits at the end of the range, whatever its sign.
        let most = x
            .iter()
            .fold(0f32, |m, v| if v.abs() > m.abs() { *v } else { m });
        let s = if four {
            most / -8.0
        } else {
            most.abs() / 127.0
        };
        out.extend(s.to_le_bytes());
        let k = if s == 0.0 { 0.0 } else { 1.0 / s };
        if four {
            let n = |v: f32| ((v * k).round() + 8.0).clamp(0.0, 15.0) as u8;
            out.extend((0..16).map(|i| n(x[i]) | n(x[i + 16]) << 4));
        } else {
            out.extend(x.iter().map(|v| (v * k).round() as i8 as u8));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fast_and_plain_agree_and_are_close_to_exact() {
        let mut seed = 5u32;
        let mut next = || {
            seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            (seed >> 8) as f32 / (1 << 24) as f32 * 2.0 - 1.0
        };
        for n in [32, 64, 96, 2560] {
            let w: Vec<f32> = (0..n).map(|_| next()).collect();
            let xs: Vec<Vec<f32>> = (0..4).map(|_| (0..n).map(|_| next()).collect()).collect();
            let r: Vec<(Vec<i8>, Vec<f32>)> = xs
                .iter()
                .map(|x| {
                    let (mut b, mut s) = (vec![0; n], vec![0.0; n / BLOCK]);
                    round(x, &mut b, &mut s);
                    (b, s)
                })
                .collect();
            for four in [true, false] {
                let row = pack(four, &w);
                let all = dot4(
                    four,
                    &row,
                    [0, 1, 2, 3].map(|i| &r[i].0[..]),
                    [0, 1, 2, 3].map(|i| &r[i].1[..]),
                );
                for i in 0..4 {
                    let (b, s) = &r[i];
                    let plain = if four {
                        plain4(&row, b, s)
                    } else {
                        plain8(&row, b, s)
                    };
                    assert!(
                        (all[i] - plain).abs() < 1e-3 * (1.0 + plain.abs()),
                        "{n} {four}: {} {plain}",
                        all[i]
                    );
                    assert!((dot(four, &row, b, s) - plain).abs() < 1e-3 * (1.0 + plain.abs()));
                    let exact: f32 = w.iter().zip(&xs[i]).map(|(a, b)| a * b).sum();
                    let far = if four { 0.09 } else { 0.012 };
                    assert!(
                        (plain - exact).abs() < far * (n as f32).sqrt(),
                        "{n} {four}: {plain} {exact}"
                    );
                }
                let other = pack(four, &xs[3]);
                let mut open = Opened::default();
                open.set(four, [&row, &other]);
                let (x, xs) = (weave(&r[0].0, &r[1].0), weave_scales(&r[0].1, &r[1].1));
                let [two, again] = dot2(&open, [&x, &x], [&xs, &xs]);
                assert_eq!(two, again);
                for (got, (w, i)) in
                    two.iter()
                        .zip([(&row, 0), (&row, 1), (&other, 0), (&other, 1)])
                {
                    let one = dot(four, w, &r[i].0, &r[i].1);
                    assert!(
                        (got - one).abs() < 1e-3 * (1.0 + one.abs()),
                        "{n} {four} {i}: {got} {one}"
                    );
                }
                let mut back = vec![0.0; n];
                expand(four, &row, &mut back);
                assert!(back.iter().zip(&w).all(|(a, b)| (a - b).abs() < 0.13));
            }
        }
        // The most negative weights and inputs together don't overflow.
        let row = pack(false, &[-1.0; 32]);
        assert!((dot(false, &row, &[-127; 32], &[1.0 / 127.0]) - 32.0).abs() < 0.01);
    }
}
