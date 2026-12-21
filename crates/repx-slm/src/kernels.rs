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
