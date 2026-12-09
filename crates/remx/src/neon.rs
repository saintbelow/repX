//! AArch64 NEON versions of the hottest dot products.
//!
//! Two flavors of every kernel: baseline NEON (every AArch64 CPU), and one
//! using the `sdot` instruction (ARMv8.2 dot product — Apple M-series,
//! Graviton 2+, Cortex-A76+), which does 16 int8 multiply-adds in one
//! instruction. `sdot` is emitted with inline assembly because its Rust
//! intrinsic isn't stable at our minimum Rust version; the CPU is checked
//! once at run time. Every kernel is checked against the portable code by
//! `quant::tests`.

use crate::quant::{f16_to_f32, q80, q8k, Act, GgmlType, Unpacked};
use core::arch::aarch64::*;
use std::sync::OnceLock;

fn dotprod() -> bool {
    static DP: OnceLock<bool> = OnceLock::new();
    *DP.get_or_init(|| {
        std::env::var_os("REMX_NO_DOTPROD").is_none()
            && std::arch::is_aarch64_feature_detected!("dotprod")
    })
}

/// `None` for formats without a NEON kernel (the portable one runs).
#[inline]
pub fn dot_row(ty: GgmlType, row: &[u8], x: &Act) -> Option<f32> {
    // SAFETY: NEON is mandatory on aarch64 and `sdot` is only used after the
    // CPU reported it; every load is in bounds because rows are whole blocks
    // (checked when the GGUF was parsed) and activations hold one block per
    // weight block.
    unsafe {
        Some(if dotprod() {
            match ty {
                GgmlType::Q4_K => dp::q4k(row, x, false),
                GgmlType::Q5_K => dp::q4k(row, x, true),
                GgmlType::Q6_K => dp::q6k(row, x),
                GgmlType::Q8_0 => dp::q8_0(row, x),
                GgmlType::Q4_0 => dp::q4_0(row, x),
                _ => return None,
            }
        } else {
            match ty {
                GgmlType::Q4_K => q4k::<false>(row, x, false),
                GgmlType::Q5_K => q4k::<false>(row, x, true),
                GgmlType::Q6_K => q6k::<false>(row, x),
                GgmlType::Q8_0 => q8_0::<false>(row, x),
                GgmlType::Q4_0 => q4_0::<false>(row, x),
                _ => return None,
            }
        })
    }
}

/// Dot a pre-unpacked weight row (see [`Unpacked`]) with an activation.
#[inline]
pub fn dot_unpacked(u: &Unpacked, x: &Act) -> f32 {
    // SAFETY: as above; `u` holds whole groups matching `x`'s blocks.
    unsafe {
        if dotprod() {
            dp::unpacked(u, x)
        } else {
            unpacked::<false>(u, x)
        }
    }
}

/// The `sdot` instantiations, compiled with the feature enabled.
mod dp {
    use super::*;

    #[target_feature(enable = "dotprod")]
    pub unsafe fn q4k(row: &[u8], x: &Act, five: bool) -> f32 {
        super::q4k::<true>(row, x, five)
    }
    #[target_feature(enable = "dotprod")]
    pub unsafe fn q6k(row: &[u8], x: &Act) -> f32 {
        super::q6k::<true>(row, x)
    }
    #[target_feature(enable = "dotprod")]
    pub unsafe fn q8_0(row: &[u8], x: &Act) -> f32 {
        super::q8_0::<true>(row, x)
    }
    #[target_feature(enable = "dotprod")]
    pub unsafe fn q4_0(row: &[u8], x: &Act) -> f32 {
        super::q4_0::<true>(row, x)
    }
    #[target_feature(enable = "dotprod")]
    pub unsafe fn unpacked(u: &Unpacked, x: &Act) -> f32 {
        super::unpacked::<true>(u, x)
    }
}

#[inline(always)]
unsafe fn h(b: &[u8], at: usize) -> f32 {
    f16_to_f32(u16::from_le_bytes([b[at], b[at + 1]]))
}

/// acc += a·b in groups of four bytes per lane (`sdot`), or the baseline
/// widen-multiply-pairwise-add sequence. Lane layouts differ; lane *sums*
/// are identical, and only sums are used.
#[inline(always)]
unsafe fn mac<const DP: bool>(acc: int32x4_t, a: int8x16_t, b: int8x16_t) -> int32x4_t {
    if DP {
        let mut r = acc;
        core::arch::asm!(
            "sdot {r:v}.4s, {a:v}.16b, {b:v}.16b",
            r = inout(vreg) r,
            a = in(vreg) a,
            b = in(vreg) b,
            options(pure, nomem, nostack, preserves_flags)
        );
        r
    } else {
        let lo = vmull_s8(vget_low_s8(a), vget_low_s8(b));
        let hi = vmull_high_s8(a, b);
        vpadalq_s16(vpadalq_s16(acc, lo), hi)
    }
}

#[inline(always)]
unsafe fn dot32<const DP: bool>(a0: int8x16_t, a1: int8x16_t, b: *const i8) -> i32 {
    let acc = mac::<DP>(vdupq_n_s32(0), a0, vld1q_s8(b));
    vaddvq_s32(mac::<DP>(acc, a1, vld1q_s8(b.add(16))))
}

#[inline(always)]
unsafe fn q8_0<const DP: bool>(row: &[u8], x: &Act) -> f32 {
    let mut s = 0f32;
    for (blk, a) in row.chunks_exact(34).zip(q80(x)) {
        let p = blk.as_ptr().add(2) as *const i8;
        let sumi = dot32::<DP>(vld1q_s8(p), vld1q_s8(p.add(16)), a.qs.as_ptr());
        s += h(blk, 0) * a.d * sumi as f32;
    }
    s
}

#[inline(always)]
unsafe fn q4_0<const DP: bool>(row: &[u8], x: &Act) -> f32 {
    let m4 = vdupq_n_u8(0x0f);
    let eight = vdupq_n_s8(8);
    let mut s = 0f32;
    for (blk, a) in row.chunks_exact(18).zip(q80(x)) {
        let v = vld1q_u8(blk.as_ptr().add(2));
        let lo = vsubq_s8(vreinterpretq_s8_u8(vandq_u8(v, m4)), eight);
        let hi = vsubq_s8(vreinterpretq_s8_u8(vshrq_n_u8(v, 4)), eight);
        let sumi = dot32::<DP>(lo, hi, a.qs.as_ptr());
        s += h(blk, 0) * a.d * sumi as f32;
    }
    s
}

#[inline(always)]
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

#[inline(always)]
unsafe fn q4k<const DP: bool>(row: &[u8], x: &Act, five: bool) -> f32 {
    let ts = if five { 176 } else { 144 };
    let m4 = vdupq_n_u8(0x0f);
    let one = vdupq_n_u8(1);
    let mut s = 0f32;
    for (blk, a) in row.chunks_exact(ts).zip(q8k(x)) {
        let scales = &blk[4..16];
        let qs = blk.as_ptr().add(if five { 48 } else { 16 });
        let (qh0, qh1) = if five {
            (
                vld1q_u8(blk.as_ptr().add(16)),
                vld1q_u8(blk.as_ptr().add(32)),
            )
        } else {
            (vdupq_n_u8(0), vdupq_n_u8(0))
        };
        let mut mins = 0i32;
        let mut sumi = 0i32;
        for j in 0..4 {
            let v0 = vld1q_u8(qs.add(32 * j));
            let v1 = vld1q_u8(qs.add(32 * j + 16));
            let mut lo0 = vandq_u8(v0, m4);
            let mut lo1 = vandq_u8(v1, m4);
            let mut hi0 = vshrq_n_u8(v0, 4);
            let mut hi1 = vshrq_n_u8(v1, 4);
            if five {
                let sl = vdupq_n_s8(-(2 * j as i8));
                let sh = vdupq_n_s8(-(2 * j as i8 + 1));
                let bit =
                    |v: uint8x16_t, sh: int8x16_t| vshlq_n_u8(vandq_u8(vshlq_u8(v, sh), one), 4);
                lo0 = vorrq_u8(lo0, bit(qh0, sl));
                lo1 = vorrq_u8(lo1, bit(qh1, sl));
                hi0 = vorrq_u8(hi0, bit(qh0, sh));
                hi1 = vorrq_u8(hi1, bit(qh1, sh));
            }
            let q8 = a.qs.as_ptr().add(64 * j);
            let s_lo = dot32::<DP>(vreinterpretq_s8_u8(lo0), vreinterpretq_s8_u8(lo1), q8);
            let s_hi = dot32::<DP>(
                vreinterpretq_s8_u8(hi0),
                vreinterpretq_s8_u8(hi1),
                q8.add(32),
            );
            let (sc0, m0) = scale_min_k4(2 * j, scales);
            let (sc1, m1) = scale_min_k4(2 * j + 1, scales);
            sumi += sc0 as i32 * s_lo + sc1 as i32 * s_hi;
            mins += m0 as i32 * (a.bsums[4 * j] as i32 + a.bsums[4 * j + 1] as i32)
                + m1 as i32 * (a.bsums[4 * j + 2] as i32 + a.bsums[4 * j + 3] as i32);
        }
        let d = h(blk, 0) * a.d;
        let dmin = h(blk, 2) * a.d;
        s += d * sumi as f32 - dmin * mins as f32;
    }
    s
}

#[inline(always)]
unsafe fn q6k<const DP: bool>(row: &[u8], x: &Act) -> f32 {
    let m4 = vdupq_n_u8(0x0f);
    let m3 = vdupq_n_u8(0x03);
    let off = vdupq_n_s8(32);
    let mut s = 0f32;
    for (blk, a) in row.chunks_exact(210).zip(q8k(x)) {
        let sc = &blk[192..208];
        let mut sumi = 0i32;
        for n in 0..2 {
            let ql = blk.as_ptr().add(64 * n);
            let qh = blk.as_ptr().add(128 + 32 * n);
            let q8 = a.qs.as_ptr().add(128 * n);
            for half in 0..2 {
                let l = 16 * half;
                let a0 = vld1q_u8(ql.add(l));
                let a1 = vld1q_u8(ql.add(l + 32));
                let hb = vld1q_u8(qh.add(l));
                let mk = |lo: uint8x16_t, hbits: uint8x16_t| {
                    vsubq_s8(
                        vreinterpretq_s8_u8(vorrq_u8(lo, vshlq_n_u8(vandq_u8(hbits, m3), 4))),
                        off,
                    )
                };
                let q1 = mk(vandq_u8(a0, m4), hb);
                let q2 = mk(vandq_u8(a1, m4), vshrq_n_u8(hb, 2));
                let q3 = mk(vshrq_n_u8(a0, 4), vshrq_n_u8(hb, 4));
                let q4 = mk(vshrq_n_u8(a1, 4), vshrq_n_u8(hb, 6));
                let g = 8 * n + half;
                let z = vdupq_n_s32(0);
                let d1 = vaddvq_s32(mac::<DP>(z, q1, vld1q_s8(q8.add(l))));
                let d2 = vaddvq_s32(mac::<DP>(z, q2, vld1q_s8(q8.add(l + 32))));
                let d3 = vaddvq_s32(mac::<DP>(z, q3, vld1q_s8(q8.add(l + 64))));
                let d4 = vaddvq_s32(mac::<DP>(z, q4, vld1q_s8(q8.add(l + 96))));
                sumi += sc[g] as i8 as i32 * d1
                    + sc[g + 2] as i8 as i32 * d2
                    + sc[g + 4] as i8 as i32 * d3
                    + sc[g + 6] as i8 as i32 * d4;
            }
        }
        s += h(blk, 208) * a.d * sumi as f32;
    }
    s
}

/// Four group sums [g0, g1, g2, g3] from four lane accumulators.
#[inline(always)]
unsafe fn sum4(s0: int32x4_t, s1: int32x4_t, s2: int32x4_t, s3: int32x4_t) -> float32x4_t {
    vcvtq_f32_s32(vpaddq_s32(vpaddq_s32(s0, s1), vpaddq_s32(s2, s3)))
}

#[inline(always)]
unsafe fn unpacked<const DP: bool>(u: &Unpacked, x: &Act) -> f32 {
    let q = u.q.as_ptr();
    let sc = u.scale.as_ptr();
    let z = vdupq_n_s32(0);
    if !u.k {
        // Q8_0 activations: one d per 32, folded into the scale vector.
        let a = q80(x);
        let d = x.d32.as_ptr();
        let mut acc = vdupq_n_f32(0.0);
        let groups = u.scale.len();
        let mut g = 0;
        while g + 4 <= groups {
            let mut s = [z; 4];
            for (i, si) in s.iter_mut().enumerate() {
                let o = (g + i) * 32;
                let b = a[g + i].qs.as_ptr();
                *si = mac::<DP>(
                    mac::<DP>(z, vld1q_s8(q.add(o)), vld1q_s8(b)),
                    vld1q_s8(q.add(o + 16)),
                    vld1q_s8(b.add(16)),
                );
            }
            let w = vmulq_f32(vld1q_f32(sc.add(g)), vld1q_f32(d.add(g)));
            acc = vfmaq_f32(acc, sum4(s[0], s[1], s[2], s[3]), w);
            g += 4;
        }
        let mut s = vaddvq_f32(acc);
        while g < groups {
            let b = a[g].qs.as_ptr();
            let o = g * 32;
            s += *sc.add(g)
                * a[g].d
                * dot32::<DP>(vld1q_s8(q.add(o)), vld1q_s8(q.add(o + 16)), b) as f32;
            g += 1;
        }
        return s;
    }
    let a = q8k(x);
    let mut total = 0f32;
    for (bi, blk) in a.iter().enumerate() {
        let qb = q.add(bi * 256);
        let ab = blk.qs.as_ptr();
        let mut acc = vdupq_n_f32(0.0);
        if u.group == 32 {
            let scb = sc.add(bi * 8);
            for half in 0..2 {
                let mut s = [z; 4];
                for (i, si) in s.iter_mut().enumerate() {
                    let o = (half * 4 + i) * 32;
                    *si = mac::<DP>(
                        mac::<DP>(z, vld1q_s8(qb.add(o)), vld1q_s8(ab.add(o))),
                        vld1q_s8(qb.add(o + 16)),
                        vld1q_s8(ab.add(o + 16)),
                    );
                }
                acc = vfmaq_f32(
                    acc,
                    sum4(s[0], s[1], s[2], s[3]),
                    vld1q_f32(scb.add(half * 4)),
                );
            }
        } else {
            let scb = sc.add(bi * 16);
            for quad in 0..4 {
                let mut s = [z; 4];
                for (i, si) in s.iter_mut().enumerate() {
                    let o = (quad * 4 + i) * 16;
                    *si = mac::<DP>(z, vld1q_s8(qb.add(o)), vld1q_s8(ab.add(o)));
                }
                acc = vfmaq_f32(
                    acc,
                    sum4(s[0], s[1], s[2], s[3]),
                    vld1q_f32(scb.add(quad * 4)),
                );
            }
        }
        total += blk.d * vaddvq_f32(acc);
    }
    if !u.min.is_empty() {
        total -= crate::quant::fdot(&u.min, &x.bs32);
    }
    total
}
