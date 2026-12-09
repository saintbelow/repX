//! WebAssembly SIMD (simd128) versions of the hottest dot products, for remX
//! running in a browser tab. Same contract as the NEON module: rows are whole
//! blocks and activations hold one block per weight block. Built when the
//! module is compiled with `-C target-feature=+simd128` (site/build.sh).

use crate::quant::{f16_to_f32, q80, q8k, Act, GgmlType, Unpacked};
use core::arch::wasm32::*;

#[inline(always)]
fn h(b: &[u8], at: usize) -> f32 {
    f16_to_f32(u16::from_le_bytes([b[at], b[at + 1]]))
}

/// i32x4 += a·b over 16 signed bytes (lane sums only are meaningful).
#[inline(always)]
fn mac(acc: v128, a: v128, b: v128) -> v128 {
    let lo = i16x8_extmul_low_i8x16(a, b);
    let hi = i16x8_extmul_high_i8x16(a, b);
    i32x4_add(
        acc,
        i32x4_add(
            i32x4_extadd_pairwise_i16x8(lo),
            i32x4_extadd_pairwise_i16x8(hi),
        ),
    )
}

#[inline(always)]
fn hsum(v: v128) -> i32 {
    i32x4_extract_lane::<0>(v)
        + i32x4_extract_lane::<1>(v)
        + i32x4_extract_lane::<2>(v)
        + i32x4_extract_lane::<3>(v)
}

#[inline(always)]
unsafe fn ld(p: *const u8) -> v128 {
    v128_load(p as *const v128)
}

pub fn dot_row(ty: GgmlType, row: &[u8], x: &Act) -> Option<f32> {
    // SAFETY: every 16-byte load stays inside a block (checked shapes).
    unsafe {
        Some(match ty {
            GgmlType::Q8_0 => {
                let mut s = 0f32;
                for (blk, a) in row.chunks_exact(34).zip(q80(x)) {
                    let p = blk.as_ptr().add(2);
                    let q = a.qs.as_ptr() as *const u8;
                    let acc = mac(
                        mac(i32x4_splat(0), ld(p), ld(q)),
                        ld(p.add(16)),
                        ld(q.add(16)),
                    );
                    s += h(blk, 0) * a.d * hsum(acc) as f32;
                }
                s
            }
            GgmlType::Q4_K => {
                let m4 = u8x16_splat(0x0f);
                let mut s = 0f32;
                for (blk, a) in row.chunks_exact(144).zip(q8k(x)) {
                    let scales = &blk[4..16];
                    let qs = blk.as_ptr().add(16);
                    let q8 = a.qs.as_ptr() as *const u8;
                    let (mut sumi, mut mins) = (0i32, 0i32);
                    for j in 0..4 {
                        let v0 = ld(qs.add(32 * j));
                        let v1 = ld(qs.add(32 * j + 16));
                        let lo = mac(
                            mac(i32x4_splat(0), v128_and(v0, m4), ld(q8.add(64 * j))),
                            v128_and(v1, m4),
                            ld(q8.add(64 * j + 16)),
                        );
                        let hi = mac(
                            mac(i32x4_splat(0), u8x16_shr(v0, 4), ld(q8.add(64 * j + 32))),
                            u8x16_shr(v1, 4),
                            ld(q8.add(64 * j + 48)),
                        );
                        let (sc0, m0) = scale_min_k4(2 * j, scales);
                        let (sc1, m1) = scale_min_k4(2 * j + 1, scales);
                        sumi += sc0 as i32 * hsum(lo) + sc1 as i32 * hsum(hi);
                        mins += m0 as i32 * (a.bsums[4 * j] as i32 + a.bsums[4 * j + 1] as i32)
                            + m1 as i32 * (a.bsums[4 * j + 2] as i32 + a.bsums[4 * j + 3] as i32);
                    }
                    s += h(blk, 0) * a.d * sumi as f32 - h(blk, 2) * a.d * mins as f32;
                }
                s
            }
            _ => return None,
        })
    }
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

/// Dot a pre-unpacked row (any group size) with an activation.
pub fn dot_unpacked(u: &Unpacked, x: &Act) -> f32 {
    let q = u.q.as_ptr() as *const u8;
    // SAFETY: as above.
    unsafe {
        if !u.k {
            let mut s = 0f32;
            for (g, a) in q80(x).iter().enumerate() {
                let b = a.qs.as_ptr() as *const u8;
                let acc = mac(
                    mac(i32x4_splat(0), ld(q.add(32 * g)), ld(b)),
                    ld(q.add(32 * g + 16)),
                    ld(b.add(16)),
                );
                s += u.scale[g] * a.d * hsum(acc) as f32;
            }
            return s;
        }
        let per = 256 / u.group;
        let mut total = 0f32;
        for (bi, a) in q8k(x).iter().enumerate() {
            let b = a.qs.as_ptr() as *const u8;
            let mut sb = 0f32;
            for g in 0..per {
                let o = g * u.group;
                let mut acc = mac(i32x4_splat(0), ld(q.add(bi * 256 + o)), ld(b.add(o)));
                if u.group == 32 {
                    acc = mac(acc, ld(q.add(bi * 256 + o + 16)), ld(b.add(o + 16)));
                }
                sb += u.scale[bi * per + g] * hsum(acc) as f32;
            }
            total += a.d * sb;
        }
        if !u.min.is_empty() {
            total -= crate::quant::fdot(&u.min, &x.bs32);
        }
        total
    }
}
