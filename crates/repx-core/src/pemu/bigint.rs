//! Written for repX's ports of Ghidra 12.0.3's BigFloat.java, FloatFormat.java
//! and OpBehavior*.java (Apache-2.0; see third_party/ghidra/NOTICE), which
//! compute with `java.math.BigInteger`. This is the part of BigInteger they
//! use, with the same results: two's-complement bit operations on signed
//! values, division that truncates toward zero, right shifts that round
//! toward negative infinity, and correctly rounded conversions to `double`
//! and `float`.

use std::cmp::Ordering;

/// A signed integer of any size: sign and magnitude, the magnitude in 32-bit
/// limbs, least significant first, with no high zero limbs.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct Big {
    neg: bool,
    mag: Vec<u32>,
}

fn trim(v: &mut Vec<u32>) {
    while v.last() == Some(&0) {
        v.pop();
    }
}

fn mag_cmp(a: &[u32], b: &[u32]) -> Ordering {
    if a.len() != b.len() {
        return a.len().cmp(&b.len());
    }
    for k in (0..a.len()).rev() {
        if a[k] != b[k] {
            return a[k].cmp(&b[k]);
        }
    }
    Ordering::Equal
}

fn mag_add(a: &[u32], b: &[u32]) -> Vec<u32> {
    let (a, b) = if a.len() >= b.len() { (a, b) } else { (b, a) };
    let mut out = Vec::with_capacity(a.len() + 1);
    let mut carry = 0u64;
    for (k, &x) in a.iter().enumerate() {
        let s = x as u64 + *b.get(k).unwrap_or(&0) as u64 + carry;
        out.push(s as u32);
        carry = s >> 32;
    }
    if carry != 0 {
        out.push(carry as u32);
    }
    out
}

/// `a - b` for `a >= b`.
fn mag_sub(a: &[u32], b: &[u32]) -> Vec<u32> {
    let mut out = Vec::with_capacity(a.len());
    let mut borrow = 0i64;
    for (k, &x) in a.iter().enumerate() {
        let mut d = x as i64 - *b.get(k).unwrap_or(&0) as i64 - borrow;
        borrow = 0;
        if d < 0 {
            d += 1 << 32;
            borrow = 1;
        }
        out.push(d as u32);
    }
    trim(&mut out);
    out
}

fn mag_mul(a: &[u32], b: &[u32]) -> Vec<u32> {
    if a.is_empty() || b.is_empty() {
        return Vec::new();
    }
    let mut out = vec![0u32; a.len() + b.len()];
    for (i, &x) in a.iter().enumerate() {
        let mut carry = 0u64;
        for (j, &y) in b.iter().enumerate() {
            let t = x as u64 * y as u64 + out[i + j] as u64 + carry;
            out[i + j] = t as u32;
            carry = t >> 32;
        }
        let mut k = i + b.len();
        while carry != 0 && k < out.len() {
            let t = out[k] as u64 + carry;
            out[k] = t as u32;
            carry = t >> 32;
            k += 1;
        }
    }
    trim(&mut out);
    out
}

fn mag_bits(a: &[u32]) -> u64 {
    match a.last() {
        None => 0,
        Some(&top) => (a.len() as u64 - 1) * 32 + (32 - top.leading_zeros() as u64),
    }
}

fn mag_bit(a: &[u32], n: u64) -> bool {
    let w = (n / 32) as usize;
    w < a.len() && (a[w] >> (n % 32)) & 1 != 0
}

fn mag_shl(a: &[u32], n: u64) -> Vec<u32> {
    if a.is_empty() {
        return Vec::new();
    }
    let (w, b) = ((n / 32) as usize, (n % 32) as u32);
    let mut out = vec![0u32; w];
    out.reserve(a.len() + 1);
    if b == 0 {
        out.extend_from_slice(a);
    } else {
        let mut carry = 0u32;
        for &x in a {
            out.push((x << b) | carry);
            carry = x >> (32 - b);
        }
        if carry != 0 {
            out.push(carry);
        }
    }
    out
}

fn mag_shr(a: &[u32], n: u64) -> Vec<u32> {
    let w = n / 32;
    if w >= a.len() as u64 {
        return Vec::new();
    }
    let (w, b) = (w as usize, (n % 32) as u32);
    let mut out: Vec<u32> = Vec::with_capacity(a.len() - w);
    for k in w..a.len() {
        let lo = a[k] >> b;
        let hi = if b == 0 {
            0
        } else {
            a.get(k + 1).map_or(0, |&x| x << (32 - b))
        };
        out.push(lo | hi);
    }
    trim(&mut out);
    out
}

/// Quotient and remainder of magnitudes; `b` is not zero.
fn mag_divrem(a: &[u32], b: &[u32]) -> (Vec<u32>, Vec<u32>) {
    if mag_cmp(a, b) == Ordering::Less {
        return (Vec::new(), a.to_vec());
    }
    if b.len() == 1 {
        let d = b[0] as u64;
        let mut q = vec![0u32; a.len()];
        let mut r = 0u64;
        for k in (0..a.len()).rev() {
            let cur = (r << 32) | a[k] as u64;
            q[k] = (cur / d) as u32;
            r = cur % d;
        }
        trim(&mut q);
        let mut rv = vec![r as u32];
        trim(&mut rv);
        return (q, rv);
    }
    // Shift and subtract, one bit at a time: the values here are a few
    // hundred bits.
    let bits = mag_bits(a);
    let mut q = vec![0u32; a.len()];
    let mut r: Vec<u32> = Vec::with_capacity(b.len() + 1);
    for n in (0..bits).rev() {
        // r = r << 1 | bit n
        let mut carry = mag_bit(a, n) as u32;
        for x in r.iter_mut() {
            let next = *x >> 31;
            *x = (*x << 1) | carry;
            carry = next;
        }
        if carry != 0 {
            r.push(carry);
        }
        if mag_cmp(&r, b) != Ordering::Less {
            r = mag_sub(&r, b);
            q[(n / 32) as usize] |= 1 << (n % 32);
        }
    }
    trim(&mut q);
    trim(&mut r);
    (q, r)
}

impl Big {
    fn make(neg: bool, mut mag: Vec<u32>) -> Big {
        trim(&mut mag);
        let neg = neg && !mag.is_empty();
        Big { neg, mag }
    }

    pub fn zero() -> Big {
        Big::default()
    }

    pub fn one() -> Big {
        Big::from_u64(1)
    }

    pub fn from_u64(v: u64) -> Big {
        Big::make(false, vec![v as u32, (v >> 32) as u32])
    }

    pub fn from_i64(v: i64) -> Big {
        let m = Big::from_u64(v.unsigned_abs());
        if v < 0 {
            m.negate()
        } else {
            m
        }
    }

    /// An unsigned value from little-endian bytes.
    pub fn from_le(b: &[u8]) -> Big {
        let mut mag = vec![0u32; b.len().div_ceil(4)];
        for (k, &x) in b.iter().enumerate() {
            mag[k / 4] |= (x as u32) << (8 * (k % 4));
        }
        Big::make(false, mag)
    }

    /// The low `size` bytes of the two's-complement value, little-endian:
    /// what Ghidra's `Utils.bigIntegerToBytes` keeps.
    pub fn to_le(&self, size: usize) -> Vec<u8> {
        let mut out = vec![0u8; size];
        for (k, o) in out.iter_mut().enumerate() {
            let w = self.mag.get(k / 4).copied().unwrap_or(0);
            *o = (w >> (8 * (k % 4))) as u8;
        }
        if self.neg {
            // Two's complement: invert and add one.
            let mut carry = 1u16;
            for o in out.iter_mut() {
                let v = (!*o) as u16 + carry;
                *o = v as u8;
                carry = v >> 8;
            }
        }
        out
    }

    /// The low 64 bits of the two's-complement value.
    pub fn low_u64(&self) -> u64 {
        let mut b = [0u8; 8];
        b.copy_from_slice(&self.to_le(8));
        u64::from_le_bytes(b)
    }

    /// `intValue()`: the low 32 bits, as a signed number.
    pub fn int_value(&self) -> i32 {
        self.low_u64() as u32 as i32
    }

    pub fn signum(&self) -> i32 {
        if self.mag.is_empty() {
            0
        } else if self.neg {
            -1
        } else {
            1
        }
    }

    pub fn is_zero(&self) -> bool {
        self.mag.is_empty()
    }

    pub fn negate(&self) -> Big {
        Big::make(!self.neg, self.mag.clone())
    }

    pub fn add(&self, o: &Big) -> Big {
        if self.neg == o.neg {
            return Big::make(self.neg, mag_add(&self.mag, &o.mag));
        }
        match mag_cmp(&self.mag, &o.mag) {
            Ordering::Equal => Big::zero(),
            Ordering::Greater => Big::make(self.neg, mag_sub(&self.mag, &o.mag)),
            Ordering::Less => Big::make(o.neg, mag_sub(&o.mag, &self.mag)),
        }
    }

    pub fn sub(&self, o: &Big) -> Big {
        self.add(&o.negate())
    }

    pub fn mul(&self, o: &Big) -> Big {
        Big::make(self.neg != o.neg, mag_mul(&self.mag, &o.mag))
    }

    /// `divideAndRemainder`: the quotient truncates toward zero and the
    /// remainder takes the dividend's sign. `None` when `o` is zero.
    pub fn div_rem(&self, o: &Big) -> Option<(Big, Big)> {
        if o.is_zero() {
            return None;
        }
        let (q, r) = mag_divrem(&self.mag, &o.mag);
        Some((Big::make(self.neg != o.neg, q), Big::make(self.neg, r)))
    }

    pub fn shl(&self, n: u64) -> Big {
        Big::make(self.neg, mag_shl(&self.mag, n))
    }

    /// Arithmetic shift right: rounds toward negative infinity.
    pub fn shr(&self, n: u64) -> Big {
        if !self.neg {
            return Big::make(false, mag_shr(&self.mag, n));
        }
        // -((|x| - 1) >> n) - 1
        let m1 = mag_sub(&self.mag, &[1]);
        let s = mag_shr(&m1, n);
        Big::make(true, mag_add(&s, &[1]))
    }

    /// Java's `shiftLeft(n)`, where a negative `n` shifts right.
    pub fn shift_left(&self, n: i64) -> Big {
        if n >= 0 {
            self.shl(n as u64)
        } else {
            self.shr(n.unsigned_abs())
        }
    }

    /// `not()`: `-x - 1`.
    pub fn not(&self) -> Big {
        self.negate().sub(&Big::one())
    }

    /// The two's-complement form, `limbs` long.
    fn twos(&self, limbs: usize) -> Vec<u32> {
        let mut v = self.mag.clone();
        v.resize(limbs, 0);
        if self.neg {
            let mut carry = 1u64;
            for x in v.iter_mut() {
                let t = (!*x) as u64 + carry;
                *x = t as u32;
                carry = t >> 32;
            }
        }
        v
    }

    fn from_twos(mut v: Vec<u32>) -> Big {
        let neg = v.last().is_some_and(|&t| t >> 31 != 0);
        if neg {
            let mut carry = 1u64;
            for x in v.iter_mut() {
                let t = (!*x) as u64 + carry;
                *x = t as u32;
                carry = t >> 32;
            }
        }
        Big::make(neg, v)
    }

    fn bitwise(&self, o: &Big, f: impl Fn(u32, u32) -> u32) -> Big {
        let n = self.mag.len().max(o.mag.len()) + 1;
        let (a, b) = (self.twos(n), o.twos(n));
        Big::from_twos(a.iter().zip(&b).map(|(x, y)| f(*x, *y)).collect())
    }

    pub fn and(&self, o: &Big) -> Big {
        self.bitwise(o, |x, y| x & y)
    }

    pub fn or(&self, o: &Big) -> Big {
        self.bitwise(o, |x, y| x | y)
    }

    pub fn xor(&self, o: &Big) -> Big {
        self.bitwise(o, |x, y| x ^ y)
    }

    /// `testBit(n)` of the two's-complement value.
    pub fn test_bit(&self, n: u64) -> bool {
        if !self.neg {
            return mag_bit(&self.mag, n);
        }
        let m1 = mag_sub(&self.mag, &[1]);
        !mag_bit(&m1, n)
    }

    pub fn set_bit(&self, n: u64) -> Big {
        self.or(&Big::one().shl(n))
    }

    pub fn clear_bit(&self, n: u64) -> Big {
        self.and(&Big::one().shl(n).not())
    }

    /// `bitLength()`: bits in the shortest two's-complement form, without
    /// the sign bit.
    pub fn bit_length(&self) -> u64 {
        if self.neg {
            mag_bits(&mag_sub(&self.mag, &[1]))
        } else {
            mag_bits(&self.mag)
        }
    }

    /// `getLowestSetBit()`: -1 for zero.
    pub fn lowest_set_bit(&self) -> i64 {
        // The lowest set bit is the same in |x| and in -|x|.
        for (k, &w) in self.mag.iter().enumerate() {
            if w != 0 {
                return k as i64 * 32 + w.trailing_zeros() as i64;
            }
        }
        -1
    }

    /// `bitCount()`: bits that differ from the sign bit.
    pub fn bit_count(&self) -> u64 {
        let m = if self.neg {
            mag_sub(&self.mag, &[1])
        } else {
            self.mag.clone()
        };
        m.iter().map(|w| w.count_ones() as u64).sum()
    }

    pub fn cmp_big(&self, o: &Big) -> Ordering {
        match (self.neg, o.neg) {
            (false, true) => Ordering::Greater,
            (true, false) => Ordering::Less,
            (false, false) => mag_cmp(&self.mag, &o.mag),
            (true, true) => mag_cmp(&o.mag, &self.mag),
        }
    }

    /// The top 64 bits of the magnitude with every lower bit folded into
    /// the lowest (a sticky bit), and the shift that undoes it.
    fn top64(&self) -> (u64, u64) {
        let n = mag_bits(&self.mag);
        if n <= 64 {
            let lo = self.mag.first().copied().unwrap_or(0) as u64;
            let hi = self.mag.get(1).copied().unwrap_or(0) as u64;
            return (lo | hi << 32, 0);
        }
        let s = n - 64;
        let top = Big::make(false, mag_shr(&self.mag, s)).low_u64();
        let sticky = self.lowest_set_bit() < s as i64;
        (top | sticky as u64, s)
    }

    /// `doubleValue()`: correctly rounded, to nearest even.
    pub fn to_f64(&self) -> f64 {
        let n = mag_bits(&self.mag);
        if n > 1024 {
            return if self.neg {
                f64::NEG_INFINITY
            } else {
                f64::INFINITY
            };
        }
        let (top, s) = self.top64();
        // One rounding, in the conversion; scaling by 2^s is exact.
        let mut v = top as f64;
        if s > 0 {
            v *= f64::from_bits((s + 1023) << 52);
        }
        if self.neg {
            -v
        } else {
            v
        }
    }

    /// `floatValue()`: correctly rounded, to nearest even.
    pub fn to_f32(&self) -> f32 {
        let n = mag_bits(&self.mag);
        if n > 128 {
            return if self.neg {
                f32::NEG_INFINITY
            } else {
                f32::INFINITY
            };
        }
        let (top, s) = self.top64();
        let mut v = top as f32;
        if s > 0 {
            v *= f32::from_bits(((s + 127) as u32) << 23);
        }
        if self.neg {
            -v
        } else {
            v
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn b(v: i64) -> Big {
        Big::from_i64(v)
    }

    #[test]
    fn arithmetic_agrees_with_machine_integers() {
        let vals = [
            0i64,
            1,
            -1,
            2,
            -2,
            7,
            -7,
            255,
            -256,
            65535,
            i32::MAX as i64,
            i32::MIN as i64,
            1 << 40,
            -(1 << 40),
            123456789,
            -987654321,
        ];
        for &x in &vals {
            for &y in &vals {
                let (bx, by) = (b(x), b(y));
                assert_eq!(bx.add(&by), b(x.wrapping_add(y)), "{x}+{y}");
                assert_eq!(bx.sub(&by), b(x.wrapping_sub(y)), "{x}-{y}");
                if (x as i128 * y as i128).abs() < (1i128 << 62) {
                    assert_eq!(bx.mul(&by), b(x * y), "{x}*{y}");
                }
                if y != 0 {
                    let (q, r) = bx.div_rem(&by).unwrap();
                    assert_eq!((q, r), (b(x / y), b(x % y)), "{x}/{y}");
                }
                assert_eq!(bx.and(&by), b(x & y), "{x}&{y}");
                assert_eq!(bx.or(&by), b(x | y), "{x}|{y}");
                assert_eq!(bx.xor(&by), b(x ^ y), "{x}^{y}");
                assert_eq!(bx.cmp_big(&by), x.cmp(&y));
            }
            assert_eq!(b(x).not(), b(!x));
            for s in [0u64, 1, 5, 31, 32, 33] {
                assert_eq!(b(x).shr(s), b(x >> s), "{x}>>{s}");
                if x.unsigned_abs() < 1 << 20 {
                    assert_eq!(b(x).shl(s), b(x << s), "{x}<<{s}");
                }
                assert_eq!(b(x).test_bit(s), (x >> s) & 1 != 0, "bit {s} of {x}");
            }
            let bl = if x < 0 {
                64 - (!x).leading_zeros()
            } else {
                64 - x.leading_zeros()
            };
            assert_eq!(b(x).bit_length(), bl as u64, "bitLength {x}");
            assert_eq!(b(x).to_f64(), x as f64);
            assert_eq!(b(x).to_f32(), x as f32);
        }
        // Wide values: (2^100 + 3) / 7, checked by multiplying back.
        let big = Big::one().shl(100).add(&b(3));
        let (q, r) = big.div_rem(&b(7)).unwrap();
        assert_eq!(q.mul(&b(7)).add(&r), big);
        let d = Big::one().shl(70).add(&b(12345));
        let (q, r) = big.div_rem(&d).unwrap();
        assert_eq!(q.mul(&d).add(&r), big);
        assert_eq!(r.cmp_big(&d), Ordering::Less);
        assert_eq!(b(-5).to_le(4), vec![0xfb, 0xff, 0xff, 0xff]);
        assert_eq!(Big::from_le(&[0xfb, 0xff]), b(0xfffb));
        // Rounding to double: 2^64 + 2^11 is a tie, rounding to even (down);
        // one more makes it round up.
        let tie = Big::one().shl(64).add(&Big::one().shl(11));
        assert_eq!(tie.to_f64(), 18446744073709551616.0);
        assert_eq!(tie.add(&b(1)).to_f64(), 18446744073709555712.0);
        assert_eq!(Big::one().shl(1024).to_f64(), f64::INFINITY);
    }
}
