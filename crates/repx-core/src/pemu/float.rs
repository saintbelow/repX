//! Ported from Ghidra 12.0.3's float.cc and float.hh, and from the `long`
//! methods of its Java FloatFormat.java (ghidra.pcode.floatformat)
//! (Apache-2.0; see third_party/ghidra/NOTICE).
//!
//! A [`FloatFormat`] is one IEEE 754 encoding: half (2 bytes), single (4),
//! double (8), x87 extended (10, with an explicit integer bit), quad (16)
//! and octuple (32), as Java's `FloatFormatFactory` makes them.
//!
//! Two of Ghidra's implementations live here, and each is followed exactly:
//!
//! - the C++ one (`op_*`), for single and double, which is what Ghidra's C++
//!   emulator and decompiler use. It converts to the host's `double`,
//!   computes there and converts back with its own rounding. Where the C++
//!   leaves a result to the host (the sign of a NaN an operation makes, a
//!   conversion of NaN or of a value out of range to an integer), this gives
//!   what Ghidra's x86-64 build gives, as `tools/ghidra_oracle` records it:
//!   an invalid operation makes a negative quiet NaN, a NaN operand passes
//!   through, and such conversions give the most negative integer.
//! - the Java one for small formats (`j_*`), which Ghidra's Java emulator
//!   uses when a format the C++ lacks is involved (half precision). The JVM
//!   that recorded it ran on AArch64, where a new NaN is positive.
//!
//! The Java emulator's arbitrary-precision path, for values wider than
//! 8 bytes (x87 extended and quad), is in [`super::bigfloat`].

/// What an encoding holds (Ghidra's `floatclass`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FloatClass {
    Normalized,
    Infinity,
    Zero,
    Nan,
    Denormalized,
}

/// One floating-point encoding.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct FloatFormat {
    /// Bytes.
    pub size: usize,
    pub(super) signbit_pos: u32,
    pub(super) frac_pos: u32,
    pub(super) frac_size: u32,
    pub(super) exp_pos: u32,
    pub(super) exp_size: u32,
    pub(super) bias: i32,
    pub(super) maxexponent: i32,
    pub(super) jbitimplied: bool,
}

const QNAN: u64 = 0x7ff8_0000_0000_0000;

/// `frexp`: `x = m * 2^e` with `m` in [0.5, 1). For finite, non-zero `x`.
fn frexp(x: f64) -> (f64, i32) {
    let mut bits = x.to_bits();
    let mut e = ((bits >> 52) & 0x7ff) as i32;
    let mut adj = 0;
    if e == 0 {
        // Subnormal: scale into the normal range first (exact).
        bits = (x * f64::from_bits(0x43f0_0000_0000_0000)).to_bits(); // 2^64
        e = ((bits >> 52) & 0x7ff) as i32;
        adj = -64;
    }
    let m = f64::from_bits((bits & !(0x7ff << 52)) | (1022 << 52));
    (m, e - 1022 + adj)
}

/// `ldexp`: `x * 2^n`, rounded once (musl's `scalbn`).
pub(super) fn ldexp(x: f64, n: i32) -> f64 {
    let p1023 = f64::from_bits(0x7fe0_0000_0000_0000);
    let p53 = f64::from_bits(0x4340_0000_0000_0000);
    let pm1022 = f64::from_bits(0x0010_0000_0000_0000);
    let (mut y, mut n) = (x, n);
    if n > 1023 {
        y *= p1023;
        n -= 1023;
        if n > 1023 {
            y *= p1023;
            n -= 1023;
            n = n.min(1023);
        }
    } else if n < -1022 {
        // Keep the final step below -53 so rounding happens once.
        y *= pm1022 * p53;
        n += 1022 - 53;
        if n < -1022 {
            y *= pm1022 * p53;
            n += 1022 - 53;
            n = n.max(-1022);
        }
    }
    y * f64::from_bits(((0x3ff + n) as u64) << 52)
}

/// A NaN with this sign, as the host's `quiet_NaN()` and its negation.
fn nan(neg: bool) -> f64 {
    f64::from_bits(QNAN | (neg as u64) << 63)
}

/// The result of an x86-64 SSE operation on `a` and `b` that gave `r`: a NaN
/// operand passes through (the first if both are), and an invalid
/// operation makes the default NaN, which is negative.
fn sse(a: f64, b: f64, r: f64) -> f64 {
    if !r.is_nan() {
        r
    } else if a.is_nan() {
        nan(a.is_sign_negative())
    } else if b.is_nan() {
        nan(b.is_sign_negative())
    } else {
        nan(true)
    }
}

fn sse1(a: f64, r: f64) -> f64 {
    sse(a, a, r)
}

/// x86-64's `cvttsd2si`: NaN and values out of range give the most
/// negative integer.
fn cvttsd2si(v: f64) -> i64 {
    if v.is_nan() || v >= 9_223_372_036_854_775_808.0 || v < -9_223_372_036_854_775_808.0 {
        i64::MIN
    } else {
        v as i64
    }
}

fn calc_mask(size: usize) -> u64 {
    super::behavior::calc_mask(size)
}

impl FloatFormat {
    /// The format of `size` bytes, if Ghidra has one.
    pub fn new(size: usize) -> Option<FloatFormat> {
        let (signbit_pos, exp_pos, exp_size, frac_size, bias, jbitimplied) = match size {
            2 => (15, 10, 5, 10, 15, true),
            4 => (31, 23, 8, 23, 127, true),
            8 => (63, 52, 11, 52, 1023, true),
            10 => (79, 64, 15, 64, 16383, false),
            16 => (127, 112, 15, 112, 16383, true),
            32 => (255, 236, 19, 236, 262143, true),
            _ => return None,
        };
        Some(FloatFormat {
            size,
            signbit_pos,
            frac_pos: 0,
            frac_size,
            exp_pos,
            exp_size,
            bias,
            maxexponent: (1 << exp_size) - 1,
            jbitimplied,
        })
    }

    // ---- float.cc ----

    /// `extractFractionalCode`: the fraction, at the top of the word.
    fn extract_fractional_code(&self, x: u64) -> u64 {
        (x >> self.frac_pos).wrapping_shl(64 - self.frac_size)
    }

    fn extract_sign(&self, x: u64) -> bool {
        (x >> self.signbit_pos) & 1 != 0
    }

    fn extract_exponent_code(&self, x: u64) -> i32 {
        ((x >> self.exp_pos) & ((1u64 << self.exp_size) - 1)) as i32
    }

    fn set_fractional_code(&self, x: u64, code: u64) -> u64 {
        x | (code.wrapping_shr(64 - self.frac_size) << self.frac_pos)
    }

    fn set_sign(&self, x: u64, sign: bool) -> u64 {
        if sign {
            x | 1 << self.signbit_pos
        } else {
            x
        }
    }

    fn set_exponent_code(&self, x: u64, code: u64) -> u64 {
        x | code.wrapping_shl(self.exp_pos)
    }

    fn zero_encoding(&self, sgn: bool) -> u64 {
        self.set_sign(0, sgn)
    }

    fn infinity_encoding(&self, sgn: bool) -> u64 {
        self.set_sign(self.set_exponent_code(0, self.maxexponent as u64), sgn)
    }

    fn nan_encoding(&self, sgn: bool) -> u64 {
        let res = self.set_fractional_code(0, 1 << 63);
        self.set_sign(self.set_exponent_code(res, self.maxexponent as u64), sgn)
    }

    fn create_float(sign: bool, signif: u64, exp: i32) -> f64 {
        let signif = signif >> 1;
        let res = ldexp(signif as f64, exp - 63 + 1);
        if sign {
            -res
        } else {
            res
        }
    }

    /// `extractExpSig`: class, sign, significand at the top of the word, and
    /// exponent.
    fn extract_exp_sig(x: f64) -> (FloatClass, bool, u64, i32) {
        let sgn = x.is_sign_negative();
        if x == 0.0 {
            return (FloatClass::Zero, sgn, 0, 0);
        }
        if x.is_infinite() {
            return (FloatClass::Infinity, sgn, 0, 0);
        }
        if x.is_nan() {
            return (FloatClass::Nan, sgn, 0, 0);
        }
        let (norm, e) = frexp(x.abs());
        let norm = ldexp(norm, 63);
        (FloatClass::Normalized, sgn, (norm as u64) << 1, e - 1)
    }

    /// `getHostFloat`: the encoding as a host `double`, and its class.
    pub fn host_float(&self, encoding: u64) -> (f64, FloatClass) {
        let sgn = self.extract_sign(encoding);
        let mut frac = self.extract_fractional_code(encoding);
        let mut exp = self.extract_exponent_code(encoding);
        let mut normal = true;
        let class;
        if exp == 0 {
            if frac == 0 {
                return (if sgn { -0.0 } else { 0.0 }, FloatClass::Zero);
            }
            class = FloatClass::Denormalized;
            normal = false;
        } else if exp == self.maxexponent {
            if frac == 0 {
                let inf = if sgn {
                    f64::NEG_INFINITY
                } else {
                    f64::INFINITY
                };
                return (inf, FloatClass::Infinity);
            }
            return (nan(sgn), FloatClass::Nan);
        } else {
            class = FloatClass::Normalized;
        }
        exp -= self.bias;
        if normal && self.jbitimplied {
            frac = (frac >> 1) | 1 << 63;
        }
        (Self::create_float(sgn, frac, exp), class)
    }

    fn round_to_nearest_even(signif: &mut u64, lowbitpos: i32) -> bool {
        let lowbitmask = if lowbitpos < 64 {
            1u64.wrapping_shl(lowbitpos as u32)
        } else {
            0
        };
        let midbitmask = 1u64.wrapping_shl((lowbitpos - 1) as u32);
        let epsmask = midbitmask.wrapping_sub(1);
        let odd = *signif & lowbitmask != 0;
        if *signif & midbitmask != 0 && (*signif & epsmask != 0 || odd) {
            *signif = signif.wrapping_add(midbitmask);
            return true;
        }
        false
    }

    /// The end of `getEncoding` and `convertEncoding`: round `signif` (at the
    /// top of the word) to this format with biased exponent `exp`.
    fn pack(&self, sgn: bool, mut signif: u64, mut exp: i32) -> u64 {
        let fs = self.frac_size as i32;
        if exp < -fs {
            return self.zero_encoding(sgn);
        }
        if exp < 1 {
            if Self::round_to_nearest_even(&mut signif, 64 - fs - exp) && signif >> 63 == 0 {
                signif = 1 << 63;
                exp += 1;
            }
            let res = self.zero_encoding(sgn);
            return self.set_fractional_code(res, signif.wrapping_shr((-exp) as u32));
        }
        if Self::round_to_nearest_even(&mut signif, 64 - fs - 1) && signif >> 63 == 0 {
            signif = 1 << 63;
            exp += 1;
        }
        if exp >= self.maxexponent {
            return self.infinity_encoding(sgn);
        }
        if self.jbitimplied && exp != 0 {
            signif <<= 1;
        }
        let res = self.set_fractional_code(0, signif);
        let res = self.set_exponent_code(res, exp as u64);
        self.set_sign(res, sgn)
    }

    /// `getEncoding`: a host `double` in this format.
    pub fn encoding(&self, host: f64) -> u64 {
        let (class, sgn, signif, exp) = Self::extract_exp_sig(host);
        match class {
            FloatClass::Zero => self.zero_encoding(sgn),
            FloatClass::Infinity => self.infinity_encoding(sgn),
            FloatClass::Nan => self.nan_encoding(sgn),
            _ => self.pack(sgn, signif, exp + self.bias),
        }
    }

    /// `convertEncoding`: an encoding of `from` in this format.
    pub fn convert_encoding(&self, encoding: u64, from: &FloatFormat) -> u64 {
        let sgn = from.extract_sign(encoding);
        let mut signif = from.extract_fractional_code(encoding);
        let mut exp = from.extract_exponent_code(encoding);
        if exp == from.maxexponent {
            return if signif != 0 {
                self.nan_encoding(sgn)
            } else {
                self.infinity_encoding(sgn)
            };
        }
        if exp == 0 {
            if signif == 0 {
                return self.zero_encoding(sgn);
            }
            let lz = signif.leading_zeros() as i32;
            signif <<= lz;
            exp = -from.bias - lz;
        } else {
            exp -= from.bias;
            if self.jbitimplied {
                signif = 1 << 63 | signif >> 1;
            }
        }
        self.pack(sgn, signif, exp + self.bias)
    }

    fn host(&self, a: u64) -> f64 {
        self.host_float(a).0
    }

    pub fn op_equal(&self, a: u64, b: u64) -> u64 {
        (self.host(a) == self.host(b)) as u64
    }

    pub fn op_not_equal(&self, a: u64, b: u64) -> u64 {
        (self.host(a) != self.host(b)) as u64
    }

    pub fn op_less(&self, a: u64, b: u64) -> u64 {
        (self.host(a) < self.host(b)) as u64
    }

    pub fn op_less_equal(&self, a: u64, b: u64) -> u64 {
        (self.host(a) <= self.host(b)) as u64
    }

    pub fn op_nan(&self, a: u64) -> u64 {
        (self.host_float(a).1 == FloatClass::Nan) as u64
    }

    pub fn op_add(&self, a: u64, b: u64) -> u64 {
        let (x, y) = (self.host(a), self.host(b));
        self.encoding(sse(x, y, x + y))
    }

    pub fn op_div(&self, a: u64, b: u64) -> u64 {
        let (x, y) = (self.host(a), self.host(b));
        self.encoding(sse(x, y, x / y))
    }

    pub fn op_mult(&self, a: u64, b: u64) -> u64 {
        let (x, y) = (self.host(a), self.host(b));
        self.encoding(sse(x, y, x * y))
    }

    pub fn op_sub(&self, a: u64, b: u64) -> u64 {
        let (x, y) = (self.host(a), self.host(b));
        self.encoding(sse(x, y, x - y))
    }

    pub fn op_neg(&self, a: u64) -> u64 {
        self.encoding(-self.host(a))
    }

    pub fn op_abs(&self, a: u64) -> u64 {
        self.encoding(self.host(a).abs())
    }

    pub fn op_sqrt(&self, a: u64) -> u64 {
        let x = self.host(a);
        self.encoding(sse1(x, x.sqrt()))
    }

    pub fn op_int2float(&self, a: u64, sizein: usize) -> u64 {
        let bit = (8 * sizein as i64).wrapping_sub(1);
        let sa = 63i64.wrapping_sub(bit) as u32;
        let ival = (a.wrapping_shl(sa) as i64).wrapping_shr(sa);
        self.encoding(ival as f64)
    }

    pub fn op_float2float(&self, a: u64, out: &FloatFormat) -> u64 {
        out.convert_encoding(a, self)
    }

    pub fn op_trunc(&self, a: u64, sizeout: usize) -> u64 {
        cvttsd2si(self.host(a)) as u64 & calc_mask(sizeout)
    }

    pub fn op_ceil(&self, a: u64) -> u64 {
        let x = self.host(a);
        self.encoding(sse1(x, x.ceil()))
    }

    pub fn op_floor(&self, a: u64) -> u64 {
        let x = self.host(a);
        self.encoding(sse1(x, x.floor()))
    }

    /// Rounds half away from zero, as C's `round`.
    pub fn op_round(&self, a: u64) -> u64 {
        let x = self.host(a);
        self.encoding(sse1(x, x.round()))
    }

    // ---- FloatFormat.java, for encodings of up to 8 bytes ----

    fn j_frac(&self, x: u64) -> u64 {
        (x >> self.frac_pos) & ((1u64 << self.frac_size) - 1)
    }

    fn j_nan(&self, sgn: bool) -> u64 {
        let res = 1u64 << (self.frac_pos + self.frac_size - 1)
            | (self.maxexponent as u64) << self.exp_pos;
        self.set_sign(res, sgn)
    }

    /// `decodeHostFloat(long)`.
    pub fn j_decode_host(&self, encoding: u64) -> f64 {
        if self.size == 8 {
            return f64::from_bits(encoding);
        }
        let sgn = self.extract_sign(encoding);
        let mut exp = self.extract_exponent_code(encoding);
        let mut frac = self.j_frac(encoding) as i64;
        let mut subnormal = false;
        if exp == 0 {
            if frac == 0 {
                return if sgn { -0.0 } else { 0.0 };
            }
            subnormal = true;
        } else if exp == self.maxexponent {
            if frac == 0 {
                return if sgn {
                    f64::NEG_INFINITY
                } else {
                    f64::INFINITY
                };
            }
            return f64::NAN;
        }
        exp -= self.bias;
        let fs = self.frac_size as i32;
        // Java: `1 << (frac_size - 1)`, an int.
        let msbit = (1i32.wrapping_shl((fs - 1) as u32)) as i64;
        if !subnormal && !self.jbitimplied {
            frac &= !msbit;
            frac <<= 1;
            exp -= 1;
        }
        if subnormal {
            exp = -self.bias;
            while exp > -1023 && frac & msbit == 0 && frac != 0 {
                frac <<= 1;
                exp -= 1;
            }
            if exp > -1023 && frac & msbit != 0 && frac != 0 {
                frac <<= 1;
            } else {
                exp -= 1;
            }
            // Java: `~-(1 << frac_size)`, an int.
            frac &= !(-(1i32.wrapping_shl(fs as u32))) as i64;
        }
        exp += 1023;
        frac = frac.wrapping_shl((52 - fs) as u32);
        let bits = ((sgn as u64) << 63) | ((exp as i64 as u64) << 52) | frac as u64;
        f64::from_bits(bits)
    }

    /// `getEncoding(double)`.
    pub fn j_encoding(&self, host: f64) -> u64 {
        let bits = host.to_bits();
        let sign = bits >> 63 != 0;
        let dexp = ((bits >> 52) & 0x7ff) as i32;
        let dfrac = bits & ((1 << 52) - 1);
        if dexp == 0x7ff {
            return if dfrac == 0 {
                self.set_sign((self.maxexponent as u64) << self.exp_pos, sign)
            } else {
                self.j_nan(sign)
            };
        }
        let (unscaled, scale) = if dexp == 0 {
            (dfrac, -1022)
        } else {
            (dfrac | 1 << 52, dexp - 1023)
        };
        if unscaled == 0 {
            return self.set_sign(0, sign);
        }
        let lead = |v: u64| 63 - v.leading_zeros() as i32;
        let lb = lead(unscaled);
        let fs = self.frac_size as i32;
        let (exp, mut fraction);
        if scale - 53 + lb >= -self.bias {
            let mut e = scale - 53 + 1 + lb + self.bias;
            fraction = Self::j_round_to_lead_bit(unscaled, fs);
            if lead(fraction) > fs {
                fraction >>= 1;
                e += 1;
            }
            if self.jbitimplied {
                fraction &= (1u64 << fs) - 1;
            }
            exp = e;
        } else if !self.jbitimplied {
            return self.set_sign(0, sign);
        } else {
            exp = 0;
            let n = scale - 53 + lb + self.bias + fs;
            if n < 0 {
                return self.set_sign(0, sign);
            }
            fraction = Self::j_round_to_lead_bit(unscaled, n);
        }
        if exp >= self.maxexponent {
            return self.set_sign((self.maxexponent as u64) << self.exp_pos, sign);
        }
        self.set_sign((exp as u64) << self.exp_pos | fraction, sign)
    }

    fn j_round_to_lead_bit(i: u64, new_lead: i32) -> u64 {
        let amt = (63 - i.leading_zeros() as i32) - new_lead;
        if amt == 0 {
            return i;
        }
        if amt < 0 {
            return i.wrapping_shl((-amt) as u32);
        }
        let mid = 1u64 << (amt - 1);
        let midset = i & mid != 0;
        let eps = (mid - 1) & i != 0;
        let i = i >> amt;
        let odd = i & 1 != 0;
        if midset && (eps || odd) {
            i + 1
        } else {
            i
        }
    }

    fn jh(&self, a: u64) -> f64 {
        self.j_decode_host(a)
    }

    /// The JVM's results on AArch64: a NaN an operation makes is positive.
    fn arm(r: f64) -> f64 {
        if r.is_nan() {
            f64::NAN
        } else {
            r
        }
    }

    pub fn j_op_equal(&self, a: u64, b: u64) -> u64 {
        (self.jh(a) == self.jh(b)) as u64
    }

    pub fn j_op_not_equal(&self, a: u64, b: u64) -> u64 {
        (self.jh(a) != self.jh(b)) as u64
    }

    pub fn j_op_less(&self, a: u64, b: u64) -> u64 {
        (self.jh(a) < self.jh(b)) as u64
    }

    pub fn j_op_less_equal(&self, a: u64, b: u64) -> u64 {
        (self.jh(a) <= self.jh(b)) as u64
    }

    pub fn j_op_nan(&self, a: u64) -> u64 {
        self.jh(a).is_nan() as u64
    }

    pub fn j_op_add(&self, a: u64, b: u64) -> u64 {
        self.j_encoding(Self::arm(self.jh(a) + self.jh(b)))
    }

    pub fn j_op_sub(&self, a: u64, b: u64) -> u64 {
        self.j_encoding(Self::arm(self.jh(a) - self.jh(b)))
    }

    pub fn j_op_div(&self, a: u64, b: u64) -> u64 {
        self.j_encoding(Self::arm(self.jh(a) / self.jh(b)))
    }

    pub fn j_op_mult(&self, a: u64, b: u64) -> u64 {
        self.j_encoding(Self::arm(self.jh(a) * self.jh(b)))
    }

    /// Negation flips a NaN's sign too.
    pub fn j_op_neg(&self, a: u64) -> u64 {
        self.j_encoding(-self.jh(a))
    }

    pub fn j_op_abs(&self, a: u64) -> u64 {
        self.j_encoding(self.jh(a).abs())
    }

    pub fn j_op_sqrt(&self, a: u64) -> u64 {
        self.j_encoding(Self::arm(self.jh(a).sqrt()))
    }

    pub fn j_op_int2float(&self, a: u64, sizein: usize) -> u64 {
        // Utils.zzz_sign_extend(a, 8 * sizein - 1)
        let bit = (8 * sizein as i64).wrapping_sub(1) as u32;
        let mask = u64::MAX.wrapping_shl(bit);
        let v = if (a.wrapping_shr(bit)) & 1 != 0 {
            a | mask
        } else {
            a & !mask
        };
        self.j_encoding(v as i64 as f64)
    }

    pub fn j_op_float2float(&self, a: u64, out: &FloatFormat) -> u64 {
        out.j_encoding(self.jh(a))
    }

    /// Java's `(long)`: NaN is 0, and out-of-range values saturate.
    pub fn j_op_trunc(&self, a: u64, sizeout: usize) -> u64 {
        (self.jh(a) as i64) as u64 & calc_mask(sizeout)
    }

    pub fn j_op_ceil(&self, a: u64) -> u64 {
        self.j_encoding(Self::arm(self.jh(a).ceil()))
    }

    pub fn j_op_floor(&self, a: u64) -> u64 {
        self.j_encoding(Self::arm(self.jh(a).floor()))
    }

    /// `Math.floor(val + 0.5)`.
    pub fn j_op_round(&self, a: u64) -> u64 {
        self.j_encoding(Self::arm((self.jh(a) + 0.5).floor()))
    }
}

#[cfg(test)]
mod tests {
    //! Ghidra's unittests/testfloatemu.cc, ported: each FloatFormat
    //! operation on single precision agrees with the hardware's.

    use super::*;

    fn values() -> Vec<f32> {
        let dm = f32::from_bits(1);
        vec![
            -0.0,
            0.0,
            -1.0,
            1.0,
            -1.234,
            1.234,
            -dm,
            dm,
            f32::MIN_POSITIVE - dm,
            f32::MIN_POSITIVE,
            f32::MIN_POSITIVE + dm,
            -f32::MIN_POSITIVE + dm,
            -f32::MIN_POSITIVE,
            -f32::MIN_POSITIVE - dm,
            f32::MAX,
            f32::NAN,
            f32::NEG_INFINITY,
            f32::INFINITY,
        ]
    }

    fn ff(n: usize) -> FloatFormat {
        FloatFormat::new(n).unwrap()
    }

    fn enc(f: f32) -> u64 {
        ff(4).encoding(f as f64)
    }

    fn bits(f: f32) -> u64 {
        f.to_bits() as u64
    }

    #[test]
    fn encodings_follow_testfloatemu() {
        // float_encoding_*, double_encoding_*
        for f in [1.234f32, -1.234, f32::from_bits(1), -f32::from_bits(1)] {
            assert_eq!(enc(f), bits(f));
        }
        for f in [
            f32::MIN_POSITIVE,
            -f32::MIN_POSITIVE,
            f32::INFINITY,
            -f32::INFINITY,
        ] {
            assert_eq!(enc(f), bits(f));
        }
        assert_eq!(enc(f32::NAN), bits(f32::NAN));
        for d in [
            1.234f64,
            -1.234,
            f64::from_bits(1),
            f64::MIN_POSITIVE,
            f64::INFINITY,
        ] {
            assert_eq!(ff(8).encoding(d), d.to_bits());
            assert_eq!(ff(8).encoding(-d), (-d).to_bits());
        }
        assert_eq!(ff(8).encoding(f64::NAN), f64::NAN.to_bits());
        // float_midpoint_rounding
        let ds = [
            0x4010000000000000u64,
            0x4010000010000000,
            0x4010000010000001,
            0x4010000020000000,
            0x4010000030000000,
            0x4010000030000001,
        ];
        let e: Vec<u64> = ds
            .iter()
            .map(|&d| ff(4).encoding(f64::from_bits(d)))
            .collect();
        for (k, &d) in ds.iter().enumerate() {
            assert_eq!(e[k], bits(f64::from_bits(d) as f32));
        }
        assert_eq!(e[0], e[1]);
        assert_ne!(e[1], e[2]);
        assert_ne!(e[3], e[4]);
        assert_eq!(e[4], e[5]);
    }

    #[test]
    fn single_precision_operations_follow_testfloatemu() {
        let f = ff(4);
        let f8 = ff(8);
        for &x in &values() {
            let e = enc(x);
            assert_eq!(f.op_nan(e), x.is_nan() as u64);
            assert_eq!(f.op_neg(e), bits(-x), "neg {x}");
            assert_eq!(f.op_abs(e), bits(x.abs()), "abs {x}");
            if !(x.is_nan() || x < 0.0) {
                assert_eq!(f.op_sqrt(e), bits(x.sqrt()), "sqrt {x}");
            }
            if !x.is_nan() {
                assert_eq!(f.op_ceil(e), bits(x.ceil()), "ceil {x}");
                assert_eq!(f.op_floor(e), bits(x.floor()), "floor {x}");
                assert_eq!(f.op_round(e), bits(x.round()), "round {x}");
            }
            assert_eq!(f.op_float2float(e, &f8), (x as f64).to_bits(), "f2f {x}");
            let wide = x as i64;
            if !x.is_nan() && wide >= i32::MIN as i64 && wide <= i32::MAX as i64 {
                assert_eq!(f.op_trunc(e, 4), (x as i32) as u32 as u64, "trunc {x}");
            }
            for &y in &values() {
                let g = enc(y);
                assert_eq!(f.op_equal(e, g), (x == y) as u64);
                assert_eq!(f.op_not_equal(e, g), (x != y) as u64);
                assert_eq!(f.op_less(e, g), (x < y) as u64);
                assert_eq!(f.op_less_equal(e, g), (x <= y) as u64);
                for (r, want) in [
                    (f.op_add(e, g), x + y),
                    (f.op_sub(e, g), x - y),
                    (f.op_mult(e, g), x * y),
                    (f.op_div(e, g), x / y),
                ] {
                    if want.is_nan() {
                        assert_eq!(f.op_nan(r), 1, "{x} {y}");
                    } else {
                        assert_eq!(r, bits(want), "{x} op {y}");
                    }
                }
            }
        }
        for i in [0i32, -1, 1, 1234, -1234, i32::MIN, i32::MAX] {
            assert_eq!(f.op_int2float(i as u32 as u64, 4), bits(i as f32));
        }
    }

    #[test]
    fn frexp_and_ldexp() {
        for x in [1.0f64, 0.75, 3.0, 1e-310, 5e-324, 1.7e308] {
            let (m, e) = frexp(x);
            assert!((0.5..1.0).contains(&m), "{x}");
            assert_eq!(ldexp(m, e), x);
        }
        assert_eq!(ldexp(1.0, -1074), f64::from_bits(1));
        assert_eq!(ldexp(1.0, -1075), 0.0);
        assert_eq!(ldexp(1.5, -1074), f64::from_bits(2));
        assert_eq!(ldexp(1.0, 1024), f64::INFINITY);
    }
}
