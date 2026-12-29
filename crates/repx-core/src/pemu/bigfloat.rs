//! Ported from Ghidra 12.0.3's BigFloat.java and the `BigInteger` methods of
//! FloatFormat.java (ghidra.pcode.floatformat) (Apache-2.0; see
//! third_party/ghidra/NOTICE).
//!
//! Arbitrary-precision binary floating point, which Ghidra's Java emulator
//! uses for every float operation on a value wider than 8 bytes: x87
//! extended (10 bytes), quad (16) and octuple (32), and conversions between
//! them and the small formats. Results follow the Java exactly, its quirks
//! included (`+0` and `-0` compare unequal here; a NaN result is always
//! positive; conversions from wide integers truncate; an x87 infinity comes
//! out without its integer bit), so that the emulator computes what
//! Ghidra's does.

use super::bigint::Big;
use super::float::FloatFormat;
use std::cmp::Ordering;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FloatKind {
    Finite,
    Infinite,
    QuietNan,
    SignalingNan,
}

/// `BigFloat`: `sign * unscaled * 2^(scale - fracbits + 1)`.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct BigFloat {
    /// Significant bits, the integer bit included.
    pub fracbits: i32,
    pub expbits: i32,
    max_scale: i32,
    min_scale: i32,
    pub kind: FloatKind,
    /// -1 or +1.
    pub sign: i32,
    pub unscaled: Big,
    pub scale: i32,
}

/// What Java would throw.
pub type Error = String;

impl BigFloat {
    pub fn new(
        fracbits: i32,
        expbits: i32,
        kind: FloatKind,
        sign: i32,
        unscaled: Big,
        scale: i32,
    ) -> Result<BigFloat, Error> {
        let max_scale = (1i32 << (expbits - 1)) - 1;
        let min_scale = 1 - max_scale;
        if unscaled.bit_length() > fracbits as u64 {
            return Err(format!("unscaled value exceeds {fracbits} bits"));
        }
        if scale < min_scale || scale > max_scale {
            return Err(format!("scale out of bounds ({scale})"));
        }
        Ok(BigFloat {
            fracbits,
            expbits,
            max_scale,
            min_scale,
            kind,
            sign,
            unscaled,
            scale,
        })
    }

    fn raw(
        fracbits: i32,
        expbits: i32,
        kind: FloatKind,
        sign: i32,
        unscaled: Big,
        scale: i32,
    ) -> Self {
        let max_scale = (1i32 << (expbits - 1)) - 1;
        BigFloat {
            fracbits,
            expbits,
            max_scale,
            min_scale: 1 - max_scale,
            kind,
            sign,
            unscaled,
            scale,
        }
    }

    pub fn zero(fracbits: i32, expbits: i32, sign: i32) -> Self {
        Self::raw(
            fracbits,
            expbits,
            FloatKind::Finite,
            sign,
            Big::zero(),
            2 - (1 << (expbits - 1)),
        )
    }

    pub fn infinity(fracbits: i32, expbits: i32, sign: i32) -> Self {
        let u = Big::one().shl((fracbits - 1) as u64);
        Self::raw(
            fracbits,
            expbits,
            FloatKind::Infinite,
            sign,
            u,
            (1 << (expbits - 1)) - 1,
        )
    }

    pub fn quiet_nan(fracbits: i32, expbits: i32, sign: i32) -> Self {
        Self::raw(
            fracbits,
            expbits,
            FloatKind::QuietNan,
            sign,
            Big::zero(),
            (1 << (expbits - 1)) - 1,
        )
    }

    fn upscale(&mut self, nbits: i64) {
        self.unscaled = self.unscaled.shift_left(nbits);
        self.scale = (self.scale as i64 - nbits) as i32;
    }

    fn scale_up_to(&mut self, new_length: i64) -> Result<(), Error> {
        if self.kind != FloatKind::Finite {
            return Err("scaling of non-finite float".into());
        }
        let d = new_length - self.unscaled.bit_length() as i64;
        if d > 0 {
            self.upscale(d);
        }
        Ok(())
    }

    fn internal_round(&mut self, mut eps: bool) -> Result<(), Error> {
        if self.kind != FloatKind::Finite {
            return Err("Rounding non-finite float".into());
        }
        if self.unscaled.signum() == 0 {
            if eps {
                return Err("Rounding zero + epsilon, need bit length".into());
            }
            self.make_zero();
            return Ok(());
        }
        let extrabits = (self.unscaled.bit_length() as i64 - self.fracbits as i64)
            .max(self.min_scale as i64 - self.scale as i64);
        if extrabits <= 0 {
            return Err("Rounding with no extra bits of precision".into());
        }
        let midbit = extrabits - 1;
        let midbitset = self.unscaled.test_bit(midbit as u64);
        eps |= self.unscaled.lowest_set_bit() < midbit;
        self.unscaled = self.unscaled.shr(extrabits as u64);
        self.scale = (self.scale as i64 + extrabits) as i32;
        let odd = self.unscaled.test_bit(0);
        if midbitset && (eps || odd) {
            self.unscaled = self.unscaled.add(&Big::one());
            if self.unscaled.bit_length() > self.fracbits as u64 {
                self.unscaled = self.unscaled.shr(1);
                self.scale += 1;
            }
        }
        if self.scale > self.max_scale {
            self.kind = FloatKind::Infinite;
        }
        Ok(())
    }

    pub fn is_nan(&self) -> bool {
        matches!(self.kind, FloatKind::QuietNan | FloatKind::SignalingNan)
    }

    pub fn is_infinite(&self) -> bool {
        self.kind == FloatKind::Infinite
    }

    pub fn is_zero(&self) -> bool {
        self.kind == FloatKind::Finite && self.unscaled.is_zero()
    }

    fn make_quiet_nan(&mut self) {
        self.kind = FloatKind::QuietNan;
    }

    fn make_zero(&mut self) {
        self.kind = FloatKind::Finite;
        self.unscaled = Big::zero();
        self.scale = self.min_scale;
    }

    fn copy_from(&mut self, o: &BigFloat) {
        self.kind = o.kind;
        self.sign = o.sign;
        self.unscaled = o.unscaled.clone();
        self.scale = o.scale;
    }

    /// `equals`, as `SystemUtilities.isEqual` uses it.
    pub fn same(&self, o: &BigFloat) -> bool {
        if self.expbits != o.expbits || self.fracbits != o.fracbits || self.kind != o.kind {
            return false;
        }
        match self.kind {
            FloatKind::Finite => {
                self.sign == o.sign && self.scale == o.scale && self.unscaled == o.unscaled
            }
            FloatKind::Infinite => self.sign == o.sign,
            _ => true,
        }
    }

    pub fn div(&mut self, o: &BigFloat) -> Result<(), Error> {
        if self.is_nan() || o.is_nan() {
            self.make_quiet_nan();
            return Ok(());
        }
        if self.is_infinite() {
            if o.is_infinite() {
                self.make_quiet_nan();
            } else {
                self.sign *= o.sign;
            }
            return Ok(());
        }
        if o.is_infinite() {
            self.make_zero();
            self.sign *= o.sign;
            return Ok(());
        }
        if o.is_zero() {
            if self.is_zero() {
                self.make_quiet_nan();
            } else {
                self.kind = FloatKind::Infinite;
                self.sign *= o.sign;
            }
            return Ok(());
        }
        let lshift = self.fracbits as i64 + 1 + o.unscaled.bit_length() as i64
            - self.unscaled.bit_length() as i64;
        self.upscale(lshift);
        let (q, r) = self
            .unscaled
            .div_rem(&o.unscaled)
            .ok_or_else(|| Error::from("divide by zero"))?;
        self.sign *= o.sign;
        self.scale -= o.scale - self.fracbits + 1;
        self.unscaled = q;
        self.internal_round(!r.is_zero())
    }

    pub fn mul(&mut self, o: &BigFloat) -> Result<(), Error> {
        if self.is_nan() || o.is_nan() {
            self.make_quiet_nan();
            return Ok(());
        }
        if (self.is_zero() && o.is_infinite()) || (self.is_infinite() && o.is_zero()) {
            self.make_quiet_nan();
            return Ok(());
        }
        if self.is_infinite() || o.is_infinite() {
            self.kind = FloatKind::Infinite;
            self.sign *= o.sign;
            return Ok(());
        }
        self.sign *= o.sign;
        self.unscaled = self.unscaled.mul(&o.unscaled);
        self.scale += o.scale - self.fracbits + 1;
        self.scale_up_to(self.fracbits as i64 + 1)?;
        self.internal_round(false)
    }

    pub fn add(&mut self, o: &BigFloat) -> Result<(), Error> {
        if self.is_nan() || o.is_nan() {
            self.make_quiet_nan();
            return Ok(());
        }
        if self.is_infinite() && o.is_infinite() {
            if self.sign != o.sign {
                self.make_quiet_nan();
            }
            return Ok(());
        }
        if self.is_infinite() {
            return Ok(());
        }
        if o.is_infinite() {
            self.copy_from(o);
            return Ok(());
        }
        if o.is_zero() {
            if self.is_zero() {
                self.sign = if self.sign < 0 && o.sign < 0 { -1 } else { 1 };
            }
            return Ok(());
        }
        if self.is_zero() {
            self.copy_from(o);
            return Ok(());
        }
        if self.sign == o.sign {
            self.add0(o)
        } else {
            self.sub0(o)
        }
    }

    pub fn sub(&mut self, o: &BigFloat) -> Result<(), Error> {
        let thissign = self.sign;
        let mut nother = o.clone();
        nother.sign *= -1;
        self.add(&nother)?;
        if self.is_zero() {
            self.sign = if thissign < 0 && nother.sign < 0 {
                -1
            } else {
                1
            };
        }
        Ok(())
    }

    fn add0(&mut self, o: &BigFloat) -> Result<(), Error> {
        let mut d = self.scale as i64 - o.scale as i64;
        let fb = self.fracbits as i64;
        if d > fb {
            return Ok(());
        } else if d < -fb {
            self.copy_from(o);
            return Ok(());
        }
        let (a, b) = if d >= 0 {
            (self.clone(), o.clone())
        } else {
            d = -d;
            (o.clone(), self.clone())
        };
        let residue = b.unscaled.lowest_set_bit() < d - 1;
        self.scale = a.scale - 1;
        self.unscaled = a.unscaled.shl(1).add(&b.unscaled.shift_left(-(d - 1)));
        self.scale_up_to(fb + 1)?;
        self.internal_round(residue)
    }

    fn sub0(&mut self, o: &BigFloat) -> Result<(), Error> {
        let mut d = self.scale as i64 - o.scale as i64;
        let fb = self.fracbits as i64;
        if d > fb + 1 {
            return Ok(());
        } else if d < -(fb + 1) {
            self.copy_from(o);
            return Ok(());
        }
        let (a, b) = if d >= 0 {
            (self.clone(), o.clone())
        } else {
            d = -d;
            (o.clone(), self.clone())
        };
        let residue = b.unscaled.lowest_set_bit() < d - 2;
        self.sign = a.sign;
        self.scale = a.scale - 2;
        let mut x = b.unscaled.shift_left(-(d - 2));
        if residue {
            x = x.add(&Big::one());
        }
        self.unscaled = a.unscaled.shl(2).sub(&x);
        if self.unscaled.signum() == 0 {
            self.sign = 1;
        } else if self.unscaled.signum() < 0 {
            self.sign *= -1;
            self.unscaled = self.unscaled.negate();
        }
        self.scale_up_to(fb + 1)?;
        self.internal_round(residue)
    }

    pub fn sqrt(&mut self) -> Result<(), Error> {
        if self.is_zero() {
            return Ok(());
        }
        if self.is_nan() || self.sign == -1 {
            self.make_quiet_nan();
            return Ok(());
        }
        if self.is_infinite() {
            return Ok(());
        }
        let sigbits = 2 * self.fracbits as i64 + 2;
        self.scale_up_to(sigbits)?;
        if (self.scale + self.fracbits - 1) & 1 != 0 {
            self.upscale(1);
        }
        let mut residue = self.unscaled.clone();
        let mut result = Big::zero();
        let mut pow = residue.bit_length() as i64 - 1;
        pow -= pow & 1;
        let mut bit = Big::one().shift_left(pow);
        while bit.signum() != 0 {
            let resp1 = result.add(&bit);
            if residue.cmp_big(&resp1) != Ordering::Less {
                residue = residue.sub(&resp1);
                result = result.add(&bit.shl(1));
            }
            result = result.shr(1);
            bit = bit.shr(2);
        }
        self.unscaled = result;
        self.scale = (self.scale + self.fracbits - 1) / 2;
        self.internal_round(!residue.is_zero())
    }

    fn floor0(&mut self) {
        if self.scale < 0 {
            self.make_zero();
            return;
        }
        let n = (self.fracbits - self.scale - 1) as i64;
        self.unscaled = self.unscaled.shift_left(-n).shift_left(n);
    }

    fn make_one(&mut self) {
        self.kind = FloatKind::Finite;
        self.scale = 0;
        self.unscaled = Big::one().shl((self.fracbits - 1) as u64);
    }

    fn ceil0(&mut self) {
        if self.is_zero() {
            return;
        } else if self.scale < 0 {
            self.make_one();
            return;
        }
        let n = (self.fracbits - self.scale - 1) as i64;
        let increment = self.unscaled.lowest_set_bit() < n;
        self.unscaled = self.unscaled.shift_left(-n).shift_left(n);
        if increment {
            self.unscaled = self.unscaled.add(&Big::one().shift_left(n));
        }
        if self.unscaled.bit_length() > self.fracbits as u64 {
            self.upscale(-1);
        }
    }

    pub fn floor(&mut self) {
        match self.kind {
            FloatKind::Infinite | FloatKind::QuietNan => return,
            FloatKind::SignalingNan => {
                self.make_quiet_nan();
                return;
            }
            FloatKind::Finite => {}
        }
        if self.sign >= 0 {
            self.floor0()
        } else {
            self.ceil0()
        }
    }

    pub fn ceil(&mut self) {
        match self.kind {
            FloatKind::Infinite | FloatKind::QuietNan => return,
            FloatKind::SignalingNan => {
                self.make_quiet_nan();
                return;
            }
            FloatKind::Finite => {}
        }
        if self.sign >= 0 {
            self.ceil0()
        } else {
            self.floor0()
        }
    }

    pub fn to_big_integer(&self) -> Big {
        let res = self
            .unscaled
            .shift_left(-((self.fracbits - self.scale - 1) as i64));
        if self.sign < 0 {
            res.negate()
        } else {
            res
        }
    }

    /// `round()`: adds one half, then floors.
    pub fn round(&mut self) -> Result<(), Error> {
        let half = BigFloat::new(
            self.fracbits,
            self.expbits,
            FloatKind::Finite,
            1,
            Big::one().shl((self.fracbits - 1) as u64),
            -1,
        )?;
        self.add(&half)?;
        self.floor();
        Ok(())
    }

    /// `compareTo`: NaN is above everything, `-0` below `+0`.
    pub fn compare(&self, o: &BigFloat) -> i32 {
        if self.is_nan() {
            return if o.is_nan() { 0 } else { 1 };
        }
        if o.is_nan() {
            return -1;
        }
        if self.is_infinite() {
            if self.sign < 0 {
                return if o.is_infinite() && o.sign < 0 { 0 } else { -1 };
            }
            return if o.is_infinite() && o.sign > 0 { 0 } else { 1 };
        }
        if o.is_infinite() {
            return -o.sign;
        }
        if self.sign != o.sign {
            return self.sign;
        }
        let c = self.scale.cmp(&o.scale) as i32;
        if c != 0 {
            return c * self.sign;
        }
        self.sign * self.unscaled.cmp_big(&o.unscaled) as i32
    }
}

fn round_to_lead_bit(i: &Big, new_lead: i64) -> Big {
    let amt = i.bit_length() as i64 - 1 - new_lead;
    if amt == 0 {
        return i.clone();
    }
    if amt < 0 {
        return i.shl((-amt) as u64);
    }
    let midbit = amt - 1;
    let midset = i.test_bit(midbit as u64);
    let eps = i.lowest_set_bit() < midbit;
    let i = i.shr(amt as u64);
    let odd = i.test_bit(0);
    if midset && (eps || odd) {
        i.add(&Big::one())
    } else {
        i
    }
}

impl FloatFormat {
    fn eff(&self) -> i32 {
        self.frac_size as i32 + self.jbitimplied as i32
    }

    fn big_sign(&self, x: Big, sign: bool) -> Big {
        if sign {
            x.set_bit(self.signbit_pos as u64)
        } else {
            x
        }
    }

    fn big_nan(&self, sign: bool) -> Big {
        let res = Big::one()
            .shl((self.frac_pos + self.frac_size - 1) as u64)
            .or(&Big::from_u64(self.maxexponent as u64).shl(self.exp_pos as u64));
        self.big_sign(res, sign)
    }

    fn big_infinity(&self, sign: bool) -> Big {
        self.big_sign(
            Big::from_u64(self.maxexponent as u64).shl(self.exp_pos as u64),
            sign,
        )
    }

    /// `decodeBigFloat(BigInteger)`.
    pub fn decode_big(&self, x: &Big) -> BigFloat {
        let sign = if x.test_bit(self.signbit_pos as u64) {
            -1
        } else {
            1
        };
        let mask = Big::one().shl(self.frac_size as u64).sub(&Big::one());
        let mut frac = x.shr(self.frac_pos as u64).and(&mask);
        let exp = x.shr(self.exp_pos as u64).int_value() & self.maxexponent;
        let (eff, es) = (self.eff(), self.exp_size as i32);
        if exp == 0 {
            if frac.is_zero() {
                return BigFloat::zero(eff, es, sign);
            }
            return BigFloat::raw(eff, es, FloatKind::Finite, sign, frac, 1 - self.bias);
        } else if exp == self.maxexponent {
            if frac.is_zero() {
                return BigFloat::infinity(eff, es, sign);
            }
            return BigFloat::quiet_nan(eff, es, sign);
        }
        if self.jbitimplied {
            frac = frac.set_bit(self.frac_size as u64);
        }
        BigFloat::raw(eff, es, FloatKind::Finite, sign, frac, exp - self.bias)
    }

    /// `getEncoding(BigFloat)`.
    pub fn encode_big(&self, v: &BigFloat) -> Big {
        let neg = v.sign < 0;
        match v.kind {
            FloatKind::QuietNan | FloatKind::SignalingNan => return self.big_nan(false),
            FloatKind::Infinite => return self.big_infinity(neg),
            FloatKind::Finite => {}
        }
        if v.is_zero() {
            return self.big_sign(Big::zero(), neg);
        }
        let lb = v.unscaled.bit_length() as i64 - 1;
        let (fs, bias) = (self.frac_size as i64, self.bias as i64);
        let (exp, mut fraction);
        if v.scale as i64 - v.fracbits as i64 + lb >= -bias {
            let mut e = v.scale as i64 - v.fracbits as i64 + 1 + lb + bias;
            let lead = fs - if self.jbitimplied { 0 } else { 1 };
            fraction = round_to_lead_bit(&v.unscaled, lead);
            if fraction.bit_length() as i64 - 1 > fs {
                fraction = fraction.shr(1);
                e += 1;
            }
            if self.jbitimplied {
                fraction = fraction.clear_bit(fs as u64);
            }
            exp = e;
        } else if !self.jbitimplied {
            return self.big_sign(Big::zero(), neg);
        } else {
            exp = 0;
            let n = v.scale as i64 - v.fracbits as i64 + lb + bias + fs;
            if n < 0 {
                return self.big_sign(Big::zero(), neg);
            }
            fraction = round_to_lead_bit(&v.unscaled, n);
        }
        if exp >= self.maxexponent as i64 {
            return self.big_infinity(neg);
        }
        let res = Big::from_i64(exp).shl(self.exp_pos as u64).or(&fraction);
        self.big_sign(res, neg)
    }

    /// `getBigFloat(double)` and `getBigFloat(float)`: a small value in
    /// this format's precision.
    fn big_from_small(&self, small: &FloatFormat, bits: u64) -> BigFloat {
        let fs = small.frac_size;
        let sgn = (bits >> small.signbit_pos) & 1 != 0;
        let exp = ((bits >> small.exp_pos) & ((1 << small.exp_size) - 1)) as i32;
        let frac = bits & ((1u64 << fs) - 1);
        let mut unscaled = Big::from_u64(frac);
        let (kind, scale) = if exp == small.maxexponent {
            let kind = if frac == 0 {
                FloatKind::Infinite
            } else if frac >> (fs - 1) == 1 {
                FloatKind::QuietNan
            } else {
                FloatKind::SignalingNan
            };
            (kind, 0)
        } else if exp == 0 {
            (FloatKind::Finite, -small.bias + 1)
        } else {
            unscaled = unscaled.set_bit(fs as u64);
            (FloatKind::Finite, exp - small.bias)
        };
        let shift = (self.eff() - (fs as i32 + 1)) as i64;
        BigFloat::raw(
            self.eff(),
            self.exp_size as i32,
            kind,
            if sgn { -1 } else { 1 },
            unscaled.shift_left(shift),
            scale,
        )
    }

    /// `getBigFloat(BigInteger)`: an integer as a float of this format.
    pub fn big_from_int(&self, value: &Big) -> Result<BigFloat, Error> {
        if self.size == 8 {
            let d = FloatFormat::new(8).expect("double");
            return Ok(self.big_from_small(&d, value.to_f64().to_bits()));
        }
        if self.size == 4 {
            let f = FloatFormat::new(4).expect("float");
            return Ok(self.big_from_small(&f, value.to_f32().to_bits() as u64));
        }
        let (eff, es) = (self.eff(), self.exp_size as i32);
        let mut unscaled = value.clone();
        let mut sign = 1;
        if unscaled.signum() < 0 {
            sign = -1;
            unscaled = unscaled.negate();
        }
        let mut scale = eff as i64 - 1;
        let ulen = unscaled.bit_length() as i64;
        if ulen > eff as i64 {
            let shift = eff as i64 - ulen;
            unscaled = unscaled.shift_left(shift);
            scale = eff as i64 - shift - 1;
            if scale > self.bias as i64 {
                return Ok(BigFloat::infinity(eff, es, sign));
            }
        }
        BigFloat::new(eff, es, FloatKind::Finite, sign, unscaled, scale as i32)
    }

    fn bool_big(b: bool) -> Big {
        Big::from_u64(b as u64)
    }

    pub fn big_op_equal(&self, a: &Big, b: &Big) -> Big {
        let (fa, fb) = (self.decode_big(a), self.decode_big(b));
        if fa.is_nan() || fb.is_nan() {
            return Big::zero();
        }
        Self::bool_big(fa.same(&fb))
    }

    pub fn big_op_not_equal(&self, a: &Big, b: &Big) -> Big {
        let (fa, fb) = (self.decode_big(a), self.decode_big(b));
        if fa.is_nan() || fb.is_nan() {
            return Big::one();
        }
        Self::bool_big(!fa.same(&fb))
    }

    pub fn big_op_less(&self, a: &Big, b: &Big) -> Big {
        Self::bool_big(self.decode_big(a).compare(&self.decode_big(b)) < 0)
    }

    pub fn big_op_less_equal(&self, a: &Big, b: &Big) -> Big {
        Self::bool_big(self.decode_big(a).compare(&self.decode_big(b)) <= 0)
    }

    pub fn big_op_nan(&self, a: &Big) -> Big {
        Self::bool_big(self.decode_big(a).is_nan())
    }

    fn binop(
        &self,
        a: &Big,
        b: &Big,
        f: fn(&mut BigFloat, &BigFloat) -> Result<(), Error>,
    ) -> Result<Big, Error> {
        let mut fa = self.decode_big(a);
        f(&mut fa, &self.decode_big(b))?;
        Ok(self.encode_big(&fa))
    }

    pub fn big_op_add(&self, a: &Big, b: &Big) -> Result<Big, Error> {
        self.binop(a, b, BigFloat::add)
    }

    pub fn big_op_sub(&self, a: &Big, b: &Big) -> Result<Big, Error> {
        self.binop(a, b, BigFloat::sub)
    }

    pub fn big_op_div(&self, a: &Big, b: &Big) -> Result<Big, Error> {
        self.binop(a, b, BigFloat::div)
    }

    pub fn big_op_mult(&self, a: &Big, b: &Big) -> Result<Big, Error> {
        self.binop(a, b, BigFloat::mul)
    }

    pub fn big_op_neg(&self, a: &Big) -> Big {
        let mut fa = self.decode_big(a);
        fa.sign *= -1;
        self.encode_big(&fa)
    }

    pub fn big_op_abs(&self, a: &Big) -> Big {
        let mut fa = self.decode_big(a);
        fa.sign = 1;
        self.encode_big(&fa)
    }

    pub fn big_op_sqrt(&self, a: &Big) -> Result<Big, Error> {
        let mut fa = self.decode_big(a);
        fa.sqrt()?;
        Ok(self.encode_big(&fa))
    }

    /// `opInt2Float(BigInteger, sizein, true)`.
    pub fn big_op_int2float(&self, a: &Big, sizein: usize) -> Result<Big, Error> {
        let a = to_signed(a, sizein);
        Ok(self.encode_big(&self.big_from_int(&a)?))
    }

    pub fn big_op_float2float(&self, a: &Big, out: &FloatFormat) -> Big {
        out.encode_big(&self.decode_big(a))
    }

    /// `opTrunc(BigInteger, sizeout)`. Infinity saturates at this format's
    /// own width, as the Java does.
    pub fn big_op_trunc(&self, a: &Big) -> Big {
        let fa = self.decode_big(a);
        if fa.is_nan() {
            return Big::zero();
        }
        let bits = 8 * self.size as u64;
        if fa.is_infinite() {
            if fa.sign > 0 {
                return Big::one().shl(bits).sub(&Big::one()).shr(1);
            }
            return Big::one().shl(bits - 1).negate();
        }
        fa.to_big_integer()
    }

    pub fn big_op_ceil(&self, a: &Big) -> Big {
        let mut fa = self.decode_big(a);
        fa.ceil();
        self.encode_big(&fa)
    }

    pub fn big_op_floor(&self, a: &Big) -> Big {
        let mut fa = self.decode_big(a);
        fa.floor();
        self.encode_big(&fa)
    }

    pub fn big_op_round(&self, a: &Big) -> Result<Big, Error> {
        let mut fa = self.decode_big(a);
        fa.round()?;
        Ok(self.encode_big(&fa))
    }
}

/// `Utils.convertToSignedValue`.
pub fn to_signed(v: &Big, size: usize) -> Big {
    let signbit = (size as u64 * 8).wrapping_sub(1);
    if v.signum() < 0 || size == 0 || !v.test_bit(signbit) {
        return v.clone();
    }
    v.sub(&Big::one().shl(signbit + 1))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn quad(bits: u128) -> Big {
        Big::from_le(&bits.to_le_bytes())
    }

    fn back(b: &Big) -> u128 {
        u128::from_le_bytes(b.to_le(16).try_into().unwrap())
    }

    #[test]
    fn quad_and_extended_arithmetic() {
        let q = FloatFormat::new(16).unwrap();
        let one = 0x3fff_0000_0000_0000_0000_0000_0000_0000u128;
        let two = 0x4000_0000_0000_0000_0000_0000_0000_0000u128;
        let three = 0x4000_8000_0000_0000_0000_0000_0000_0000u128;
        assert_eq!(back(&q.big_op_add(&quad(one), &quad(two)).unwrap()), three);
        assert_eq!(
            back(&q.big_op_mult(&quad(two), &quad(two)).unwrap()),
            0x4001 << 112
        );
        assert_eq!(back(&q.big_op_sub(&quad(one), &quad(one)).unwrap()), 0);
        assert_eq!(back(&q.big_op_sqrt(&quad(0x4001 << 112)).unwrap()), two);
        // 1/3 rounds to nearest: ...5555 then 5 again, rounding down.
        let third = back(&q.big_op_div(&quad(one), &quad(three)).unwrap());
        assert_eq!(third, 0x3ffd_5555_5555_5555_5555_5555_5555_5555);
        // Quad to double and back.
        let d = FloatFormat::new(8).unwrap();
        assert_eq!(
            q.big_op_float2float(&quad(three), &d).low_u64(),
            3.0f64.to_bits()
        );
        // x87: 1.0 has its integer bit.
        let x = FloatFormat::new(10).unwrap();
        let xone = Big::from_le(&[0, 0, 0, 0, 0, 0, 0, 0x80, 0xff, 0x3f]);
        assert_eq!(x.big_op_float2float(&xone, &d).low_u64(), 1.0f64.to_bits());
        assert_eq!(
            d.big_op_float2float(&Big::from_u64(1.0f64.to_bits()), &x),
            xone
        );
        assert_eq!(x.big_op_trunc(&xone).low_u64(), 1);
        // NaN results are positive.
        let inf = quad(0x7fff << 112);
        let n = q.big_op_sub(&inf, &inf).unwrap();
        assert_eq!(back(&n), 0x7fff_8000_0000_0000_0000_0000_0000_0000);
    }
}
