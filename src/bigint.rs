//! Unsigned big integers for exact f32/f64 abs comparison and fraction rendering.
//!
//! dyadic-exact supplies the decode (`mant * 2^exp`). Differences whose
//! exponents span more than the 127-bit Dyadic window are subtracted here.

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Big {
    /// Little-endian limbs. Empty means zero. No trailing zero limbs.
    limbs: Vec<u64>,
}

impl Big {
    pub fn zero() -> Self {
        Big { limbs: Vec::new() }
    }

    pub fn from_u64(v: u64) -> Self {
        if v == 0 {
            Self::zero()
        } else {
            Big { limbs: vec![v] }
        }
    }

    pub fn from_u128(v: u128) -> Self {
        let lo = v as u64;
        let hi = (v >> 64) as u64;
        let mut b = Big {
            limbs: vec![lo, hi],
        };
        b.normalize();
        b
    }

    pub fn is_zero(&self) -> bool {
        self.limbs.is_empty()
    }

    fn normalize(&mut self) {
        while self.limbs.last() == Some(&0) {
            self.limbs.pop();
        }
    }

    pub fn bit_len(&self) -> usize {
        match self.limbs.last() {
            None => 0,
            Some(top) => (self.limbs.len() - 1) * 64 + (64 - top.leading_zeros() as usize),
        }
    }

    pub fn shl_bits(&self, bits: u32) -> Self {
        if self.is_zero() || bits == 0 {
            return self.clone();
        }
        let limb_shift = (bits / 64) as usize;
        let bit_shift = bits % 64;
        let mut out = vec![0u64; self.limbs.len() + limb_shift + 1];
        if bit_shift == 0 {
            for (i, &l) in self.limbs.iter().enumerate() {
                out[i + limb_shift] = l;
            }
        } else {
            let mut carry = 0u64;
            for (i, &l) in self.limbs.iter().enumerate() {
                out[i + limb_shift] = (l << bit_shift) | carry;
                carry = l >> (64 - bit_shift);
            }
            out[self.limbs.len() + limb_shift] = carry;
        }
        let mut b = Big { limbs: out };
        b.normalize();
        b
    }

    pub fn mul_u64(&self, m: u64) -> Self {
        if self.is_zero() || m == 0 {
            return Self::zero();
        }
        if m == 1 {
            return self.clone();
        }
        let mut out = vec![0u64; self.limbs.len() + 1];
        let mut carry = 0u128;
        for (i, &l) in self.limbs.iter().enumerate() {
            let p = (l as u128) * (m as u128) + carry;
            out[i] = p as u64;
            carry = p >> 64;
        }
        out[self.limbs.len()] = carry as u64;
        let mut b = Big { limbs: out };
        b.normalize();
        b
    }

    pub fn mul_pow10(&self, k: u32) -> Self {
        let mut v = self.clone();
        for _ in 0..k {
            v = v.mul_u64(10);
        }
        v
    }

    pub fn add(&self, other: &Self) -> Self {
        let n = self.limbs.len().max(other.limbs.len());
        let mut out = vec![0u64; n + 1];
        let mut carry = 0u128;
        for (i, slot) in out.iter_mut().enumerate().take(n) {
            let a = *self.limbs.get(i).unwrap_or(&0) as u128;
            let b = *other.limbs.get(i).unwrap_or(&0) as u128;
            let s = a + b + carry;
            *slot = s as u64;
            carry = s >> 64;
        }
        out[n] = carry as u64;
        let mut b = Big { limbs: out };
        b.normalize();
        b
    }

    /// self - other. Caller must ensure self >= other.
    pub fn sub(&self, other: &Self) -> Self {
        let mut out = vec![0u64; self.limbs.len()];
        let mut borrow = 0i128;
        for (i, slot) in out.iter_mut().enumerate() {
            let a = self.limbs[i] as i128;
            let b = *other.limbs.get(i).unwrap_or(&0) as i128;
            let mut s = a - b - borrow;
            if s < 0 {
                s += 1i128 << 64;
                borrow = 1;
            } else {
                borrow = 0;
            }
            *slot = s as u64;
        }
        let mut b = Big { limbs: out };
        b.normalize();
        b
    }

    pub fn cmp_limbs(&self, other: &Self) -> core::cmp::Ordering {
        match self.limbs.len().cmp(&other.limbs.len()) {
            core::cmp::Ordering::Equal => {
                for i in (0..self.limbs.len()).rev() {
                    match self.limbs[i].cmp(&other.limbs[i]) {
                        core::cmp::Ordering::Equal => {}
                        o => return o,
                    }
                }
                core::cmp::Ordering::Equal
            }
            o => o,
        }
    }

    pub fn gcd(mut a: Self, mut b: Self) -> Self {
        // Binary GCD.
        if a.is_zero() {
            return if b.is_zero() { Big::from_u64(1) } else { b };
        }
        if b.is_zero() {
            return a;
        }
        let mut shift = 0u32;
        while a.is_even() && b.is_even() {
            a = a.shr1();
            b = b.shr1();
            shift += 1;
        }
        while a.is_even() {
            a = a.shr1();
        }
        while !b.is_zero() {
            while b.is_even() {
                b = b.shr1();
            }
            if a.cmp_limbs(&b) == core::cmp::Ordering::Greater {
                core::mem::swap(&mut a, &mut b);
            }
            b = b.sub(&a);
        }
        a.shl_bits(shift)
    }

    fn is_even(&self) -> bool {
        self.limbs.first().copied().unwrap_or(0) & 1 == 0
    }

    fn shr1(&self) -> Self {
        if self.is_zero() {
            return Self::zero();
        }
        let mut out = vec![0u64; self.limbs.len()];
        let mut carry = 0u64;
        for i in (0..self.limbs.len()).rev() {
            let l = self.limbs[i];
            out[i] = (l >> 1) | (carry << 63);
            carry = l & 1;
        }
        let mut b = Big { limbs: out };
        b.normalize();
        b
    }

    pub fn divmod_u64(&self, d: u64) -> (Self, u64) {
        assert!(d != 0);
        let mut q = vec![0u64; self.limbs.len()];
        let mut rem = 0u128;
        for i in (0..self.limbs.len()).rev() {
            let cur = (rem << 64) | (self.limbs[i] as u128);
            q[i] = (cur / d as u128) as u64;
            rem = cur % d as u128;
        }
        let mut qb = Big { limbs: q };
        qb.normalize();
        (qb, rem as u64)
    }

    pub fn to_decimal(&self) -> String {
        if self.is_zero() {
            return "0".into();
        }
        let mut n = self.clone();
        let mut digits = Vec::new();
        while !n.is_zero() {
            let (q, r) = n.divmod_u64(10);
            digits.push(b'0' + r as u8);
            n = q;
        }
        digits.reverse();
        String::from_utf8(digits).unwrap()
    }
}

/// Signed dyadic `mant * 2^exp` with an arbitrary-width mantissa.
#[derive(Clone, Debug)]
pub struct Wide {
    pub neg: bool,
    pub mant: Big,
    pub exp: i32,
}

impl Wide {
    pub fn zero() -> Self {
        Wide {
            neg: false,
            mant: Big::zero(),
            exp: 0,
        }
    }

    pub fn from_dyadic(mant: i128, exp: i32) -> Self {
        if mant == 0 {
            return Self::zero();
        }
        Wide {
            neg: mant < 0,
            mant: Big::from_u128(mant.unsigned_abs()),
            exp,
        }
    }

    pub fn cmp_val(&self, other: &Self) -> core::cmp::Ordering {
        match (self.mant.is_zero(), other.mant.is_zero()) {
            (true, true) => return core::cmp::Ordering::Equal,
            (true, false) => {
                return if other.neg {
                    core::cmp::Ordering::Greater
                } else {
                    core::cmp::Ordering::Less
                }
            }
            (false, true) => {
                return if self.neg {
                    core::cmp::Ordering::Less
                } else {
                    core::cmp::Ordering::Greater
                }
            }
            _ => {}
        }
        if self.neg != other.neg {
            return if self.neg {
                core::cmp::Ordering::Less
            } else {
                core::cmp::Ordering::Greater
            };
        }
        let mag = cmp_mag(self, other);
        if self.neg {
            mag.reverse()
        } else {
            mag
        }
    }
}

fn cmp_mag(a: &Wide, b: &Wide) -> core::cmp::Ordering {
    let e = a.exp.min(b.exp);
    let am = a.mant.shl_bits((a.exp - e) as u32);
    let bm = b.mant.shl_bits((b.exp - e) as u32);
    am.cmp_limbs(&bm)
}

/// Absolute difference `|a - b|` as `(magnitude, exp)` meaning `magnitude * 2^exp`.
pub fn abs_diff(a: &Wide, b: &Wide) -> (Big, i32) {
    if a.mant.is_zero() && b.mant.is_zero() {
        return (Big::zero(), 0);
    }
    let e = match (a.mant.is_zero(), b.mant.is_zero()) {
        (true, false) => b.exp,
        (false, true) => a.exp,
        _ => a.exp.min(b.exp),
    };
    let aw = if a.mant.is_zero() {
        Big::zero()
    } else {
        a.mant.shl_bits((a.exp - e) as u32)
    };
    let bw = if b.mant.is_zero() {
        Big::zero()
    } else {
        b.mant.shl_bits((b.exp - e) as u32)
    };
    // signed subtract
    let (an, bn) = (a.neg && !a.mant.is_zero(), b.neg && !b.mant.is_zero());
    let mag = if an == bn {
        if aw.cmp_limbs(&bw) == core::cmp::Ordering::Greater {
            aw.sub(&bw)
        } else {
            bw.sub(&aw)
        }
    } else {
        aw.add(&bw)
    };
    (mag, e)
}

/// `mag * 2^exp <= bp / 10^bk` exactly.
pub fn mag_le_decimal(mag: &Big, exp: i32, bp: u128, bk: u32) -> bool {
    if mag.is_zero() {
        return true;
    }
    let bp_b = Big::from_u128(bp);
    if exp >= 0 {
        let lhs = mag.shl_bits(exp as u32).mul_pow10(bk);
        lhs.cmp_limbs(&bp_b) != core::cmp::Ordering::Greater
    } else {
        let lhs = mag.mul_pow10(bk);
        let rhs = bp_b.shl_bits((-exp) as u32);
        lhs.cmp_limbs(&rhs) != core::cmp::Ordering::Greater
    }
}

/// Render `mag * 2^exp` as a reduced `p/q` fraction.
pub fn fmt_mag_frac(mag: &Big, exp: i32) -> String {
    if mag.is_zero() {
        return "0/1".into();
    }
    let (mut num, mut den) = if exp >= 0 {
        (mag.shl_bits(exp as u32), Big::from_u64(1))
    } else {
        (mag.clone(), Big::from_u64(1).shl_bits((-exp) as u32))
    };
    let g = Big::gcd(num.clone(), den.clone());
    if !g.is_zero() && g.cmp_limbs(&Big::from_u64(1)) == core::cmp::Ordering::Greater {
        num = div_exact(&num, &g);
        den = div_exact(&den, &g);
    }
    format!("{}/{}", num.to_decimal(), den.to_decimal())
}

fn div_exact(n: &Big, d: &Big) -> Big {
    // Binary restoring division; d divides n.
    if d.is_zero() {
        return Big::zero();
    }
    if n.cmp_limbs(d) == core::cmp::Ordering::Less {
        return Big::zero();
    }
    let mut q = Big::zero();
    let mut r = Big::zero();
    for i in (0..n.bit_len()).rev() {
        r = r.shl_bits(1);
        if bit(n, i) {
            r = r.add(&Big::from_u64(1));
        }
        if r.cmp_limbs(d) != core::cmp::Ordering::Less {
            r = r.sub(d);
            q = q.add(&Big::from_u64(1).shl_bits(i as u32));
        }
    }
    q
}

fn bit(n: &Big, i: usize) -> bool {
    let limb = i / 64;
    let off = i % 64;
    n.limbs.get(limb).copied().unwrap_or(0) & (1u64 << off) != 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decimal_and_shift() {
        let a = Big::from_u64(1).shl_bits(10);
        assert_eq!(a.to_decimal(), "1024");
        let (q, r) = a.divmod_u64(10);
        assert_eq!(q.to_decimal(), "102");
        assert_eq!(r, 4);
    }

    #[test]
    fn gcd_and_frac() {
        let mag = Big::from_u64(1);
        assert_eq!(fmt_mag_frac(&mag, -23), "1/8388608");
        assert!(mag_le_decimal(&mag, -23, 1, 6)); // 2^-23 <= 1e-6
        assert!(!mag_le_decimal(&mag, -23, 1, 7)); // 2^-23 > 1e-7
    }
}
