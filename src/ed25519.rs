//! Vendored Ed25519 (RFC 8032), pure safe Rust, zero third-party crates.
//!
//! Sign and verify are the RFC 8032 algorithms. Field arithmetic is
//! schoolbook over 4×u64 limbs modulo 2^255-19. This module is compiled
//! only with the `sig` feature.

use crate::sha512::sha512;

const P: [u64; 4] = [
    0xffffffffffffffed,
    0xffffffffffffffff,
    0xffffffffffffffff,
    0x7fffffffffffffff,
];

/// Group order L = 2^252 + 27742317777372353535851937790883648493.
const L: [u64; 4] = [
    0x5812631a5cf5d3ed,
    0x14def9dea2f79cd6,
    0x0000000000000000,
    0x1000000000000000,
];

/// d = -121665/121666 mod p.
const D: Fe = Fe([
    0x75eb4dca135978a3,
    0x00700a4d4141d8ab,
    0x8cc740797779e898,
    0x52036cee2b6ffe73,
]);

/// 2*d mod p.
const D2: Fe = Fe([
    0xebd69b9426b2f159,
    0x00e0149a8283b156,
    0x198e80f2eef3d130,
    0x2406d9dc56dffce7,
]);

/// sqrt(-1) mod p.
const I: Fe = Fe([
    0xc4ee1b274a0ea0b0,
    0x2f431806ad2fe478,
    0x2b4d00993dfbd7a7,
    0x2b8324804fc1df0b,
]);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Fe([u64; 4]);

impl Fe {
    const ZERO: Fe = Fe([0, 0, 0, 0]);
    const ONE: Fe = Fe([1, 0, 0, 0]);

    fn from_bytes(b: &[u8; 32]) -> Fe {
        let mut t = [0u64; 4];
        for i in 0..4 {
            t[i] = u64::from_le_bytes(b[8 * i..8 * i + 8].try_into().unwrap());
        }
        t[3] &= 0x7fffffffffffffff;
        Fe(t).reduce_once()
    }

    fn to_bytes(self) -> [u8; 32] {
        let r = self.reduce_once();
        let mut out = [0u8; 32];
        for i in 0..4 {
            out[8 * i..8 * i + 8].copy_from_slice(&r.0[i].to_le_bytes());
        }
        out
    }

    fn reduce_once(self) -> Fe {
        if ge4(&self.0, &P) {
            Fe(sub4(&self.0, &P))
        } else {
            self
        }
    }

    fn add(self, o: Fe) -> Fe {
        let (s, c) = add4(&self.0, &o.0);
        let mut t = s;
        if c {
            // 2^256 ≡ 38 mod p
            let (s2, c2) = add4(&t, &[38, 0, 0, 0]);
            t = s2;
            if c2 {
                let (s3, _) = add4(&t, &[38, 0, 0, 0]);
                t = s3;
            }
        }
        Fe(t).reduce_once()
    }

    fn sub(self, o: Fe) -> Fe {
        if ge4(&self.0, &o.0) {
            Fe(sub4(&self.0, &o.0))
        } else {
            let t = sub4(&o.0, &self.0);
            Fe(sub4(&P, &t)).reduce_once()
        }
    }

    fn neg(self) -> Fe {
        if self == Fe::ZERO {
            self
        } else {
            Fe(sub4(&P, &self.reduce_once().0))
        }
    }

    fn mul(self, o: Fe) -> Fe {
        let prod = mul4(&self.0, &o.0);
        Fe::reduce512(&prod)
    }

    fn sq(self) -> Fe {
        self.mul(self)
    }

    fn reduce512(t: &[u64; 8]) -> Fe {
        // Fold high 256 bits: 2^256 ≡ 38 (mod p).
        let mut acc = [0u128; 5];
        for i in 0..4 {
            acc[i] = t[i] as u128;
        }
        for i in 0..4 {
            let hi = t[4 + i] as u128;
            // add hi * 38 into acc[i..]
            let mut carry = hi * 38;
            let mut j = i;
            while carry != 0 && j < 5 {
                let s = acc[j] + (carry & 0xffffffffffffffff);
                acc[j] = s & 0xffffffffffffffff;
                carry = (carry >> 64) + (s >> 64);
                j += 1;
            }
        }
        // Fold any bits at/above 2^256 again (acc[4]).
        let mut guard = 0;
        while acc[4] != 0 && guard < 4 {
            let hi = acc[4];
            acc[4] = 0;
            let mut carry = hi * 38;
            let mut j = 0;
            while carry != 0 && j < 5 {
                let s = acc[j] + (carry & 0xffffffffffffffff);
                acc[j] = s & 0xffffffffffffffff;
                carry = (carry >> 64) + (s >> 64);
                j += 1;
            }
            guard += 1;
        }
        let mut out = [0u64; 4];
        for i in 0..4 {
            out[i] = acc[i] as u64;
        }
        // acc[4] should be 0; if a residual remains, fold once more via 2^256≡38.
        if acc[4] != 0 {
            let extra = acc[4] * 38;
            let (s, c) = add4(&out, &[extra as u64, (extra >> 64) as u64, 0, 0]);
            out = s;
            if c {
                let (s2, _) = add4(&out, &[38, 0, 0, 0]);
                out = s2;
            }
        }
        // 2^255 may still be set in bit 255 of out[3]; fold 2^255 ≡ 19.
        if out[3] >> 63 != 0 {
            out[3] &= 0x7fffffffffffffff;
            let (s, c) = add4(&out, &[19, 0, 0, 0]);
            out = s;
            if c {
                let (s2, _) = add4(&out, &[38, 0, 0, 0]);
                out = s2;
            }
        }
        Fe(out).reduce_once().reduce_once()
    }

    fn pow(self, exp: &[u64; 4]) -> Fe {
        let mut r = Fe::ONE;
        let mut b = self;
        for i in 0..256 {
            if (exp[i / 64] >> (i % 64)) & 1 == 1 {
                r = r.mul(b);
            }
            b = b.sq();
        }
        r
    }

    fn invert(self) -> Fe {
        // p-2
        let p2 = [
            0xffffffffffffffeb,
            0xffffffffffffffff,
            0xffffffffffffffff,
            0x7fffffffffffffff,
        ];
        self.pow(&p2)
    }

    fn is_zero(self) -> bool {
        self.reduce_once() == Fe::ZERO
    }

    fn is_negative(self) -> bool {
        (self.reduce_once().0[0] & 1) == 1
    }
}

fn add4(a: &[u64; 4], b: &[u64; 4]) -> ([u64; 4], bool) {
    let mut out = [0u64; 4];
    let mut c = 0u128;
    for i in 0..4 {
        let s = a[i] as u128 + b[i] as u128 + c;
        out[i] = s as u64;
        c = s >> 64;
    }
    (out, c != 0)
}

fn sub4(a: &[u64; 4], b: &[u64; 4]) -> [u64; 4] {
    let mut out = [0u64; 4];
    let mut borrow = 0i128;
    for i in 0..4 {
        let mut s = a[i] as i128 - b[i] as i128 - borrow;
        if s < 0 {
            s += 1i128 << 64;
            borrow = 1;
        } else {
            borrow = 0;
        }
        out[i] = s as u64;
    }
    out
}

fn ge4(a: &[u64; 4], b: &[u64; 4]) -> bool {
    for i in (0..4).rev() {
        if a[i] > b[i] {
            return true;
        }
        if a[i] < b[i] {
            return false;
        }
    }
    true
}

fn mul4(a: &[u64; 4], b: &[u64; 4]) -> [u64; 8] {
    let mut out = [0u64; 8];
    for (i, &ai) in a.iter().enumerate() {
        let mut carry = 0u128;
        for (j, &bj) in b.iter().enumerate() {
            let idx = i + j;
            let s = out[idx] as u128 + (ai as u128) * (bj as u128) + carry;
            out[idx] = s as u64;
            carry = s >> 64;
        }
        let mut k = i + 4;
        let mut c = carry;
        while c != 0 && k < 8 {
            let s = out[k] as u128 + c;
            out[k] = s as u64;
            c = s >> 64;
            k += 1;
        }
    }
    out
}

fn sc_reduce64(hash: &[u8; 64]) -> [u8; 32] {
    // Interpret hash as little-endian 512-bit integer, reduce mod L.
    let mut n = [0u64; 8];
    for i in 0..8 {
        n[i] = u64::from_le_bytes(hash[8 * i..8 * i + 8].try_into().unwrap());
    }
    let r = rem8_mod_l(&n);
    let mut out = [0u8; 32];
    for i in 0..4 {
        out[8 * i..8 * i + 8].copy_from_slice(&r[i].to_le_bytes());
    }
    out
}

fn rem8_mod_l(n: &[u64; 8]) -> [u64; 4] {
    // Binary long division remainder.
    let mut rem = [0u64; 5];
    for bit in (0..512).rev() {
        // rem <<= 1
        let mut carry = 0u64;
        for limb in rem.iter_mut() {
            let new_carry = *limb >> 63;
            *limb = (*limb << 1) | carry;
            carry = new_carry;
        }
        let src = n[bit / 64];
        if (src >> (bit % 64)) & 1 == 1 {
            rem[0] |= 1;
        }
        if ge5_l(&rem) {
            rem = sub5_l(&rem);
        }
    }
    [rem[0], rem[1], rem[2], rem[3]]
}

fn ge5_l(r: &[u64; 5]) -> bool {
    if r[4] != 0 {
        return true;
    }
    ge4(&[r[0], r[1], r[2], r[3]], &L)
}

fn sub5_l(r: &[u64; 5]) -> [u64; 5] {
    let mut out = [0u64; 5];
    let mut borrow = 0i128;
    let lb = [L[0], L[1], L[2], L[3], 0];
    for i in 0..5 {
        let mut s = r[i] as i128 - lb[i] as i128 - borrow;
        if s < 0 {
            s += 1i128 << 64;
            borrow = 1;
        } else {
            borrow = 0;
        }
        out[i] = s as u64;
    }
    out
}

fn sc_lt_l(s: &[u8; 32]) -> bool {
    let mut t = [0u64; 4];
    for i in 0..4 {
        t[i] = u64::from_le_bytes(s[8 * i..8 * i + 8].try_into().unwrap());
    }
    !ge4(&t, &L)
}

fn sc_muladd(a: &[u8; 32], b: &[u8; 32], c: &[u8; 32]) -> [u8; 32] {
    // (a*b + c) mod L. a,b,c already < L (or reduced).
    let mut aa = [0u64; 4];
    let mut bb = [0u64; 4];
    let mut cc = [0u64; 4];
    for i in 0..4 {
        aa[i] = u64::from_le_bytes(a[8 * i..8 * i + 8].try_into().unwrap());
        bb[i] = u64::from_le_bytes(b[8 * i..8 * i + 8].try_into().unwrap());
        cc[i] = u64::from_le_bytes(c[8 * i..8 * i + 8].try_into().unwrap());
    }
    let prod = mul4(&aa, &bb);
    let mut sum = [0u64; 8];
    let mut carry = 0u128;
    for i in 0..4 {
        let s = prod[i] as u128 + cc[i] as u128 + carry;
        sum[i] = s as u64;
        carry = s >> 64;
    }
    for i in 4..8 {
        let s = prod[i] as u128 + carry;
        sum[i] = s as u64;
        carry = s >> 64;
    }
    let r = rem8_mod_l(&sum);
    let mut out = [0u8; 32];
    for i in 0..4 {
        out[8 * i..8 * i + 8].copy_from_slice(&r[i].to_le_bytes());
    }
    out
}

fn clamp(mut h: [u8; 32]) -> [u8; 32] {
    h[0] &= 248;
    h[31] &= 127;
    h[31] |= 64;
    h
}

#[derive(Clone, Copy)]
struct Point {
    x: Fe,
    y: Fe,
    z: Fe,
    t: Fe,
}

impl Point {
    fn identity() -> Self {
        Point {
            x: Fe::ZERO,
            y: Fe::ONE,
            z: Fe::ONE,
            t: Fe::ZERO,
        }
    }

    fn add(self, o: Point) -> Point {
        // Hisil–Wong–Carter–Dawson extended coordinates, a = -1.
        let a = self.y.sub(self.x).mul(o.y.sub(o.x));
        let b = self.y.add(self.x).mul(o.y.add(o.x));
        let c = self.t.mul(D2).mul(o.t);
        let d = self.z.mul(o.z).add(self.z.mul(o.z));
        let e = b.sub(a);
        let f = d.sub(c);
        let g = d.add(c);
        let h = b.add(a);
        Point {
            x: e.mul(f),
            y: g.mul(h),
            z: f.mul(g),
            t: e.mul(h),
        }
    }

    fn double(self) -> Point {
        self.add(self)
    }

    fn scalarmul(self, s: &[u8; 32]) -> Point {
        let mut r = Point::identity();
        for i in (0..256).rev() {
            r = r.double();
            if (s[i / 8] >> (i % 8)) & 1 == 1 {
                r = r.add(self);
            }
        }
        r
    }

    fn compress(self) -> [u8; 32] {
        let zinv = self.z.invert();
        let x = self.x.mul(zinv);
        let y = self.y.mul(zinv);
        let mut out = y.to_bytes();
        if x.is_negative() {
            out[31] |= 0x80;
        }
        out
    }

    fn equals(self, o: Point) -> bool {
        // x1/z1 == x2/z2 and y1/z1 == y2/z2
        let x1z2 = self.x.mul(o.z);
        let x2z1 = o.x.mul(self.z);
        let y1z2 = self.y.mul(o.z);
        let y2z1 = o.y.mul(self.z);
        x1z2 == x2z1 && y1z2 == y2z1
    }
}

fn base_point() -> Point {
    let mut yb = [0x66u8; 32];
    yb[0] = 0x58;
    decode_point(&yb).expect("base point")
}

fn decode_point(s: &[u8; 32]) -> Option<Point> {
    let sign = s[31] >> 7;
    let y = Fe::from_bytes(s);
    // Reject non-canonical y (high bit already stripped; check y < p by re-encode).
    let mut y_bytes = *s;
    y_bytes[31] &= 0x7f;
    if y.to_bytes() != y_bytes && {
        // from_bytes masks the high bit; compare the 255-bit encoding.
        let enc = y.to_bytes();
        enc != y_bytes
    } {
        return None;
    }
    let y2 = y.sq();
    let u = y2.sub(Fe::ONE);
    let v = D.mul(y2).add(Fe::ONE);
    let vinv = v.invert();
    let x2 = u.mul(vinv);
    let mut x = x2.pow(&[
        0xfffffffffffffffe,
        0xffffffffffffffff,
        0xffffffffffffffff,
        0x0fffffffffffffff,
    ]); // (p+3)/8
    if x.sq().sub(x2).is_zero() {
        // ok
    } else {
        x = x.mul(I);
        if !x.sq().sub(x2).is_zero() {
            return None;
        }
    }
    if x.is_zero() && sign == 1 {
        return None;
    }
    if (x.is_negative() as u8) != sign {
        x = x.neg();
    }
    Some(Point {
        x,
        y,
        z: Fe::ONE,
        t: x.mul(y),
    })
}

/// Derive the 32-byte public key from a 32-byte secret seed.
pub fn public_key(secret: &[u8; 32]) -> [u8; 32] {
    let h = sha512(secret);
    let mut a = [0u8; 32];
    a.copy_from_slice(&h[..32]);
    let a = clamp(a);
    base_point().scalarmul(&a).compress()
}

/// RFC 8032 Ed25519 sign. Returns the 64-byte signature.
pub fn sign(secret: &[u8; 32], msg: &[u8]) -> [u8; 64] {
    let h = sha512(secret);
    let mut a_bytes = [0u8; 32];
    a_bytes.copy_from_slice(&h[..32]);
    let prefix = &h[32..];
    let a = clamp(a_bytes);
    let pk = base_point().scalarmul(&a).compress();

    let mut r_in = Vec::with_capacity(32 + msg.len());
    r_in.extend_from_slice(prefix);
    r_in.extend_from_slice(msg);
    let r = sc_reduce64(&sha512(&r_in));
    let rr = base_point().scalarmul(&r).compress();

    let mut k_in = Vec::with_capacity(64 + msg.len());
    k_in.extend_from_slice(&rr);
    k_in.extend_from_slice(&pk);
    k_in.extend_from_slice(msg);
    let k = sc_reduce64(&sha512(&k_in));
    let s = sc_muladd(&k, &a, &r);

    let mut sig = [0u8; 64];
    sig[..32].copy_from_slice(&rr);
    sig[32..].copy_from_slice(&s);
    sig
}

/// RFC 8032 Ed25519 verify. Returns true iff the signature is valid.
pub fn verify(pk: &[u8; 32], msg: &[u8], sig: &[u8; 64]) -> bool {
    let mut r_bytes = [0u8; 32];
    r_bytes.copy_from_slice(&sig[..32]);
    let mut s_bytes = [0u8; 32];
    s_bytes.copy_from_slice(&sig[32..]);
    if !sc_lt_l(&s_bytes) {
        return false;
    }
    let Some(a) = decode_point(pk) else {
        return false;
    };
    let Some(r) = decode_point(&r_bytes) else {
        return false;
    };
    let mut k_in = Vec::with_capacity(64 + msg.len());
    k_in.extend_from_slice(&r_bytes);
    k_in.extend_from_slice(pk);
    k_in.extend_from_slice(msg);
    let k = sc_reduce64(&sha512(&k_in));
    let sb = base_point().scalarmul(&s_bytes);
    let ka = a.scalarmul(&k);
    let rhs = r.add(ka);
    sb.equals(rhs)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    struct RfcVec {
        name: &'static str,
        sk: &'static str,
        pk: &'static str,
        msg: &'static str,
        sig: &'static str,
    }

    include!("ed25519_rfc8032.inc.rs");

    #[test]
    fn rfc8032_all_vectors() {
        let mut pass = 0usize;
        for v in RFC8032 {
            let sk_v = unhex(v.sk);
            let pk_v = unhex(v.pk);
            let msg = unhex(v.msg);
            let sig_v = unhex(v.sig);
            let mut sk = [0u8; 32];
            sk.copy_from_slice(&sk_v);
            let mut pk = [0u8; 32];
            pk.copy_from_slice(&pk_v);
            let mut sig = [0u8; 64];
            sig.copy_from_slice(&sig_v);
            let got_pk = public_key(&sk);
            let got_sig = sign(&sk, &msg);
            let ok = got_pk == pk && got_sig == sig && verify(&pk, &msg, &sig);
            if ok {
                pass += 1;
            } else {
                eprintln!(
                    "RFC 8032 vector {} FAIL pk_match={} sig_match={} verify={}",
                    v.name,
                    got_pk == pk,
                    got_sig == sig,
                    verify(&pk, &msg, &sig)
                );
            }
        }
        println!("rfc8032_ed25519 {pass}/{}", RFC8032.len());
        assert_eq!(pass, RFC8032.len());
        assert_eq!(RFC8032.len(), 5);
    }
}
