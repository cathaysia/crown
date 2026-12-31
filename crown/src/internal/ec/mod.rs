//! Short-Weierstrass elliptic curves: compile-time fixed-width constant-time
//! stack arithmetic (`field`) plus legacy [`Bn`](crate::internal::bn::Bn)
//! Jacobian helpers gated on `feature = "alloc"`.
//!
//! P-256, P-384, P-521 (FIPS 186-4 D.1.2.3–D.1.2.5) and SM2-P-256 (GM/T 0003.5).

pub(crate) mod field;

#[cfg(any(crown_x86_64_asm_exp, crown_aarch64_asm_exp))]
pub mod nistz256;

/// Supported curve identifiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum CurveId {
    /// NIST P-256 (`secp256r1`).
    P256,
    /// NIST P-384 (`secp384r1`).
    P384,
    /// NIST P-521 (`secp521r1`).
    P521,
}

impl core::fmt::Display for CurveId {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            CurveId::P256 => "P-256",
            CurveId::P384 => "P-384",
            CurveId::P521 => "P-521",
        })
    }
}

impl core::str::FromStr for CurveId {
    type Err = &'static str;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "P-256" | "secp256r1" => Ok(CurveId::P256),
            "P-384" | "secp384r1" => Ok(CurveId::P384),
            "P-521" | "secp521r1" => Ok(CurveId::P521),
            _ => Err("unknown curve"),
        }
    }
}

impl CurveId {
    /// Coordinate / scalar width in bytes (32 for P-256, 48 for P-384, 66 for P-521).
    pub const fn field_bytes(self) -> usize {
        match self {
            CurveId::P256 => 32,
            CurveId::P384 => 48,
            CurveId::P521 => 66,
        }
    }
}

#[cfg(feature = "alloc")]
#[allow(dead_code)]
mod bn_ec {
    #[cfg(any(crown_x86_64_asm_exp, crown_aarch64_asm_exp))]
    use super::nistz256;
    use super::CurveId;
    use crate::error::{CryptoError, CryptoResult};
    use crate::internal::bn::{Bn, Montgomery};
    use alloc::string::String;
    use alloc::vec;
    use alloc::vec::Vec;
    use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};
    use zeroize::Zeroize;

    /// Curve parameters: `y^2 = x^3 + a x + b (mod p)`, base point `(gx, gy)` of order `n`.
    #[derive(Debug, Clone)]
    pub struct Curve {
        pub p: Bn,
        pub a: Bn,
        pub b: Bn,
        pub gx: Bn,
        pub gy: Bn,
        pub n: Bn,
        /// Montgomery context over `p`; the field helpers run every product
        /// through it instead of falling back to `mul + divrem`.
        mont: crate::internal::bn::Montgomery,
        /// Curve coefficient `a` in Montgomery form (a = -3 for the NIST curves).
        /// For P-521 (`fast_field`) it holds the plain value instead.
        a_mont: Bn,
        /// Field-domain one (`R mod p` for Montgomery curves, plain `1` for P-521).
        one_m: Fe,
        /// P-521's prime is 2^521 - 1: field products fold by shifts, and the
        /// Jacobian layer runs in the plain (non-Montgomery) domain.
        fast_field: bool,
    }

    fn hex_to_bytes(s: &str) -> Vec<u8> {
        let s: String = s.chars().filter(|c| c.is_ascii_hexdigit()).collect();
        assert!(s.len().is_multiple_of(2), "odd hex length");
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex digit"))
            .collect()
    }

    fn bn_hex(s: &str) -> Bn {
        Bn::from_be_bytes(&hex_to_bytes(s))
    }

    /// Construct curve parameters by id.
    /// P-256 from FIPS 186-4 D.1.2.3, P-384 from D.1.2.4, P-521 from D.1.2.5.
    pub fn curve(id: CurveId) -> Curve {
        match id {
            // secp256r1, FIPS 186-4 D.1.2.3.
            CurveId::P256 => Curve::from_parts(
                bn_hex("FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF"),
                bn_hex("FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFC"),
                bn_hex("5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B"),
                bn_hex("6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296"),
                bn_hex("4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5"),
                bn_hex("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551"),
            ),
            // secp384r1 / P-384, FIPS 186-4 D.1.2.4.
            CurveId::P384 => Curve::from_parts(
                bn_hex(
                    "FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFE
                 FFFFFFFF 00000000 00000000 FFFFFFFF",
                ),
                bn_hex(
                    "FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFE
                 FFFFFFFF 00000000 00000000 FFFFFFFC",
                ),
                bn_hex(
                    "B3312FA7 E23EE7E4 988E056B E3F82D19 181D9C6E FE814112 0314088F 5013875A
                 C656398D 8A2ED19D 2A85C8ED D3EC2AEF",
                ),
                bn_hex(
                    "AA87CA22 BE8B0537 8EB1C71E F320AD74 6E1D3B62 8BA79B98 59F741E0 82542A38
                 5502F25D BF55296C 3A545E38 72760AB7",
                ),
                bn_hex(
                    "3617DE4A 96262C6F 5D9E98BF 9292DC29 F8F41DBD 289A147C E9DA3113 B5F0B8C0
                 0A60B1CE 1D7E819D 7A431D7C 90EA0E5F",
                ),
                bn_hex(
                    "FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF C7634D81 F4372DDF
                 581A0DB2 48B0A77A ECEC196A CCC52973",
                ),
            ),
            // secp521r1 / P-521, FIPS 186-4 D.1.2.5. Field prime is 2^521 - 1.
            CurveId::P521 => {
                let mut c = Curve::from_parts(
                    bn_hex(
                        "01FFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF
                 FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF
                 FFFF",
                    ),
                    bn_hex(
                        "01FFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF
                 FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF
                 FFFC",
                    ),
                    bn_hex(
                        "0051953E B9618E1C 9A1F929A 21A0B685 40EEA2DA 725B99B3 15F3B8B4 89918EF1
                 09E15619 3951EC7E 937B1652 C0BD3BB1 BF073573 DF883D2C 34F1EF45 1FD46B50
                 3F00",
                    ),
                    bn_hex(
                        "00C6858E 06B70404 E9CD9E3E CB662395 B4429C64 8139053F B521F828 AF606B4D
                 3DBAA14B 5E77EFE7 5928FE1D C127A2FF A8DE3348 B3C1856A 429BF97E 7E31C2E5
                 BD66",
                    ),
                    bn_hex(
                        "01183929 6A789A3B C0045C8A 5FB42C7D 1BD998F5 4449579B 446817AF BD17273E
                 662C97EE 72995EF4 2640C550 B9013FAD 0761353C 7086A272 C24088BE 94769FD1
                 6650",
                    ),
                    bn_hex(
                        "01FFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF
                 FFFA5186 8783BF2F 966B7FCC 0148F709 A5D03BB5 C9B8899C 47AEBB6F B71E9138
                 6409",
                    ),
                );
                // Fast field: plain-domain shifted folding, so `a` and `1` stay plain.
                c.fast_field = true;
                c.a_mont = c.a.clone();
                c.one_m = fe_zero();
                c.one_m[0] = 1;
                c
            }
        }
    }

    impl Curve {
        /// Assemble a curve from raw parameters and prepare its Montgomery
        /// field context (used by curves defined outside this module, e.g. SM2).
        pub fn from_parts(p: Bn, a: Bn, b: Bn, gx: Bn, gy: Bn, n: Bn) -> Curve {
            let mont = Montgomery::new(&p).expect("curve prime is odd");
            let a_mont = mont.to_mont(&a);
            let one_m = fe_from_bn(&mont.to_mont(&Bn::one()), p.limbs.len());
            Curve {
                mont,
                a_mont,
                one_m,
                p,
                a,
                b,
                gx,
                gy,
                n,
                fast_field: false,
            }
        }
    }

    /// Byte length of field elements / coordinates for `c` (32 / 48 / 66).
    pub fn field_bytes(c: &Curve) -> usize {
        c.p.bit_len().div_ceil(8)
    }

    /// Affine point on the curve; `infinity` is the point at infinity.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Point {
        pub x: Bn,
        pub y: Bn,
        pub infinity: bool,
    }

    /// Fixed-width field element: `s` limbs of `p` in little-endian order,
    /// Montgomery form (value * R mod p) inside the Jacobian layer. The width
    /// covers P-521 (9 limbs) plus one guard word; limbs at and above `s` stay
    /// zero.
    const FE_LIMBS: usize = 10;
    type Fe = [u64; FE_LIMBS];

    /// Jacobian projective point over [`Fe`]: `(X : Y : Z)`.
    #[derive(Clone, Copy)]
    struct Jac {
        x: Fe,
        y: Fe,
        z: Fe,
    }

    impl Zeroize for Jac {
        fn zeroize(&mut self) {
            self.x.zeroize();
            self.y.zeroize();
            self.z.zeroize();
        }
    }

    fn fe_zero() -> Fe {
        [0u64; FE_LIMBS]
    }

    /// Constant-time check for `v == 0` over the active `s` limbs.
    fn fe_is_zero(v: &Fe, s: usize) -> Choice {
        let mut acc = 0u64;
        for &limb in &v[..s] {
            acc |= limb;
        }
        acc.ct_eq(&0u64)
    }

    /// Constant-time select: returns `b` when `choice` is true, `a` otherwise.
    fn fe_ct_select(a: &Fe, b: &Fe, choice: Choice) -> Fe {
        let mut out = fe_zero();
        for i in 0..FE_LIMBS {
            out[i] = u64::conditional_select(&a[i], &b[i], choice);
        }
        out
    }

    fn fe_from_bn(v: &Bn, s: usize) -> Fe {
        let mut r = fe_zero();
        for (i, &x) in v.limbs.iter().take(s).enumerate() {
            r[i] = x;
        }
        r
    }

    fn fe_to_bn(v: &Fe, s: usize) -> Bn {
        let mut bn = Bn {
            limbs: alloc::vec::Vec::from(&v[..s]),
        };
        bn.normalize();
        bn
    }

    fn p_limbs(c: &Curve) -> Fe {
        fe_from_bn(&c.p, c.p.limbs.len())
    }

    /// Enter the Jacobian field domain. Montgomery form for the generic path;
    /// the plain value for P-521's fast field.
    fn fe_to_mont(v: &Bn, c: &Curve) -> Fe {
        if c.fast_field {
            fe_from_bn(&v.modulus(&c.p), c.p.limbs.len())
        } else {
            fe_from_bn(&c.mont.to_mont(v), c.p.limbs.len())
        }
    }

    /// Field-domain one (R mod p, or plain 1 for the fast field).
    fn fe_one_m(c: &Curve) -> Fe {
        c.one_m
    }

    /// Reduce a raw `(s + 1)`-word value (< 2p) into `out` (< p) in constant time.
    fn fe_finish(raw: &[u64], out: &mut Fe, p: &Fe, s: usize) {
        let mut diff = fe_zero();
        let mut borrow = 0u64;
        for j in 0..s {
            let (d, b1) = raw[j].overflowing_sub(p[j]);
            let (d, b2) = d.overflowing_sub(borrow);
            borrow = (b1 as u64) | (b2 as u64);
            diff[j] = d;
        }
        // raw >= p iff the high word is non-zero or subtracting p produced no borrow.
        let ge = (!raw[s].ct_eq(&0u64)) | borrow.ct_eq(&0u64);
        *out = fe_zero();
        for j in 0..s {
            out[j] = u64::conditional_select(&raw[j], &diff[j], ge);
        }
    }

    /// Field multiplication into `out` (< p). Allocation-free.
    fn fe_mul(a: &Fe, b: &Fe, out: &mut Fe, c: &Curve, scratch: &mut [u64; 2 * FE_LIMBS + 1]) {
        if c.fast_field {
            p521_fe_mul(a, b, out);
        } else {
            let s = c.p.limbs.len();
            c.mont.mont_mul_core(&a[..s], &b[..s], scratch);
            let p = p_limbs(c);
            fe_finish(&scratch[s..2 * s + 1], out, &p, s);
        }
    }

    /// Constant-time modular inversion `z^(p - 2) mod p` in the active field
    /// domain (Montgomery form for generic curves, plain domain for P-521).
    ///
    /// Exponentiates by the public prime constant `p - 2` using constant-time
    /// `fe_mul`. Returns zero when `z` is zero.
    fn fe_inv(z: &Fe, c: &Curve) -> Fe {
        let exp = c.p.sub(&Bn::from_u64(2)).expect("curve prime >= 3");
        let mut scratch = [0u64; 2 * FE_LIMBS + 1];
        let mut acc = fe_one_m(c);
        let mut tmp = fe_zero();
        for i in (0..exp.bit_len()).rev() {
            fe_mul(&acc, &acc, &mut tmp, c, &mut scratch);
            acc = tmp;
            if exp.bit(i) {
                fe_mul(&acc, z, &mut tmp, c, &mut scratch);
                acc = tmp;
            }
        }
        scratch.zeroize();
        tmp.zeroize();
        acc
    }

    /// P-521 field multiply, plain domain: `p = 2^521 - 1` folds every product
    /// past 521 bits straight back onto the low end (`2^521 ≡ 1`), replacing
    /// the generic CIOS reduction with a fixed-iteration constant-time fold.
    fn p521_fe_mul(a: &Fe, b: &Fe, out: &mut Fe) {
        debug_assert!(a[8] <= 0x1ff && a[9] == 0 && b[8] <= 0x1ff && b[9] == 0);
        // Row-wise schoolbook into 18 limbs with u128 accumulators.
        // Before row `i`, `v[i + 9..]` is all zero and `carry < 2^64`, so the
        // row carry lands directly in `v[i + 9]` with no propagation loop.
        let mut v = [0u64; 18];
        for i in 0..9 {
            let ai = a[i] as u128;
            let mut carry: u128 = 0;
            for j in 0..9 {
                let cur = v[i + j] as u128 + ai * (b[j] as u128) + carry;
                v[i + j] = cur as u64;
                carry = cur >> 64;
            }
            v[i + 9] = carry as u64;
        }

        // Split P = a * b (< 2^1042) at bit 521: P = L + H * 2^521 with L, H < 2^521.
        let mut h = [0u64; 9];
        for i in 0..9 {
            h[i] = (v[8 + i] >> 9) | (v[9 + i] << 55);
        }
        let mut t = [0u64; 9];
        t[..8].copy_from_slice(&v[..8]);
        t[8] = v[8] & 0x1ff;

        // Fold 1: T1 = L + H < 2^522 (t[8] <= 0x3ff, no carry out of limb 8).
        let mut carry = 0u64;
        for i in 0..9 {
            let (s1, o1) = t[i].overflowing_add(h[i]);
            let (s2, o2) = s1.overflowing_add(carry);
            t[i] = s2;
            carry = (o1 as u64) | (o2 as u64);
        }
        debug_assert_eq!(carry, 0);

        // Fold 2: fold bits >= 521 (at most 1) back into limb 0 -> T2 <= 2^521.
        let mut carry = t[8] >> 9;
        t[8] &= 0x1ff;
        for limb in t.iter_mut() {
            let (s, o) = limb.overflowing_add(carry);
            *limb = s;
            carry = o as u64;
        }
        debug_assert_eq!(carry, 0);

        // Fold 3: fold any carry past bit 521 -> T3 in [0, 2^521 - 1] = [0, p].
        let mut carry = t[8] >> 9;
        t[8] &= 0x1ff;
        for limb in t.iter_mut() {
            let (s, o) = limb.overflowing_add(carry);
            *limb = s;
            carry = o as u64;
        }
        debug_assert_eq!(carry, 0);

        // Constant-time reduction of p = 2^521 - 1 (all ones) to 0.
        let is_p = t[8].ct_eq(&0x1ff)
            & t[0].ct_eq(&u64::MAX)
            & t[1].ct_eq(&u64::MAX)
            & t[2].ct_eq(&u64::MAX)
            & t[3].ct_eq(&u64::MAX)
            & t[4].ct_eq(&u64::MAX)
            & t[5].ct_eq(&u64::MAX)
            & t[6].ct_eq(&u64::MAX)
            & t[7].ct_eq(&u64::MAX);
        *out = fe_zero();
        for i in 0..9 {
            out[i] = u64::conditional_select(&t[i], &0u64, is_p);
        }
    }

    /// `a + b (mod p)` for Montgomery-form `a, b < p`.
    fn fe_add(a: &Fe, b: &Fe, out: &mut Fe, p: &Fe, s: usize) {
        let mut sum = [0u64; FE_LIMBS + 1];
        let mut carry = 0u64;
        for j in 0..s {
            let (v, c1) = a[j].overflowing_add(b[j]);
            let (v, c2) = v.overflowing_add(carry);
            sum[j] = v;
            carry = (c1 as u64) | (c2 as u64);
        }
        sum[s] = carry;
        fe_finish(&sum, out, p, s);
    }

    /// `a - b (mod p)` for Montgomery-form `a, b < p`.
    fn fe_sub(a: &Fe, b: &Fe, out: &mut Fe, p: &Fe, s: usize) {
        // a + p - b in (0, 2p), computed in s + 1 words.
        let mut sum = [0u64; FE_LIMBS + 1];
        let mut carry = 0u64;
        for j in 0..s {
            let (v, c1) = a[j].overflowing_add(p[j]);
            let (v, c2) = v.overflowing_add(carry);
            sum[j] = v;
            carry = (c1 as u64) | (c2 as u64);
        }
        sum[s] = carry;
        let mut borrow = 0u64;
        for j in 0..s {
            let (v, b1) = sum[j].overflowing_sub(b[j]);
            let (v, b2) = v.overflowing_sub(borrow);
            sum[j] = v;
            borrow = (b1 as u64) | (b2 as u64);
        }
        sum[s] = sum[s].wrapping_sub(borrow);
        fe_finish(&sum, out, p, s);
    }

    /// Left-pad to `n` bytes.
    pub fn pad_to(b: &[u8], n: usize) -> Vec<u8> {
        assert!(b.len() <= n, "field element larger than target width");
        let mut out = vec![0u8; n];
        out[n - b.len()..].copy_from_slice(b);
        out
    }

    /// Left-pad to 32 bytes (field elements for P-256).
    fn pad32(b: &[u8]) -> [u8; 32] {
        let mut out = [0u8; 32];
        assert!(b.len() <= 32, "field element larger than 32 bytes");
        out[32 - b.len()..].copy_from_slice(b);
        out
    }

    impl Point {
        /// The point at infinity.
        pub fn infinity() -> Point {
            Point {
                x: Bn::zero(),
                y: Bn::zero(),
                infinity: true,
            }
        }

        pub fn is_infinity(&self) -> bool {
            self.infinity
        }

        /// Affine -> Jacobian (Montgomery form).
        fn to_jac(&self, c: &Curve) -> Jac {
            let one_m = fe_one_m(c);
            if self.infinity {
                Jac {
                    x: one_m,
                    y: one_m,
                    z: fe_zero(),
                }
            } else {
                Jac {
                    x: fe_to_mont(&self.x, c),
                    y: fe_to_mont(&self.y, c),
                    z: one_m,
                }
            }
        }

        /// Jacobian (field domain) -> affine (plain values mod `p`).
        fn from_jac(j: &Jac, c: &Curve) -> Point {
            let s = c.p.limbs.len();
            let is_inf = fe_is_zero(&j.z, s);
            let mut scratch = [0u64; 2 * FE_LIMBS + 1];

            let mut zinv = fe_inv(&j.z, c);
            let mut zinv2 = fe_zero();
            fe_mul(&zinv, &zinv, &mut zinv2, c, &mut scratch);
            let mut zinv3 = fe_zero();
            fe_mul(&zinv2, &zinv, &mut zinv3, c, &mut scratch);
            let mut x = fe_zero();
            fe_mul(&j.x, &zinv2, &mut x, c, &mut scratch);
            let mut y = fe_zero();
            fe_mul(&j.y, &zinv3, &mut y, c, &mut scratch);

            // Leave Montgomery form in constant time; fast-field coordinates are already plain.
            let (mut x_plain, mut y_plain) = if c.fast_field {
                (x, y)
            } else {
                let mut one = fe_zero();
                one[0] = 1;
                let mut xp = fe_zero();
                let mut yp = fe_zero();
                fe_mul(&x, &one, &mut xp, c, &mut scratch);
                fe_mul(&y, &one, &mut yp, c, &mut scratch);
                (xp, yp)
            };

            let pt = Point {
                x: fe_to_bn(&x_plain, s),
                y: fe_to_bn(&y_plain, s),
                infinity: bool::from(is_inf),
            };

            scratch.zeroize();
            zinv.zeroize();
            zinv2.zeroize();
            zinv3.zeroize();
            x.zeroize();
            y.zeroize();
            x_plain.zeroize();
            y_plain.zeroize();

            pt
        }

        /// Check `y^2 = x^3 + a x + b (mod p)` in Montgomery form.
        pub fn is_on_curve(&self, c: &Curve) -> bool {
            if self.infinity {
                return true;
            }
            let s = c.p.limbs.len();
            let p = p_limbs(c);
            let mut scratch = [0u64; 2 * FE_LIMBS + 1];
            let x = fe_to_mont(&self.x.modulus(&c.p), c);
            let y = fe_to_mont(&self.y.modulus(&c.p), c);
            let a = fe_to_mont(&c.a, c);
            let b = fe_to_mont(&c.b, c);
            let mut lhs = fe_zero();
            fe_mul(&y, &y, &mut lhs, c, &mut scratch);
            let mut x2 = fe_zero();
            fe_mul(&x, &x, &mut x2, c, &mut scratch);
            let mut x3 = fe_zero();
            fe_mul(&x2, &x, &mut x3, c, &mut scratch);
            let mut ax = fe_zero();
            fe_mul(&a, &x, &mut ax, c, &mut scratch);
            let mut rhs = fe_zero();
            fe_add(&x3, &ax, &mut rhs, &p, s);
            let mut rhs2 = fe_zero();
            fe_add(&rhs, &b, &mut rhs2, &p, s);
            lhs == rhs2
        }

        /// Point addition on curve `c`.
        pub fn add_with(&self, c: &Curve, o: &Point) -> Point {
            Point::from_jac(&jac_add_ct(&self.to_jac(c), &o.to_jac(c), c), c)
        }

        /// Scalar multiplication `k * self` on curve `c`.
        ///
        /// P-256 uses the nistz256 windowed assembly when the `asm` feature is
        /// on; every other curve uses the portable 4-bit fixed window below.
        pub fn mul_with(&self, c: &Curve, k: &Bn) -> Point {
            #[cfg(any(crown_x86_64_asm_exp, crown_aarch64_asm_exp))]
            if nistz256::driver::is_p256(c) {
                if let Some(point) = nistz256::driver::mul(self, k, &c.n) {
                    return point;
                }
            }
            self.mul_with_soft(c, k)
        }

        /// Constant-time portable scalar multiplication `k * self` on curve `c`
        /// (4-bit fixed window over the public curve order bit length, MSB first).
        pub(crate) fn mul_with_soft(&self, c: &Curve, k: &Bn) -> Point {
            let bits = c.n.bit_len();
            assert!(
                bits > 0 && bits < FE_LIMBS * 64,
                "ec: curve order exceeds fixed scalar width"
            );

            let mut kmod = if c.n.is_odd() {
                k.mod_mul_odd_consttime(&Bn::one(), &c.n)
                    .expect("curve order is odd")
            } else {
                k.modulus(&c.n)
            };
            let mut k_limbs = [0u64; FE_LIMBS];
            for (dst, &src) in k_limbs.iter_mut().zip(kmod.limbs.iter()) {
                *dst = src;
            }
            kmod.zeroize();

            // Constant-time fixed-bit-length scalar masking (Brumley-Tuveri):
            // choose k_eff in {kmod + n, kmod + 2*n} so that bit `bits` is always 1.
            // Because 2^(bits - 1) <= n < 2^bits and 0 <= kmod < n, exactly one of
            // kmod + n and kmod + 2*n lies in [2^bits, 2^(bits + 1)). This ensures
            // the leading window is always non-zero (never looping over infinity
            // intermediates on leading-zero scalars, closing the Minerva timing
            // channel even on CPUs without DIT enabled) while preserving
            // k_eff * self == (k mod n) * self.
            let mut n_limbs = [0u64; FE_LIMBS];
            for (dst, &src) in n_limbs.iter_mut().zip(c.n.limbs.iter()) {
                *dst = src;
            }

            let mut k1 = [0u64; FE_LIMBS];
            let mut carry = 0u64;
            for j in 0..FE_LIMBS {
                let (s1, c1) = k_limbs[j].overflowing_add(n_limbs[j]);
                let (s2, c2) = s1.overflowing_add(carry);
                k1[j] = s2;
                carry = (c1 as u64) | (c2 as u64);
            }

            let mut k2 = [0u64; FE_LIMBS];
            carry = 0;
            for j in 0..FE_LIMBS {
                let (s1, c1) = k1[j].overflowing_add(n_limbs[j]);
                let (s2, c2) = s1.overflowing_add(carry);
                k2[j] = s2;
                carry = (c1 as u64) | (c2 as u64);
            }

            let k1_has_top = (((k1[bits / 64] >> (bits % 64)) & 1) as u8).ct_eq(&1u8);
            for j in 0..FE_LIMBS {
                k_limbs[j] = u64::conditional_select(&k2[j], &k1[j], k1_has_top);
            }
            k1.zeroize();
            k2.zeroize();
            n_limbs.zeroize();

            let mut self_jac = self.to_jac(c);
            let inf = jac_infinity(c);
            // table[i] = i * self for i in 0..16, with table[0] = infinity.
            let mut table = [inf; 16];
            table[1] = self_jac;
            for idx in 2..16 {
                table[idx] = jac_add_ct(&table[idx - 1], &self_jac, c);
            }

            let mut acc = inf;
            let mut selected = inf;
            // Consume any partial top window first (`1..=4` bits) so every
            // subsequent window — including the final window — is a full 4-bit
            // window. Because `n` is odd and `2^bits <= k_eff < 2^(bits + 1)`,
            // no intermediate prefix or pre-addition multiple `(k_eff & !15)` can
            // equal `0 mod n`, so `acc` never hits infinity or resets `Z` to `1`
            // for any non-zero scalar (including `k = 1`).
            let total_bits = bits + 1;
            let first_w = match total_bits % 4 {
                0 => 4,
                r => r,
            };
            let mut i = total_bits;
            while i > 0 {
                let w = if i == total_bits { first_w } else { 4 };
                for _ in 0..w {
                    acc = jac_dbl_ct(&acc, c);
                }
                let mut nib = 0u8;
                for kk in 0..w {
                    let bit_idx = i - w + kk;
                    let bit = ((k_limbs[bit_idx / 64] >> (bit_idx % 64)) & 1) as u8;
                    nib |= bit << kk;
                }
                selected = inf;
                for (idx, entry) in table.iter().enumerate() {
                    let eq = (idx as u8).ct_eq(&nib);
                    selected = jac_ct_select(&selected, entry, eq);
                }
                acc = jac_add_ct(&acc, &selected, c);
                i -= w;
            }

            let res = Point::from_jac(&acc, c);
            k_limbs.zeroize();
            self_jac.zeroize();
            table.zeroize();
            acc.zeroize();
            selected.zeroize();
            res
        }

        /// Point addition. P-256 (kept for compatibility).
        pub fn add(&self, o: &Point) -> Point {
            let c = curve(CurveId::P256);
            self.add_with(&c, o)
        }

        /// Scalar multiplication. P-256 (kept for compatibility).
        pub fn mul(&self, k: &Bn) -> Point {
            let c = curve(CurveId::P256);
            self.mul_with(&c, k)
        }

        /// Uncompressed SEC1 encoding on `c`: `0x04 || X || Y` with coordinates
        /// left-padded to the curve field size (32 / 48 / 66 bytes).
        /// Point at infinity encodes as a single `0x00` byte.
        pub fn to_bytes_with(&self, c: &Curve) -> Vec<u8> {
            if self.infinity {
                return vec![0x00];
            }
            let n = field_bytes(c);
            let mut out = Vec::with_capacity(1 + 2 * n);
            out.push(0x04);
            out.extend_from_slice(&pad_to(&self.x.to_be_bytes(), n));
            out.extend_from_slice(&pad_to(&self.y.to_be_bytes(), n));
            out
        }

        /// Uncompressed SEC1 encoding assuming P-256 (32-byte coordinates).
        pub fn to_bytes(&self) -> Vec<u8> {
            if self.infinity {
                return vec![0x00];
            }
            let mut out = Vec::with_capacity(65);
            out.push(0x04);
            out.extend_from_slice(&pad32(&self.x.to_be_bytes()));
            out.extend_from_slice(&pad32(&self.y.to_be_bytes()));
            out
        }

        /// Parse SEC1 uncompressed (or infinity `0x00`) encoding on curve `c`
        /// and check the point lies on `c`.
        pub fn from_bytes(c: &Curve, b: &[u8]) -> CryptoResult<Point> {
            if b.is_empty() {
                return Err(CryptoError::InvalidKey(
                    crate::error::KeyError::InvalidEncoding,
                ));
            }
            if b.len() == 1 && b[0] == 0x00 {
                return Ok(Point::infinity());
            }
            let n = field_bytes(c);
            if b.len() != 1 + 2 * n || b[0] != 0x04 {
                return Err(CryptoError::InvalidKey(
                    crate::error::KeyError::InvalidEncoding,
                ));
            }
            let pt = Point {
                x: Bn::from_be_bytes(&b[1..1 + n]),
                y: Bn::from_be_bytes(&b[1 + n..]),
                infinity: false,
            };
            if !pt.is_on_curve(c) {
                return Err(CryptoError::InvalidKey(
                    crate::error::KeyError::PointNotOnCurve,
                ));
            }
            Ok(pt)
        }
    }

    /// Strictly decode a non-infinity uncompressed SEC1 point (`0x04 || x || y`)
    /// on curve `c`, rejecting non-canonical coordinates (`x >= p` or `y >= p`).
    pub(crate) fn decode_strict_uncompressed(c: &Curve, bytes: &[u8]) -> CryptoResult<Point> {
        let n = field_bytes(c);
        if bytes.len() != 1 + 2 * n || bytes[0] != 0x04 {
            return Err(CryptoError::InvalidKey(
                crate::error::KeyError::InvalidEncoding,
            ));
        }
        let x = Bn::from_be_bytes(&bytes[1..1 + n]);
        let y = Bn::from_be_bytes(&bytes[1 + n..]);
        if !x.lt(&c.p) || !y.lt(&c.p) {
            return Err(CryptoError::InvalidKey(crate::error::KeyError::OutOfRange));
        }
        let pt = Point {
            x,
            y,
            infinity: false,
        };
        if !pt.is_on_curve(c) {
            return Err(CryptoError::InvalidKey(
                crate::error::KeyError::PointNotOnCurve,
            ));
        }
        Ok(pt)
    }

    /// Strictly decode a non-infinity SEC1 point on curve `c` in either
    /// uncompressed (`0x04 || x || y`) or compressed (`0x02`/`0x03 || x`) form,
    /// rejecting infinity, non-canonical coordinates (`>= p`), quadratic
    /// non-residues, and off-curve points.
    ///
    /// Requires `c.p ≡ 3 (mod 4)` (true for P-256, P-384, P-521, and SM2).
    pub(crate) fn decode_strict_sec1(c: &Curve, bytes: &[u8]) -> CryptoResult<Point> {
        let Some(&first) = bytes.first() else {
            return Err(CryptoError::InvalidKey(
                crate::error::KeyError::InvalidEncoding,
            ));
        };
        if first == 0x04 {
            return decode_strict_uncompressed(c, bytes);
        }
        if first != 0x02 && first != 0x03 {
            return Err(CryptoError::InvalidKey(
                crate::error::KeyError::InvalidEncoding,
            ));
        }
        let n = field_bytes(c);
        if bytes.len() != 1 + n {
            return Err(CryptoError::InvalidKey(
                crate::error::KeyError::InvalidEncoding,
            ));
        }
        // Verify p ≡ 3 (mod 4) so sqrt(rhs) = rhs^((p + 1) / 4) mod p holds.
        if (c.p.limbs.first().copied().unwrap_or(0) & 3) != 3 {
            return Err(CryptoError::InvalidKey(
                crate::error::KeyError::InvalidEncoding,
            ));
        }
        let x = Bn::from_be_bytes(&bytes[1..]);
        if !x.lt(&c.p) {
            return Err(CryptoError::InvalidKey(crate::error::KeyError::OutOfRange));
        }
        let x2 = x.modmul(&x, &c.p);
        let x3 = x2.modmul(&x, &c.p);
        let ax = c.a.modmul(&x, &c.p);
        let rhs = x3.add(&ax).add(&c.b).modulus(&c.p);

        let mut exp = c.p.add(&Bn::one());
        exp.shr1();
        exp.shr1();
        let y_root = rhs.mod_pow(&exp, &c.p)?;
        if y_root.modmul(&y_root, &c.p) != rhs {
            return Err(CryptoError::InvalidKey(
                crate::error::KeyError::PointNotOnCurve,
            ));
        }

        let want_odd = first == 0x03;
        let y = if y_root.is_odd() == want_odd {
            y_root
        } else if y_root.is_zero() {
            return Err(CryptoError::InvalidKey(
                crate::error::KeyError::PointNotOnCurve,
            ));
        } else {
            c.p.sub(&y_root)?
        };
        let pt = Point {
            x,
            y,
            infinity: false,
        };
        if !pt.is_on_curve(c) {
            return Err(CryptoError::InvalidKey(
                crate::error::KeyError::PointNotOnCurve,
            ));
        }
        Ok(pt)
    }

    fn encode_der_len(out: &mut Vec<u8>, len: usize) {
        if len < 0x80 {
            out.push(len as u8);
        } else if len <= 0xff {
            out.push(0x81);
            out.push(len as u8);
        } else {
            out.push(0x82);
            out.push((len >> 8) as u8);
            out.push(len as u8);
        }
    }

    fn encode_der_uint(out: &mut Vec<u8>, value: &Bn) {
        let raw = value.to_be_bytes();
        let mut trimmed = raw.as_slice();
        while trimmed.len() > 1 && trimmed[0] == 0 {
            trimmed = &trimmed[1..];
        }
        let need_zero = trimmed.is_empty() || (trimmed[0] & 0x80) != 0;
        let body_len = trimmed.len() + usize::from(need_zero);
        out.push(0x02);
        encode_der_len(out, body_len);
        if need_zero {
            out.push(0x00);
        }
        out.extend_from_slice(trimmed);
    }

    fn read_der_tlv(input: &[u8], expected_tag: u8) -> CryptoResult<(&[u8], &[u8])> {
        if input.len() < 2 || input[0] != expected_tag {
            return Err(CryptoError::Asn1Error(
                crate::error::Asn1Error::UnexpectedTag,
            ));
        }
        let b1 = input[1] as usize;
        let (hdr_len, len) = if b1 < 0x80 {
            (2, b1)
        } else {
            let n = b1 & 0x7f;
            if n == 0 || n > 2 || input.len() < 2 + n {
                return Err(CryptoError::Asn1Error(
                    crate::error::Asn1Error::InvalidLength,
                ));
            }
            let mut len = 0usize;
            for &b in &input[2..2 + n] {
                len = (len << 8) | (b as usize);
            }
            if len < 0x80 || (n == 2 && len <= 0xff) {
                return Err(CryptoError::Asn1Error(
                    crate::error::Asn1Error::NonCanonical,
                ));
            }
            (2 + n, len)
        };
        if input.len() < hdr_len + len {
            return Err(CryptoError::Asn1Error(
                crate::error::Asn1Error::UnexpectedEof,
            ));
        }
        Ok((&input[hdr_len..hdr_len + len], &input[hdr_len + len..]))
    }

    fn read_der_uint(input: &[u8]) -> CryptoResult<(Bn, &[u8])> {
        let (body, rest) = read_der_tlv(input, 0x02)?;
        if body.is_empty() || (body[0] & 0x80) != 0 {
            return Err(CryptoError::Asn1Error(
                crate::error::Asn1Error::InvalidInteger,
            ));
        }
        if body.len() > 1 && body[0] == 0x00 && (body[1] & 0x80) == 0 {
            return Err(CryptoError::InvalidSignature(
                crate::error::SignatureError::NonCanonical,
            ));
        }
        let trimmed = if body.len() > 1 && body[0] == 0x00 {
            &body[1..]
        } else {
            body
        };
        Ok((Bn::from_be_bytes(trimmed), rest))
    }

    /// Encode `(r, s)` as ASN.1 DER `SEQUENCE { INTEGER r, INTEGER s }`.
    pub(crate) fn encode_der_sig(r: &Bn, s: &Bn) -> Vec<u8> {
        let mut body = Vec::new();
        encode_der_uint(&mut body, r);
        encode_der_uint(&mut body, s);
        let mut out = Vec::with_capacity(2 + body.len());
        out.push(0x30);
        encode_der_len(&mut out, body.len());
        out.extend_from_slice(&body);
        out
    }

    /// Decode ASN.1 DER `SEQUENCE { INTEGER r, INTEGER s }` with canonical checks.
    pub(crate) fn decode_der_sig(der: &[u8]) -> CryptoResult<(Bn, Bn)> {
        let (seq, trailing) = read_der_tlv(der, 0x30)?;
        if !trailing.is_empty() {
            return Err(CryptoError::Asn1Error(
                crate::error::Asn1Error::TrailingData,
            ));
        }
        let (r, rest) = read_der_uint(seq)?;
        let (s, rest) = read_der_uint(rest)?;
        if !rest.is_empty() {
            return Err(CryptoError::Asn1Error(
                crate::error::Asn1Error::TrailingData,
            ));
        }
        Ok((r, s))
    }

    fn jac_infinity(c: &Curve) -> Jac {
        let one_m = fe_one_m(c);
        Jac {
            x: one_m,
            y: one_m,
            z: fe_zero(),
        }
    }

    fn jac_is_inf(j: &Jac, c: &Curve) -> Choice {
        fe_is_zero(&j.z, c.p.limbs.len())
    }

    /// Constant-time select: returns `b` when `choice` is true, `a` otherwise.
    fn jac_ct_select(a: &Jac, b: &Jac, choice: Choice) -> Jac {
        Jac {
            x: fe_ct_select(&a.x, &b.x, choice),
            y: fe_ct_select(&a.y, &b.y, choice),
            z: fe_ct_select(&a.z, &b.z, choice),
        }
    }

    /// Constant-time Jacobian point doubling (`dbl-2001-b`). All coordinates are
    /// in the active field domain; small constants are applied with additions.
    fn jac_dbl_ct(a: &Jac, c: &Curve) -> Jac {
        let s = c.p.limbs.len();
        let p = p_limbs(c);
        let mut scratch = [0u64; 2 * FE_LIMBS + 1];

        // A = X^2, B = Y^2, C = B^2
        let mut xx = fe_zero();
        fe_mul(&a.x, &a.x, &mut xx, c, &mut scratch);
        let mut yy = fe_zero();
        fe_mul(&a.y, &a.y, &mut yy, c, &mut scratch);
        let mut yyyy = fe_zero();
        fe_mul(&yy, &yy, &mut yyyy, c, &mut scratch);
        let mut zz = fe_zero();
        fe_mul(&a.z, &a.z, &mut zz, c, &mut scratch);
        // S = 4*X*YY
        let mut xyy = fe_zero();
        fe_mul(&a.x, &yy, &mut xyy, c, &mut scratch);
        let mut xyy2 = fe_zero();
        fe_add(&xyy, &xyy, &mut xyy2, &p, s);
        let mut s_v = fe_zero();
        fe_add(&xyy2, &xyy2, &mut s_v, &p, s);
        // M = 3*XX + a*Z^4 (`c.a` is a public curve parameter).
        let mut m2 = fe_zero();
        fe_add(&xx, &xx, &mut m2, &p, s);
        let mut m3 = fe_zero();
        fe_add(&m2, &xx, &mut m3, &p, s);
        let m = if c.a.is_zero() {
            m3
        } else {
            let mut z4 = fe_zero();
            fe_mul(&zz, &zz, &mut z4, c, &mut scratch);
            let mut az4 = fe_zero();
            let a_m = fe_from_bn(&c.a_mont, s);
            fe_mul(&a_m, &z4, &mut az4, c, &mut scratch);
            let mut m = fe_zero();
            fe_add(&m3, &az4, &mut m, &p, s);
            m
        };
        // T = M^2 - 2*S
        let mut msq = fe_zero();
        fe_mul(&m, &m, &mut msq, c, &mut scratch);
        let mut s2 = fe_zero();
        fe_add(&s_v, &s_v, &mut s2, &p, s);
        let mut t = fe_zero();
        fe_sub(&msq, &s2, &mut t, &p, s);
        let x3 = t;
        // Y3 = M*(S-T) - 8*YYYY
        let mut st = fe_zero();
        fe_sub(&s_v, &x3, &mut st, &p, s);
        let mut mst = fe_zero();
        fe_mul(&m, &st, &mut mst, c, &mut scratch);
        let mut yyyy2 = fe_zero();
        fe_add(&yyyy, &yyyy, &mut yyyy2, &p, s);
        let mut yyyy4 = fe_zero();
        fe_add(&yyyy2, &yyyy2, &mut yyyy4, &p, s);
        let mut yyyy8 = fe_zero();
        fe_add(&yyyy4, &yyyy4, &mut yyyy8, &p, s);
        let mut y3 = fe_zero();
        fe_sub(&mst, &yyyy8, &mut y3, &p, s);
        // Z3 = 2*Y*Z
        let mut y2 = fe_zero();
        fe_add(&a.y, &a.y, &mut y2, &p, s);
        let mut z3 = fe_zero();
        fe_mul(&y2, &a.z, &mut z3, c, &mut scratch);

        let doubled = Jac {
            x: x3,
            y: y3,
            z: z3,
        };
        let inf = jac_infinity(c);
        let is_inf = jac_is_inf(a, c) | fe_is_zero(&a.y, s);
        jac_ct_select(&doubled, &inf, is_inf)
    }

    /// Constant-time complete Jacobian point addition (`add-2007-bl`).
    ///
    /// Handles all exceptional cases (`a == ∞`, `b == ∞`, `a == b`, `a == -b`)
    /// without secret-dependent branches or early returns.
    fn jac_add_ct(a: &Jac, b: &Jac, c: &Curve) -> Jac {
        let s = c.p.limbs.len();
        let p = p_limbs(c);
        let mut scratch = [0u64; 2 * FE_LIMBS + 1];

        let mut z1z1 = fe_zero();
        fe_mul(&a.z, &a.z, &mut z1z1, c, &mut scratch);
        let mut z2z2 = fe_zero();
        fe_mul(&b.z, &b.z, &mut z2z2, c, &mut scratch);
        let mut u1 = fe_zero();
        fe_mul(&a.x, &z2z2, &mut u1, c, &mut scratch);
        let mut u2 = fe_zero();
        fe_mul(&b.x, &z1z1, &mut u2, c, &mut scratch);
        let mut bz2 = fe_zero();
        fe_mul(&b.z, &z2z2, &mut bz2, c, &mut scratch);
        let mut s1 = fe_zero();
        fe_mul(&a.y, &bz2, &mut s1, c, &mut scratch);
        let mut az1 = fe_zero();
        fe_mul(&a.z, &z1z1, &mut az1, c, &mut scratch);
        let mut s2 = fe_zero();
        fe_mul(&b.y, &az1, &mut s2, c, &mut scratch);
        let mut h = fe_zero();
        fe_sub(&u2, &u1, &mut h, &p, s);
        let mut r = fe_zero();
        fe_sub(&s2, &s1, &mut r, &p, s);

        let mut h2 = fe_zero();
        fe_mul(&h, &h, &mut h2, c, &mut scratch);
        let mut h3 = fe_zero();
        fe_mul(&h2, &h, &mut h3, c, &mut scratch);
        let mut u1h2 = fe_zero();
        fe_mul(&u1, &h2, &mut u1h2, c, &mut scratch);
        // X3 = R^2 - H^3 - 2*U1*H^2
        let mut r2 = fe_zero();
        fe_mul(&r, &r, &mut r2, c, &mut scratch);
        let mut x3 = fe_zero();
        fe_sub(&r2, &h3, &mut x3, &p, s);
        let mut u1h2_2 = fe_zero();
        fe_add(&u1h2, &u1h2, &mut u1h2_2, &p, s);
        let mut x3b = fe_zero();
        fe_sub(&x3, &u1h2_2, &mut x3b, &p, s);
        // Y3 = R*(U1*H^2 - X3) - S1*H^3
        let mut ux = fe_zero();
        fe_sub(&u1h2, &x3b, &mut ux, &p, s);
        let mut rux = fe_zero();
        fe_mul(&r, &ux, &mut rux, c, &mut scratch);
        let mut s1h3 = fe_zero();
        fe_mul(&s1, &h3, &mut s1h3, c, &mut scratch);
        let mut y3 = fe_zero();
        fe_sub(&rux, &s1h3, &mut y3, &p, s);
        // Z3 = Z1*Z2*H
        let mut z1z2 = fe_zero();
        fe_mul(&a.z, &b.z, &mut z1z2, c, &mut scratch);
        let mut z3 = fe_zero();
        fe_mul(&z1z2, &h, &mut z3, c, &mut scratch);

        let gen_res = Jac {
            x: x3b,
            y: y3,
            z: z3,
        };
        let dbl_res = jac_dbl_ct(a, c);
        let inf = jac_infinity(c);

        let a_inf = jac_is_inf(a, c);
        let b_inf = jac_is_inf(b, c);
        let h_zero = fe_is_zero(&h, s);
        let r_zero = fe_is_zero(&r, s);

        let mut res = gen_res;
        res = jac_ct_select(&res, &inf, h_zero & !r_zero);
        res = jac_ct_select(&res, &dbl_res, h_zero & r_zero);
        res = jac_ct_select(&res, a, b_inf);
        res = jac_ct_select(&res, b, a_inf);
        res
    }

    /// Curve generator as an affine [`Point`].
    pub fn generator(c: &Curve) -> Point {
        Point {
            x: c.gx.clone(),
            y: c.gy.clone(),
            infinity: false,
        }
    }

    /// Free-function point addition on an explicit curve (usable for any
    /// short-Weierstrass curve, e.g. SM2-P-256).
    pub fn point_add(c: &Curve, a: &Point, b: &Point) -> Point {
        a.add_with(c, b)
    }

    /// Free-function scalar multiplication on an explicit curve.
    pub fn point_mul(c: &Curve, a: &Point, k: &Bn) -> Point {
        a.mul_with(c, k)
    }

    /// `k * G` on curve `c`.
    ///
    /// P-256 uses the precomputed nistz256 generator table when the `asm`
    /// feature is on.
    pub fn mul_base(c: &Curve, k: &Bn) -> Point {
        #[cfg(any(crown_x86_64_asm_exp, crown_aarch64_asm_exp))]
        if nistz256::driver::is_p256(c) {
            if let Some(point) = nistz256::driver::mul_base(k, &c.n) {
                return point;
            }
        }
        generator(c).mul_with_soft(c, k)
    }

    /// Serialize an affine coordinate as exactly 32 big-endian bytes.
    pub fn coord32(v: &Bn) -> [u8; 32] {
        pad32(&v.to_be_bytes())
    }

    /// Serialize an affine coordinate left-padded to `n` bytes.
    pub fn coord_padded(v: &Bn, n: usize) -> Vec<u8> {
        pad_to(&v.to_be_bytes(), n)
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn p256() -> Curve {
            curve(CurveId::P256)
        }

        fn test_hex(s: &str) -> Bn {
            bn_hex(s)
        }

        #[test]
        fn n_times_g_is_infinity() {
            let c = p256();
            let r = mul_base(&c, &c.n);
            assert!(r.is_infinity(), "n*G must be infinity");
        }

        #[test]
        fn g_times_one_is_g() {
            let c = p256();
            let g = generator(&c);
            let r = g.mul_with(&c, &Bn::one());
            assert!(!r.is_infinity());
            assert_eq!(coord32(&r.x), coord32(&c.gx));
            assert_eq!(coord32(&r.y), coord32(&c.gy));
        }

        #[test]
        fn two_g_is_g_plus_g() {
            let c = p256();
            let g = generator(&c);
            let g2_mul = g.mul_with(&c, &Bn::from_u64(2));
            let g2_add = g.add_with(&c, &g);
            assert!(!g2_mul.is_infinity());
            assert_eq!(coord32(&g2_mul.x), coord32(&g2_add.x));
            assert_eq!(coord32(&g2_mul.y), coord32(&g2_add.y));
        }

        #[test]
        fn roundtrip_bytes() {
            let c = p256();
            let g = generator(&c);
            let b = g.to_bytes();
            assert_eq!(b.len(), 65);
            assert_eq!(b[0], 0x04);
            let g2 = Point::from_bytes(&c, &b).unwrap();
            assert_eq!(coord32(&g2.x), coord32(&c.gx));
            assert_eq!(coord32(&g2.y), coord32(&c.gy));
        }

        #[test]
        fn g_on_curve() {
            let c = p256();
            assert!(generator(&c).is_on_curve(&c));
        }

        #[test]
        fn add_matches_mul_small() {
            let c = p256();
            let g = generator(&c);
            let three = g.mul_with(&c, &Bn::from_u64(3));
            let g3 = g.add_with(&c, &g.add_with(&c, &g));
            assert_eq!(coord32(&three.x), coord32(&g3.x));
            assert_eq!(coord32(&three.y), coord32(&g3.y));
        }

        fn assert_curve_ops(id: CurveId) {
            let c = curve(id);
            let fb = field_bytes(&c);
            let g = generator(&c);
            assert!(g.is_on_curve(&c), "G on curve");

            // G * 1 = G
            let g1 = g.mul_with(&c, &Bn::one());
            assert!(!g1.is_infinity());
            assert_eq!(coord_padded(&g1.x, fb), coord_padded(&c.gx, fb));
            assert_eq!(coord_padded(&g1.y, fb), coord_padded(&c.gy, fb));

            // 2G = G + G
            let g2_mul = g.mul_with(&c, &Bn::from_u64(2));
            let g2_add = g.add_with(&c, &g);
            assert!(!g2_mul.is_infinity());
            assert_eq!(coord_padded(&g2_mul.x, fb), coord_padded(&g2_add.x, fb));
            assert_eq!(coord_padded(&g2_mul.y, fb), coord_padded(&g2_add.y, fb));

            // n * G = infinity (checked via (n-1)*G + G so mul_with does not
            // short-circuit on k mod n == 0)
            let n_minus_1 = c.n.sub(&Bn::one()).expect("n > 1");
            let nm1_g = mul_base(&c, &n_minus_1);
            let sum = nm1_g.add_with(&c, &g);
            assert!(sum.is_infinity(), "(n-1)*G + G must be infinity");
            assert!(mul_base(&c, &c.n).is_infinity(), "n*G must be infinity");

            // 3G via repeated addition matches scalar mult
            let three = g.mul_with(&c, &Bn::from_u64(3));
            let g3 = g.add_with(&c, &g.add_with(&c, &g));
            assert_eq!(coord_padded(&three.x, fb), coord_padded(&g3.x, fb));
        }

        #[test]
        fn p384_group_ops() {
            assert_curve_ops(CurveId::P384);
        }

        #[test]
        fn p521_group_ops() {
            assert_curve_ops(CurveId::P521);
        }

        #[test]
        fn p384_roundtrip_bytes() {
            let c = curve(CurveId::P384);
            let g = generator(&c);
            let b = g.to_bytes_with(&c);
            assert_eq!(b.len(), 97);
            assert_eq!(b[0], 0x04);
            let g2 = Point::from_bytes(&c, &b).unwrap();
            assert_eq!(coord_padded(&g2.x, 48), coord_padded(&c.gx, 48));
            assert_eq!(coord_padded(&g2.y, 48), coord_padded(&c.gy, 48));
        }

        #[test]
        fn p521_roundtrip_bytes() {
            let c = curve(CurveId::P521);
            let g = generator(&c);
            let b = g.to_bytes_with(&c);
            assert_eq!(b.len(), 133);
            assert_eq!(b[0], 0x04);
            let g2 = Point::from_bytes(&c, &b).unwrap();
            assert_eq!(coord_padded(&g2.x, 66), coord_padded(&c.gx, 66));
            assert_eq!(coord_padded(&g2.y, 66), coord_padded(&c.gy, 66));
        }

        /// RFC 5903 §8.2 — 384-bit group: `i * G` equals the published `(gix, giy)`.
        #[test]
        fn rfc5903_p384_scalar_mult() {
            let c = curve(CurveId::P384);
            let i = test_hex(
                "099F3C70 34D4A2C6 99884D73 A375A67F 7624EF7C 6B3C0F16 0647B674 14DCE655
             E35B5380 41E649EE 3FAEF896 783AB194",
            );
            let gix = test_hex(
                "667842D7 D180AC2C DE6F74F3 7551F557 55C7645C 20EF73E3 1634FE72 B4C55EE6
             DE3AC808 ACB4BDB4 C88732AE E95F41AA",
            );
            let giy = test_hex(
                "9482ED1F C0EEB9CA FC498462 5CCFC23F 65032149 E0E144AD A0241815 35A0F38E
             EB9FCFF3 C2C947DA E69B4C63 4573A81C",
            );
            let pub_i = mul_base(&c, &i);
            assert!(!pub_i.is_infinity());
            assert_eq!(coord_padded(&pub_i.x, 48), coord_padded(&gix, 48), "gix");
            assert_eq!(coord_padded(&pub_i.y, 48), coord_padded(&giy, 48), "giy");
        }

        /// RFC 5903 §8.3 — 521-bit group: `i * G` equals the published `(gix, giy)`.
        #[test]
        fn rfc5903_p521_scalar_mult() {
            let c = curve(CurveId::P521);
            let i = test_hex(
                "0037ADE9 319A89F4 DABDB3EF 411AACCC A5123C61 ACAB57B5 393DCE47 608172A0
             95AA85A3 0FE1C295 2C6771D9 37BA9777 F5957B26 39BAB072 462F68C2 7A57382D
             4A52",
            );
            let gix = test_hex(
                "0015417E 84DBF28C 0AD3C278 713349DC 7DF153C8 97A1891B D98BAB43 57C9ECBE
             E1E3BF42 E00B8E38 0AEAE57C 2D107564 94188594 2AF5A7F4 601723C4 195D176C
             ED3E",
            );
            let giy = test_hex(
                "017CAE20 B6641D2E EB695786 D8C94614 6239D099 E18E1D5A 514C739D 7CB4A10A
             D8A78801 5AC405D7 799DC75E 7B7D5B6C F2261A6A 7F150743 8BF01BEB 6CA3926F
             9582",
            );
            let pub_i = mul_base(&c, &i);
            assert!(!pub_i.is_infinity());
            assert_eq!(coord_padded(&pub_i.x, 66), coord_padded(&gix, 66), "gix");
            assert_eq!(coord_padded(&pub_i.y, 66), coord_padded(&giy, 66), "giy");
        }

        fn negate_point(c: &Curve, pt: &Point) -> Point {
            if pt.infinity || pt.y.is_zero() {
                return pt.clone();
            }
            Point {
                x: pt.x.clone(),
                y: c.p.sub(&pt.y).expect("y < p"),
                infinity: false,
            }
        }

        fn assert_points_eq(c: &Curve, actual: &Point, expected: &Point, ctx: &str) {
            assert_eq!(
                actual.infinity, expected.infinity,
                "{ctx}: infinity mismatch"
            );
            if expected.infinity {
                assert!(actual.x.is_zero(), "{ctx}: infinity must have x == 0");
                assert!(actual.y.is_zero(), "{ctx}: infinity must have y == 0");
            } else {
                let fb = field_bytes(c);
                assert_eq!(
                    coord_padded(&actual.x, fb),
                    coord_padded(&expected.x, fb),
                    "{ctx}: x mismatch"
                );
                assert_eq!(
                    coord_padded(&actual.y, fb),
                    coord_padded(&expected.y, fb),
                    "{ctx}: y mismatch"
                );
            }
        }

        fn all_standard_curves() -> [(&'static str, Curve); 4] {
            [
                ("P-256", curve(CurveId::P256)),
                ("P-384", curve(CurveId::P384)),
                ("P-521", curve(CurveId::P521)),
                ("SM2", crate::sm2::sm2_curve()),
            ]
        }

        #[test]
        fn fe_ct_primitives() {
            let zero = fe_zero();
            assert!(bool::from(fe_is_zero(&zero, 4)));
            assert!(bool::from(fe_is_zero(&zero, 9)));

            // Non-zero in LSB and MSB of every active limb (both s = 4 and s = 9).
            for s_len in [4usize, 9] {
                for limb in 0..s_len {
                    for bit in [1u64, 1u64 << 63] {
                        let mut v = fe_zero();
                        v[limb] = bit;
                        assert!(!bool::from(fe_is_zero(&v, s_len)));
                    }
                }
            }
            // Limbs at or above `s` are ignored by `fe_is_zero(..., s)`.
            let mut high_only = fe_zero();
            high_only[4] = 1;
            assert!(bool::from(fe_is_zero(&high_only, 4)));

            // `fe_ct_select` selects `a` on false and `b` on true across all limbs.
            let a: Fe = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10];
            let b: Fe = [11, 12, 13, 14, 15, 16, 17, 18, 19, 20];
            assert_eq!(fe_ct_select(&a, &b, Choice::from(0)), a);
            assert_eq!(fe_ct_select(&a, &b, Choice::from(1)), b);

            // `fe_finish` boundary cases on P-256 (full 256-bit prime, s = 4).
            let c = p256();
            let s = c.p.limbs.len();
            let p = p_limbs(&c);
            let p_minus_1 = fe_from_bn(&c.p.sub(&Bn::one()).unwrap(), s);
            let p_minus_2 = fe_from_bn(&c.p.sub(&Bn::from_u64(2)).unwrap(), s);
            let one = fe_from_bn(&Bn::one(), s);
            let two = fe_from_bn(&Bn::from_u64(2), s);

            // Pre-fill `out` with dirty sentinel to verify `fe_finish` clears limbs >= s.
            let mut out = [u64::MAX; FE_LIMBS];
            let raw_zero = [0u64; 5];
            fe_finish(&raw_zero, &mut out, &p, s);
            assert_eq!(out, fe_zero());

            // raw = p - 1 -> p - 1
            let mut raw_pm1 = [0u64; 5];
            raw_pm1[..s].copy_from_slice(&p_minus_1[..s]);
            out = [u64::MAX; FE_LIMBS];
            fe_finish(&raw_pm1, &mut out, &p, s);
            assert_eq!(out, p_minus_1);

            // raw = p -> 0
            let mut raw_p = [0u64; 5];
            raw_p[..s].copy_from_slice(&p[..s]);
            out = [u64::MAX; FE_LIMBS];
            fe_finish(&raw_p, &mut out, &p, s);
            assert_eq!(out, fe_zero());

            // raw = p + 1 -> 1
            let p_plus_1 = c.p.add(&Bn::one());
            let mut raw_pp1 = [0u64; 5];
            for (i, &w) in p_plus_1.limbs.iter().enumerate() {
                raw_pp1[i] = w;
            }
            out = [u64::MAX; FE_LIMBS];
            fe_finish(&raw_pp1, &mut out, &p, s);
            assert_eq!(out, one);

            // raw = 2p - 1 (high carry word raw[4] == 1) -> p - 1
            let two_p_minus_1 = c.p.add(&c.p).sub(&Bn::one()).unwrap();
            let mut raw_2pm1 = [0u64; 5];
            for (i, &w) in two_p_minus_1.limbs.iter().enumerate() {
                raw_2pm1[i] = w;
            }
            assert_eq!(raw_2pm1[4], 1, "2p - 1 must set high word on P-256");
            out = [u64::MAX; FE_LIMBS];
            fe_finish(&raw_2pm1, &mut out, &p, s);
            assert_eq!(out, p_minus_1);

            // raw = 2^256 (raw[4] == 1, low words 0) -> 2^256 - p
            let raw_r = [0, 0, 0, 0, 1];
            let mut two_256 = Bn::zero();
            two_256.set_bit(256);
            let expect_r_minus_p = fe_from_bn(&two_256.sub(&c.p).unwrap(), s);
            out = [u64::MAX; FE_LIMBS];
            fe_finish(&raw_r, &mut out, &p, s);
            assert_eq!(out, expect_r_minus_p);

            // Full-width prime `fe_add` / `fe_sub` carry and borrow boundaries (sum[s] == 1).
            out = [u64::MAX; FE_LIMBS];
            fe_add(&p_minus_1, &p_minus_1, &mut out, &p, s);
            assert_eq!(out, p_minus_2, "P-256: (p - 1) + (p - 1) == p - 2");
            fe_add(&p_minus_1, &one, &mut out, &p, s);
            assert_eq!(out, fe_zero(), "P-256: (p - 1) + 1 == 0");
            fe_sub(&fe_zero(), &one, &mut out, &p, s);
            assert_eq!(out, p_minus_1, "P-256: 0 - 1 == p - 1");
            fe_sub(&one, &two, &mut out, &p, s);
            assert_eq!(out, p_minus_1, "P-256: 1 - 2 == p - 1");
            fe_sub(&p_minus_1, &fe_zero(), &mut out, &p, s);
            assert_eq!(out, p_minus_1, "P-256: (p - 1) - 0 == p - 1");
        }

        #[test]
        fn p521_boundary_field_arithmetic() {
            let c = curve(CurveId::P521);
            let s = c.p.limbs.len();
            assert_eq!(s, 9);
            let p = p_limbs(&c);
            let zero = fe_zero();
            let one = fe_from_bn(&Bn::one(), s);
            let two = fe_from_bn(&Bn::from_u64(2), s);
            let p_minus_1 = fe_from_bn(&c.p.sub(&Bn::one()).unwrap(), s);
            let p_minus_2 = fe_from_bn(&c.p.sub(&Bn::from_u64(2)).unwrap(), s);

            let mut out = fe_zero();

            // (p - 1) * (p - 1) mod p == 1
            p521_fe_mul(&p_minus_1, &p_minus_1, &mut out);
            assert_eq!(out, one, "(p - 1) * (p - 1) must equal 1");

            // (p - 1) + 1 == 0
            fe_add(&p_minus_1, &one, &mut out, &p, s);
            assert_eq!(out, zero, "(p - 1) + 1 must equal 0");

            // 0 - 1 == p - 1
            fe_sub(&zero, &one, &mut out, &p, s);
            assert_eq!(out, p_minus_1, "0 - 1 must equal p - 1");

            // (p - 1) * 2 == p - 2
            p521_fe_mul(&p_minus_1, &two, &mut out);
            assert_eq!(out, p_minus_2, "(p - 1) * 2 must equal p - 2");

            // (p - 1) + (p - 1) == p - 2
            fe_add(&p_minus_1, &p_minus_1, &mut out, &p, s);
            assert_eq!(out, p_minus_2, "(p - 1) + (p - 1) must equal p - 2");

            // (p - 1) * (p - 2) == 2
            p521_fe_mul(&p_minus_1, &p_minus_2, &mut out);
            assert_eq!(out, two, "(p - 1) * (p - 2) must equal 2");

            // 2^520 * 2 == 2^521 ≡ 1 (mod 2^521 - 1)
            let mut bit_520 = fe_zero();
            bit_520[8] = 0x100;
            p521_fe_mul(&bit_520, &two, &mut out);
            assert_eq!(out, one, "2^520 * 2 must fold to 1");

            // Fold 2 full 8-limb carry ripple:
            // (p - 1) * (p - 2^512) has T1 = L + H = 2^521 + (2^512 - 1),
            // rippling carry = 1 across limbs 0..=7 into limb 8 -> 2^512.
            let mut bit_512 = fe_zero();
            bit_512[8] = 1;
            let mut p_minus_2_512 = p;
            p_minus_2_512[8] -= 1;
            p521_fe_mul(&p_minus_1, &p_minus_2_512, &mut out);
            assert_eq!(
                out, bit_512,
                "(p - 1) * (p - 2^512) must ripple carry to 2^512"
            );

            // 0 * (p - 1) == 0 and (p - 1) * 0 == 0
            p521_fe_mul(&zero, &p_minus_1, &mut out);
            assert_eq!(out, zero);
            p521_fe_mul(&p_minus_1, &zero, &mut out);
            assert_eq!(out, zero);

            // Direct p * 1 and p * p exercise constant-time `is_p` reduction to 0.
            p521_fe_mul(&p, &one, &mut out);
            assert_eq!(out, zero, "p * 1 must reduce to 0");
            p521_fe_mul(&p, &p, &mut out);
            assert_eq!(out, zero, "p * p must reduce to 0");

            // Cross-check full multi-limb product against Bn::modmul and guard-limb clearing.
            let gx_fe = fe_from_bn(&c.gx, s);
            let gy_fe = fe_from_bn(&c.gy, s);
            out = [u64::MAX; FE_LIMBS];
            p521_fe_mul(&gx_fe, &gy_fe, &mut out);
            assert_eq!(out[9], 0, "p521_fe_mul must clear guard limb");
            assert_eq!(
                fe_to_bn(&out, s),
                c.gx.modmul(&c.gy, &c.p),
                "p521_fe_mul(gx, gy) must match Bn::modmul"
            );

            // Constant-time inversion on P-521 plain domain, including general multi-limb element.
            assert_eq!(fe_inv(&zero, &c), zero, "0^-1 maps to 0");
            assert_eq!(fe_inv(&p_minus_1, &c), p_minus_1, "(-1)^-1 == -1");
            let inv2 = fe_inv(&two, &c);
            assert_eq!(inv2, bit_520, "2^-1 mod (2^521 - 1) == 2^520");
            let inv_gx = fe_inv(&gx_fe, &c);
            assert_eq!(inv_gx[9], 0, "fe_inv must zero guard limb");
            assert_eq!(
                fe_to_bn(&inv_gx, s),
                c.gx.mod_inverse(&c.p).unwrap(),
                "P-521 fe_inv(gx) must match Bn::mod_inverse"
            );
            p521_fe_mul(&inv_gx, &gx_fe, &mut out);
            assert_eq!(out, one, "gx * gx^-1 == 1");
        }

        #[test]
        fn fe_inv_montgomery_curves() {
            for (name, c) in [
                ("P-256", curve(CurveId::P256)),
                ("P-384", curve(CurveId::P384)),
                ("SM2", crate::sm2::sm2_curve()),
            ] {
                let s = c.p.limbs.len();
                let one_m = fe_one_m(&c);
                let mut scratch = [0u64; 2 * FE_LIMBS + 1];
                let mut prod = fe_zero();

                assert_eq!(fe_inv(&fe_zero(), &c), fe_zero(), "{name}: inv(0)");

                let samples = [
                    Bn::one(),
                    Bn::from_u64(2),
                    c.p.sub(&Bn::one()).unwrap(),
                    c.gx.clone(),
                ];
                for val in &samples {
                    let z_m = fe_to_mont(val, &c);
                    let inv_m = fe_inv(&z_m, &c);
                    assert!(
                        inv_m[s..].iter().all(|&w| w == 0),
                        "{name}: fe_inv must zero upper guard limbs"
                    );
                    let inv_bn = fe_to_bn(&inv_m, s);
                    assert!(inv_bn.lt(&c.p), "{name}: fe_inv result must be < p");
                    assert_eq!(
                        c.mont.from_mont(&inv_bn),
                        val.mod_inverse(&c.p).unwrap(),
                        "{name}: fe_inv must match Bn::mod_inverse"
                    );
                    fe_mul(&z_m, &inv_m, &mut prod, &c, &mut scratch);
                    assert_eq!(prod, one_m, "{name}: z * z^-1 must equal Montgomery 1");
                }
            }
        }

        #[test]
        fn exceptional_point_additions_all_curves() {
            for (name, c) in all_standard_curves() {
                let s = c.p.limbs.len();
                let p = p_limbs(&c);
                let one_m = fe_one_m(&c);
                let g = generator(&c);
                let neg_g = negate_point(&c, &g);
                let inf = Point::infinity();
                let g2_dbl = Point::from_jac(&jac_dbl_ct(&g.to_jac(&c), &c), &c);

                assert!(
                    !g2_dbl.is_infinity() && g2_dbl.is_on_curve(&c),
                    "{name}: 2G must be finite and on curve"
                );
                assert_ne!(g2_dbl, g, "{name}: 2G must differ from G");
                // Independently verify 2G via general (non-doubling) addition: 2G + (-G) == G.
                assert_points_eq(
                    &c,
                    &g2_dbl.add_with(&c, &neg_g),
                    &g,
                    &alloc::format!("{name}: 2G + (-G) == G"),
                );

                // Affine exceptional cases via `add_with`.
                assert_points_eq(
                    &c,
                    &g.add_with(&c, &g),
                    &g2_dbl,
                    &alloc::format!("{name}: P + P"),
                );
                assert_points_eq(
                    &c,
                    &g.add_with(&c, &neg_g),
                    &inf,
                    &alloc::format!("{name}: P + (-P)"),
                );
                assert_points_eq(
                    &c,
                    &g.add_with(&c, &inf),
                    &g,
                    &alloc::format!("{name}: P + inf"),
                );
                assert_points_eq(
                    &c,
                    &inf.add_with(&c, &g),
                    &g,
                    &alloc::format!("{name}: inf + P"),
                );
                assert_points_eq(
                    &c,
                    &inf.add_with(&c, &inf),
                    &inf,
                    &alloc::format!("{name}: inf + inf"),
                );

                // Projective (Z != 1) exceptional cases via `jac_add_ct` / `jac_dbl_ct`.
                let j_inf = jac_infinity(&c);
                let j_g = g.to_jac(&c);
                let j_2g_a = jac_dbl_ct(&j_g, &c);
                assert!(
                    bool::from(jac_is_inf(&jac_dbl_ct(&j_inf, &c), &c)),
                    "{name}: dbl(inf)"
                );
                // Non-zero (X, Y) with Z == 0 must decode to canonical zeroed infinity.
                assert_points_eq(
                    &c,
                    &Point::from_jac(
                        &Jac {
                            x: j_g.x,
                            y: j_g.y,
                            z: fe_zero(),
                        },
                        &c,
                    ),
                    &inf,
                    &alloc::format!("{name}: from_jac(X, Y, 0) == canonical inf"),
                );

                // Build 3G and 4G via general (h != 0) additions as an independent reference,
                // and build a second projective 2G = 3G + (-G) with a distinct non-trivial Z.
                let j_3g = jac_add_ct(&j_2g_a, &j_g, &c);
                let p_4g_ref = Point::from_jac(&jac_add_ct(&j_3g, &j_g, &c), &c);
                assert!(
                    !p_4g_ref.is_infinity() && p_4g_ref.is_on_curve(&c),
                    "{name}: 4G must be finite and on curve"
                );
                let j_2g_diff_z = jac_add_ct(&j_3g, &neg_g.to_jac(&c), &c);
                assert_ne!(j_2g_a.z, one_m, "{name}: j_2g_a must have Z != 1");
                assert_ne!(j_2g_diff_z.z, one_m, "{name}: j_2g_diff_z must have Z != 1");
                assert_ne!(
                    j_2g_a.z, j_2g_diff_z.z,
                    "{name}: distinct Z required for projective equality test"
                );

                // Distinct-Z doubling through `jac_add_ct(2G_a, 2G_diff_z) == 4G`.
                let j_4g_add = jac_add_ct(&j_2g_a, &j_2g_diff_z, &c);
                let j_4g_dbl = jac_dbl_ct(&j_2g_a, &c);
                assert_points_eq(
                    &c,
                    &Point::from_jac(&j_4g_add, &c),
                    &p_4g_ref,
                    &alloc::format!("{name}: projective distinct-Z 2G + 2G == 4G"),
                );
                assert_points_eq(
                    &c,
                    &Point::from_jac(&j_4g_dbl, &c),
                    &p_4g_ref,
                    &alloc::format!("{name}: projective dbl(2G) == 4G"),
                );

                // Distinct-Z inverse addition: (X, Y, Z1) + (X', -Y', Z2) == inf.
                let mut neg_y = fe_zero();
                fe_sub(&fe_zero(), &j_2g_diff_z.y, &mut neg_y, &p, s);
                let neg_j_2g_diff_z = Jac {
                    x: j_2g_diff_z.x,
                    y: neg_y,
                    z: j_2g_diff_z.z,
                };
                let cancel = jac_add_ct(&j_2g_a, &neg_j_2g_diff_z, &c);
                assert!(
                    bool::from(jac_is_inf(&cancel, &c)),
                    "{name}: projective distinct-Z 2G + (-2G) must be infinity"
                );
                assert_points_eq(
                    &c,
                    &Point::from_jac(&cancel, &c),
                    &inf,
                    &alloc::format!("{name}: from_jac(cancel) == canonical inf"),
                );

                // `jac_ct_select` selects exact Jacobian limbs on 0/1, including infinity.
                let sel0 = jac_ct_select(&j_g, &j_2g_a, Choice::from(0));
                let sel1 = jac_ct_select(&j_g, &j_2g_a, Choice::from(1));
                assert_eq!(
                    (sel0.x, sel0.y, sel0.z),
                    (j_g.x, j_g.y, j_g.z),
                    "{name}: jac_ct_select(0)"
                );
                assert_eq!(
                    (sel1.x, sel1.y, sel1.z),
                    (j_2g_a.x, j_2g_a.y, j_2g_a.z),
                    "{name}: jac_ct_select(1)"
                );
                let sel_inf = jac_ct_select(&j_2g_a, &j_inf, Choice::from(1));
                assert_eq!(
                    (sel_inf.x, sel_inf.y, sel_inf.z),
                    (j_inf.x, j_inf.y, j_inf.z),
                    "{name}: jac_ct_select(inf)"
                );
            }
        }

        #[test]
        fn custom_curve_a_zero_and_order_two_point() {
            // secp256k1 (a = 0, b = 7) via `Curve::from_parts`.
            let secp256k1 = Curve::from_parts(
                test_hex("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F"),
                Bn::zero(),
                Bn::from_u64(7),
                test_hex("79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798"),
                test_hex("483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8"),
                test_hex("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141"),
            );
            let g = generator(&secp256k1);
            let expect_2g = Point {
                x: test_hex("C6047F9441ED7D6D3045406E95C07CD85C778E4B8CEF3CA7ABAC09B95C709EE5"),
                y: test_hex("1AE168FEA63DC339A3C58419466CEAEEF7F632653266D0E1236431A950CFE52A"),
                infinity: false,
            };
            assert!(g.is_on_curve(&secp256k1));
            assert_points_eq(
                &secp256k1,
                &g.mul_with_soft(&secp256k1, &Bn::from_u64(2)),
                &expect_2g,
                "secp256k1: 2G matches published vector",
            );
            assert_points_eq(
                &secp256k1,
                &g.add_with(&secp256k1, &g),
                &expect_2g,
                "secp256k1: G + G matches published 2G",
            );
            let nm1 = secp256k1.n.sub(&Bn::one()).unwrap();
            assert_points_eq(
                &secp256k1,
                &g.mul_with_soft(&secp256k1, &nm1),
                &negate_point(&secp256k1, &g),
                "secp256k1: (n - 1)G == -G",
            );
            assert_points_eq(
                &secp256k1,
                &g.mul_with_soft(&secp256k1, &secp256k1.n),
                &Point::infinity(),
                "secp256k1: n*G == inf",
            );

            // Small curve y^2 = x^3 + x (mod 23) has group order n = 24,
            // order-4 point P = (1, 5), and order-2 point T = 2P = (0, 0) with Y == 0.
            // Using the full curve order n = 24 ensures k = 2..=5 are not reduced mod n
            // before exercising table entries and doubling through Y == 0.
            let small = Curve::from_parts(
                Bn::from_u64(23),
                Bn::one(),
                Bn::zero(),
                Bn::from_u64(1),
                Bn::from_u64(5),
                Bn::from_u64(24),
            );
            let p4 = generator(&small);
            let t = Point {
                x: Bn::zero(),
                y: Bn::zero(),
                infinity: false,
            };
            let inf = Point::infinity();
            assert!(p4.is_on_curve(&small) && t.is_on_curve(&small));

            // 2P == T = (0, 0) with non-trivial Z != 1; doubling it exercises Y == 0, Z != 1.
            let j_2p = jac_dbl_ct(&p4.to_jac(&small), &small);
            assert_ne!(j_2p.z, fe_one_m(&small), "2P must have non-trivial Z");
            assert_points_eq(
                &small,
                &Point::from_jac(&j_2p, &small),
                &t,
                "order-4: 2P == T",
            );
            assert_points_eq(
                &small,
                &Point::from_jac(&jac_dbl_ct(&j_2p, &small), &small),
                &inf,
                "order-2 projective dbl(2P) == inf",
            );

            // Affine Y == 0 doubling and table[2]/table[3] selection in mul_with_soft.
            assert_points_eq(
                &small,
                &t.add_with(&small, &t),
                &inf,
                "order-2: T + T == inf",
            );
            assert_points_eq(
                &small,
                &t.mul_with_soft(&small, &Bn::from_u64(2)),
                &inf,
                "order-2: 2T == inf",
            );
            assert_points_eq(
                &small,
                &t.mul_with_soft(&small, &Bn::from_u64(3)),
                &t,
                "order-2: 3T == T",
            );

            // Order-4 scalar multiplication through intermediate Y == 0 point 2P.
            assert_points_eq(
                &small,
                &p4.mul_with_soft(&small, &Bn::from_u64(2)),
                &t,
                "order-4: 2P == T",
            );
            assert_points_eq(
                &small,
                &p4.mul_with_soft(&small, &Bn::from_u64(3)),
                &negate_point(&small, &p4),
                "order-4: 3P == -P",
            );
            assert_points_eq(
                &small,
                &p4.mul_with_soft(&small, &Bn::from_u64(4)),
                &inf,
                "order-4: 4P == inf",
            );
            assert_points_eq(
                &small,
                &p4.mul_with_soft(&small, &Bn::from_u64(5)),
                &p4,
                "order-4: 5P == P",
            );
        }

        #[test]
        fn edge_scalars_all_curves() {
            for (name, c) in all_standard_curves() {
                let g = generator(&c);
                let inf = Point::infinity();
                let neg_g = negate_point(&c, &g);

                // Build reference small multiples 0..=31 via repeated addition so every
                // 4-bit table entry (0..=15) is tested, including nibble 15 on P-521's
                // 1-bit-offset windows (30 = 15<<1, 31 = (15<<1)|1).
                let mut mults = alloc::vec![inf.clone()];
                for _ in 1..=31 {
                    let next = mults.last().unwrap().add_with(&c, &g);
                    mults.push(next);
                }

                for k in 0u64..=31 {
                    let got = g.mul_with_soft(&c, &Bn::from_u64(k));
                    assert_points_eq(
                        &c,
                        &got,
                        &mults[k as usize],
                        &alloc::format!("{name}: {k}*G"),
                    );
                }

                // Boundary scalars around curve order n.
                let n_minus_1 = c.n.sub(&Bn::one()).unwrap();
                let n_plus_1 = c.n.add(&Bn::one());
                let two_n_plus_5 = c.n.add(&c.n).add(&Bn::from_u64(5));

                assert_points_eq(
                    &c,
                    &g.mul_with_soft(&c, &n_minus_1),
                    &neg_g,
                    &alloc::format!("{name}: (n - 1)*G == -G"),
                );
                assert_points_eq(
                    &c,
                    &g.mul_with_soft(&c, &c.n),
                    &inf,
                    &alloc::format!("{name}: n*G == inf"),
                );
                assert_points_eq(
                    &c,
                    &g.mul_with_soft(&c, &n_plus_1),
                    &g,
                    &alloc::format!("{name}: (n + 1)*G == G"),
                );
                assert_points_eq(
                    &c,
                    &g.mul_with_soft(&c, &two_n_plus_5),
                    &mults[5],
                    &alloc::format!("{name}: (2n + 5)*G == 5G"),
                );

                // Small scalar with huge leading-zero gap vs full-width complement (n - k).
                let small = Bn::from_u64(0x1_0001);
                let full = c.n.sub(&small).unwrap();
                let p_small = g.mul_with_soft(&c, &small);
                let p_full = g.mul_with_soft(&c, &full);
                assert!(!p_small.is_infinity() && !p_full.is_infinity());
                assert_points_eq(
                    &c,
                    &p_full,
                    &negate_point(&c, &p_small),
                    &alloc::format!("{name}: (n - 0x10001)*G == -(0x10001*G)"),
                );
                assert_points_eq(
                    &c,
                    &p_small.add_with(&c, &p_full),
                    &inf,
                    &alloc::format!("{name}: 0x10001*G + (n - 0x10001)*G == inf"),
                );

                // High-bit-only scalar (all trailing windows zero) vs repeated doubling and complement.
                let top_bit = c.n.bit_len() - 1;
                let mut high_bit = Bn::zero();
                high_bit.set_bit(top_bit);
                let high_comp = c.n.sub(&high_bit).unwrap();
                let p_hi = g.mul_with_soft(&c, &high_bit);
                let p_hi_comp = g.mul_with_soft(&c, &high_comp);

                let mut expect_hi_jac = g.to_jac(&c);
                for _ in 0..top_bit {
                    expect_hi_jac = jac_dbl_ct(&expect_hi_jac, &c);
                }
                let expect_hi = Point::from_jac(&expect_hi_jac, &c);
                assert!(!expect_hi.is_infinity() && expect_hi.is_on_curve(&c));

                assert_points_eq(
                    &c,
                    &p_hi,
                    &expect_hi,
                    &alloc::format!("{name}: 2^(bits-1)*G matches repeated doubling"),
                );
                assert_points_eq(
                    &c,
                    &p_hi_comp,
                    &negate_point(&c, &expect_hi),
                    &alloc::format!("{name}: (n - 2^(bits-1))*G == -2^(bits-1)*G"),
                );
                assert_points_eq(
                    &c,
                    &p_hi.add_with(&c, &p_hi_comp),
                    &inf,
                    &alloc::format!("{name}: 2^(bits-1)*G + (n - 2^(bits-1))*G == inf"),
                );

                // k * infinity == canonical infinity for edge scalars.
                for k in [&Bn::zero(), &Bn::one(), &Bn::from_u64(15), &n_minus_1, &c.n] {
                    assert_points_eq(
                        &c,
                        &inf.mul_with_soft(&c, k),
                        &inf,
                        &alloc::format!("{name}: k * inf == inf"),
                    );
                }
            }
        }

        #[test]
        fn known_vectors_soft_all_curves() {
            // P-256: RFC 5903 §8.1
            {
                let c = curve(CurveId::P256);
                let g = generator(&c);
                let i =
                    test_hex("C88F01F510D9AC3F70A292DAA2316DE544E9AAB8AFE84049C62A9C57862D1433");
                let r =
                    test_hex("C6EF9C5D78AE012A011164ACB397CE2088685D8F06BF9BE0B283AB46476BEE53");
                let expect_i = Point {
                    x: test_hex("DAD0B65394221CF9B051E1FECA5787D098DFE637FC90B9EF945D0C3772581180"),
                    y: test_hex("5271A0461CDB8252D61F1C456FA3E59AB1F45B33ACCF5F58389E0577B8990BB3"),
                    infinity: false,
                };
                let expect_r = Point {
                    x: test_hex("D12DFB5289C8D4F81208B70270398C342296970A0BCCB74C736FC7554494BF63"),
                    y: test_hex("56FBF3CA366CC23E8157854C13C58D6AAC23F046ADA30F8353E74F33039872AB"),
                    infinity: false,
                };
                let expect_girx =
                    test_hex("D6840F6B42F6EDAFD13116E0E12565202FEF8E9ECE7DCE03812464D04B9442DE");

                let pub_i = g.mul_with_soft(&c, &i);
                let pub_r = g.mul_with_soft(&c, &r);
                assert_points_eq(&c, &pub_i, &expect_i, "RFC 5903 P-256 i*G");
                assert_points_eq(&c, &pub_r, &expect_r, "RFC 5903 P-256 r*G");

                let shared = pub_r.mul_with_soft(&c, &i);
                assert!(!shared.is_infinity());
                assert_eq!(coord32(&shared.x), coord32(&expect_girx), "P-256 shared x");
            }

            // P-384: RFC 5903 §8.2 (generator and non-generator scalar multiplication)
            {
                let c = curve(CurveId::P384);
                let g = generator(&c);
                let i = test_hex(
                    "099F3C70 34D4A2C6 99884D73 A375A67F 7624EF7C 6B3C0F16 0647B674 14DCE655
                 E35B5380 41E649EE 3FAEF896 783AB194",
                );
                let r = test_hex(
                    "41CB0779 B4BDB85D 47846725 FBEC3C94 30FAB46C C8DC5060 855CC9BD A0AA2942
                 E0308312 916B8ED2 960E4BD5 5A7448FC",
                );
                let expect_i = Point {
                    x: test_hex(
                        "667842D7 D180AC2C DE6F74F3 7551F557 55C7645C 20EF73E3 1634FE72 B4C55EE6
                     DE3AC808 ACB4BDB4 C88732AE E95F41AA",
                    ),
                    y: test_hex(
                        "9482ED1F C0EEB9CA FC498462 5CCFC23F 65032149 E0E144AD A0241815 35A0F38E
                     EB9FCFF3 C2C947DA E69B4C63 4573A81C",
                    ),
                    infinity: false,
                };
                let expect_girx = test_hex(
                    "11187331 C279962D 93D60424 3FD592CB 9D0A926F 422E4718 7521287E 7156C5C4
                 D6031355 69B9E9D0 9CF5D4A2 70F59746",
                );
                assert_points_eq(
                    &c,
                    &g.mul_with_soft(&c, &i),
                    &expect_i,
                    "RFC 5903 P-384 i*G",
                );
                let pub_r = g.mul_with_soft(&c, &r);
                let shared = pub_r.mul_with_soft(&c, &i);
                assert!(!shared.is_infinity());
                assert_eq!(
                    coord_padded(&shared.x, 48),
                    coord_padded(&expect_girx, 48),
                    "RFC 5903 P-384 shared x"
                );
            }

            // P-521: RFC 5903 §8.3 (generator and non-generator scalar multiplication)
            {
                let c = curve(CurveId::P521);
                let g = generator(&c);
                let i = test_hex(
                    "0037ADE9 319A89F4 DABDB3EF 411AACCC A5123C61 ACAB57B5 393DCE47 608172A0
                 95AA85A3 0FE1C295 2C6771D9 37BA9777 F5957B26 39BAB072 462F68C2 7A57382D
                 4A52",
                );
                let r = test_hex(
                    "0145BA99 A847AF43 793FDD0E 872E7CDF A16BE30F DC780F97 BCCC3F07 8380201E
                 9C677D60 0B343757 A3BDBF2A 3163E4C2 F869CCA7 458AA4A4 EFFC311F 5CB15168
                 5EB9",
                );
                let expect_i = Point {
                    x: test_hex(
                        "0015417E 84DBF28C 0AD3C278 713349DC 7DF153C8 97A1891B D98BAB43 57C9ECBE
                     E1E3BF42 E00B8E38 0AEAE57C 2D107564 94188594 2AF5A7F4 601723C4 195D176C
                     ED3E",
                    ),
                    y: test_hex(
                        "017CAE20 B6641D2E EB695786 D8C94614 6239D099 E18E1D5A 514C739D 7CB4A10A
                     D8A78801 5AC405D7 799DC75E 7B7D5B6C F2261A6A 7F150743 8BF01BEB 6CA3926F
                     9582",
                    ),
                    infinity: false,
                };
                let expect_girx = test_hex(
                    "01144C7D 79AE6956 BC8EDB8E 7C787C45 21CB086F A64407F9 7894E5E6 B2D79B04
                 D1427E73 CA4BAA24 0A347868 59810C06 B3C715A3 A8CC3151 F2BEE417 996D19F3
                 DDEA",
                );
                assert_points_eq(
                    &c,
                    &g.mul_with_soft(&c, &i),
                    &expect_i,
                    "RFC 5903 P-521 i*G",
                );
                let pub_r = g.mul_with_soft(&c, &r);
                let shared = pub_r.mul_with_soft(&c, &i);
                assert!(!shared.is_infinity());
                assert_eq!(
                    coord_padded(&shared.x, 66),
                    coord_padded(&expect_girx, 66),
                    "RFC 5903 P-521 shared x"
                );
            }

            // SM2: GM/T 0003.5 public key vector
            {
                let c = crate::sm2::sm2_curve();
                let g = generator(&c);
                let d =
                    test_hex("3945208F7B2144B13F36E38AC6D39F95889393692860B51A42FB81EF4DF7C5B8");
                let expect = Point {
                    x: test_hex("09F9DF311E5421A150DD7D161E4BC5C672179FAD1833FC076BB08FF356F35020"),
                    y: test_hex("CCEA490CE26775A52DC6EA718CC1AA600AED05FBF35E084A6632F6072DA9AD13"),
                    infinity: false,
                };
                assert_points_eq(&c, &g.mul_with_soft(&c, &d), &expect, "GM/T 0003.5 SM2 d*G");
            }
        }

        #[test]
        #[should_panic(expected = "ec: curve order exceeds fixed scalar width")]
        fn mul_with_soft_rejects_oversized_curve_order() {
            let mut c = p256();
            let mut big_n = Bn::zero();
            big_n.set_bit(FE_LIMBS * 64);
            c.n = big_n;
            let _ = generator(&c).mul_with_soft(&c, &Bn::one());
        }

        #[test]
        fn decode_strict_sec1_y_zero_and_non_3_mod_4_prime() {
            // Curve y^2 = x^3 + x (mod 23), p = 23 ≡ 3 (mod 4), containing (0, 0).
            let c_mod3 = Curve::from_parts(
                Bn::from_u64(23),
                Bn::one(),
                Bn::zero(),
                Bn::from_u64(1),
                Bn::from_u64(5),
                Bn::from_u64(24),
            );
            assert_eq!(
                decode_strict_sec1(&c_mod3, &[0x02, 0x00]),
                Ok(Point {
                    x: Bn::zero(),
                    y: Bn::zero(),
                    infinity: false,
                })
            );
            assert_eq!(
                decode_strict_sec1(&c_mod3, &[0x03, 0x00]),
                Err(CryptoError::InvalidKey(
                    crate::error::KeyError::PointNotOnCurve
                ))
            );

            // Curve y^2 = x^3 + 2x + 2 (mod 17), p = 17 ≡ 1 (mod 4), containing (5, 1).
            let c_mod1 = Curve::from_parts(
                Bn::from_u64(17),
                Bn::from_u64(2),
                Bn::from_u64(2),
                Bn::from_u64(5),
                Bn::one(),
                Bn::from_u64(19),
            );
            assert_eq!(
                decode_strict_sec1(&c_mod1, &[0x02, 0x05]),
                Err(CryptoError::InvalidKey(
                    crate::error::KeyError::InvalidEncoding
                ))
            );
            assert_eq!(
                decode_strict_sec1(&c_mod1, &[0x04, 0x05, 0x01]),
                Ok(Point {
                    x: Bn::from_u64(5),
                    y: Bn::one(),
                    infinity: false,
                })
            );
        }

        #[cfg(any(crown_x86_64_asm_exp, crown_aarch64_asm_exp))]
        #[test]
        fn p256_soft_matches_dispatch_and_nistz256() {
            let c = p256();
            assert!(
                nistz256::driver::is_p256(&c),
                "P-256 must dispatch to nistz256"
            );
            let g = generator(&c);
            let inf = Point::infinity();
            let n_minus_1 = c.n.sub(&Bn::one()).unwrap();
            let n_plus_1 = c.n.add(&Bn::one());
            let rfc_i =
                test_hex("C88F01F510D9AC3F70A292DAA2316DE544E9AAB8AFE84049C62A9C57862D1433");
            let rfc_r =
                test_hex("C6EF9C5D78AE012A011164ACB397CE2088685D8F06BF9BE0B283AB46476BEE53");
            let q = Point {
                x: test_hex("DAD0B65394221CF9B051E1FECA5787D098DFE637FC90B9EF945D0C3772581180"),
                y: test_hex("5271A0461CDB8252D61F1C456FA3E59AB1F45B33ACCF5F58389E0577B8990BB3"),
                infinity: false,
            };

            let scalars = [
                Bn::zero(),
                Bn::one(),
                Bn::from_u64(2),
                Bn::from_u64(15),
                Bn::from_u64(16),
                Bn::from_u64(17),
                n_minus_1,
                c.n.clone(),
                n_plus_1,
                rfc_i,
                rfc_r,
            ];

            for k in &scalars {
                let soft_base = g.mul_with_soft(&c, k);
                let disp_base = mul_base(&c, k);
                let disp_mul = g.mul_with(&c, k);
                let asm_base = nistz256::driver::mul_base(k, &c.n).unwrap();
                assert_points_eq(&c, &soft_base, &asm_base, "P-256 soft vs nistz256 mul_base");
                assert_points_eq(&c, &disp_base, &asm_base, "P-256 mul_base vs nistz256");
                assert_points_eq(&c, &disp_mul, &asm_base, "P-256 mul_with vs nistz256");

                let soft_q = q.mul_with_soft(&c, k);
                let disp_q = q.mul_with(&c, k);
                let asm_q = nistz256::driver::mul(&q, k, &c.n).unwrap();
                assert_points_eq(&c, &soft_q, &asm_q, "P-256 soft vs nistz256 mul(Q)");
                assert_points_eq(&c, &disp_q, &asm_q, "P-256 mul_with(Q) vs nistz256");

                let soft_inf = inf.mul_with_soft(&c, k);
                let asm_inf = nistz256::driver::mul(&inf, k, &c.n).unwrap();
                assert_points_eq(&c, &soft_inf, &asm_inf, "P-256 soft vs nistz256 mul(inf)");
            }
        }
    }
}

#[cfg(feature = "alloc")]
#[allow(unused_imports)]
pub use bn_ec::{
    coord32, coord_padded, curve, field_bytes, generator, mul_base, pad_to, point_add, point_mul,
    Curve, Point,
};
#[cfg(feature = "alloc")]
#[allow(unused_imports)]
pub(crate) use bn_ec::{
    decode_der_sig, decode_strict_sec1, decode_strict_uncompressed, encode_der_sig,
};
