//! Twisted Edwards group arithmetic for edwards25519 in extended
//! coordinates (X, Y, Z, T), ported from the ref10-style operations in
//! OpenSSL `crypto/ec/curve25519.c` (`ge_add`, `ge_p2_dbl`,
//! `ge_p3_tobytes`, `ge_frombytes_vartime`).

use super::fe;
use super::fe::Fe;
use crate::utils::subtle::constant_time_eq;
#[cfg(feature = "std")]
use alloc::boxed::Box;
use subtle::{ConditionallySelectable, ConstantTimeEq};
use zeroize::Zeroize;

/// d = -121665/121666 as 51-bit limbs.
pub const D: Fe = [
    0x34dca135978a3,
    0x1a8283b156ebd,
    0x5e7a26001c029,
    0x739c663a03cbb,
    0x52036cee2b6ff,
];

/// sqrt(-1) = 2^((p-1)/4) as 51-bit limbs.
pub const SQRT_M1: Fe = [
    0x61b274a0ea0b0,
    0xd5a5fc8f189d,
    0x7ef5e9cbd0c60,
    0x78595a6804c9e,
    0x2b8324804fc1d,
];

/// The base point: y = 4/5 with x positive (little-endian encoding
/// `0x5866..66e7`).
pub const BASE_COMPRESSED: [u8; 32] = [
    0x58, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
    0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
];

/// Extended point (X : Y : Z : T) with x = X/Z, y = Y/Z, T = XY/Z.
#[derive(Clone, Copy)]
pub struct P3 {
    pub x: Fe,
    pub y: Fe,
    pub z: Fe,
    pub t: Fe,
}

impl Zeroize for P3 {
    fn zeroize(&mut self) {
        self.x.zeroize();
        self.y.zeroize();
        self.z.zeroize();
        self.t.zeroize();
    }
}

impl P3 {
    pub const fn identity() -> Self {
        P3 {
            x: fe::ZERO,
            y: fe::ONE,
            z: fe::ONE,
            t: fe::ZERO,
        }
    }

    /// Projective identity check (`X == 0`, `Z != 0`, and `Y == Z`).
    pub fn is_identity(&self) -> bool {
        fe::is_nonzero(&self.x) == 0
            && fe::is_nonzero(&self.z) != 0
            && constant_time_eq(&fe::to_bytes(&self.y), &fe::to_bytes(&self.z))
    }

    /// Multiply this point by the curve cofactor (`8`) via three doublings.
    pub fn mul_by_cofactor(&self) -> Self {
        dbl(&dbl(&dbl(self)))
    }

    /// Return `true` iff this point lies in the 8-element torsion subgroup
    /// (`[8]P == O`, covering all points of order 1, 2, 4, and 8).
    pub fn is_small_order(&self) -> bool {
        self.mul_by_cofactor().is_identity()
    }
}

/// r = p + q, following `ge_add` with the P1P1 result folded into P3.
pub fn add(p: &P3, q: &P3) -> P3 {
    let ypx = fe::add(&p.y, &p.x);
    let ymx = fe::sub(&p.y, &p.x);
    let qypx = fe::add(&q.y, &q.x);
    let qymx = fe::sub(&q.y, &q.x);

    let r_z = fe::mul(&ypx, &qypx);
    let r_y = fe::mul(&ymx, &qymx);
    let d2 = fe::add(&D, &D);
    let r_t = fe::mul(&fe::mul(&d2, &q.t), &p.t);
    let r_x = fe::mul(&p.z, &q.z);

    let t0 = fe::add(&r_x, &r_x);
    let x = fe::sub(&r_z, &r_y);
    let y = fe::add(&r_z, &r_y);
    let z = fe::add(&t0, &r_t);
    let t = fe::sub(&t0, &r_t);

    p1p1_to_p3(&x, &y, &z, &t)
}

/// P1P1 -> P3 conversion (ref10 `ge_p1p1_to_p3`).
fn p1p1_to_p3(x: &Fe, y: &Fe, z: &Fe, t: &Fe) -> P3 {
    P3 {
        x: fe::mul(x, t),
        y: fe::mul(y, z),
        z: fe::mul(z, t),
        t: fe::mul(x, y),
    }
}

/// r = 2 * p via `ge_p3_dbl`/`ge_p2_dbl`.
pub fn dbl(p: &P3) -> P3 {
    let a = fe::sq(&p.x);
    let b = fe::sq(&p.y);
    let c = fe::add(&fe::sq(&p.z), &fe::sq(&p.z)); // fe_sq2
    let t0 = fe::sq(&fe::add(&p.x, &p.y));

    let r_y = fe::add(&b, &a);
    let r_z = fe::sub(&b, &a);
    let r_x = fe::sub(&t0, &r_y);
    let r_t = fe::sub(&c, &r_z);

    p1p1_to_p3(&r_x, &r_y, &r_z, &r_t)
}

/// Encode the point: `y || sign(x) << 7`.
pub fn to_bytes(p: &P3) -> [u8; 32] {
    let recip = fe::invert(&p.z);
    let x = fe::mul(&p.x, &recip);
    let y = fe::mul(&p.y, &recip);
    let mut s = fe::to_bytes(&y);
    s[31] ^= fe::is_negative(&x) << 7;
    s
}

/// Return `true` iff the 255-bit little-endian y-coordinate (top sign bit
/// cleared) is strictly less than `p = 2^255 - 19`.
fn is_canonical_y(s: &[u8; 32]) -> bool {
    if (s[31] & 0x7f) != 0x7f {
        return true;
    }
    for &b in &s[1..31] {
        if b != 0xff {
            return true;
        }
    }
    s[0] < 0xed
}

fn decode_point(s: &[u8; 32], strict: bool) -> Option<P3> {
    if strict && !is_canonical_y(s) {
        return None;
    }

    let y = fe::from_bytes(s);
    let z = fe::ONE;

    let mut u = fe::sq(&y); // y^2
    let v = fe::mul(&u, &D); // dy^2
    u = fe::sub(&u, &z); // u = y^2 - 1
    let v = fe::add(&v, &z); // v = dy^2 + 1

    let w = fe::mul(&u, &v);
    let mut x = fe::pow22523(&w); // w^((p-5)/8)
    x = fe::mul(&x, &u);

    let mut vxx = fe::sq(&x);
    vxx = fe::mul(&vxx, &v);
    let check = fe::sub(&vxx, &u);
    if fe::is_nonzero(&check) != 0 {
        let check = fe::add(&vxx, &u);
        if fe::is_nonzero(&check) != 0 {
            return None;
        }
        x = fe::mul(&x, &SQRT_M1);
    }

    let sign = s[31] >> 7;
    if strict && fe::is_nonzero(&x) == 0 && sign == 1 {
        return None;
    }
    if fe::is_negative(&x) != sign {
        x = fe::neg(&x);
    }

    let t = fe::mul(&x, &y);
    Some(P3 { x, y, z, t })
}

/// Decode a compressed point (variable time; public input only), mirroring
/// `ge_frombytes_vartime`. Returns `None` for non-decodable inputs.
pub fn from_bytes(s: &[u8; 32]) -> Option<P3> {
    decode_point(s, false)
}

/// Decode a compressed point strictly (variable time; public input only),
/// enforcing canonical RFC 8032 §5.1.3 encoding:
///
/// - `y` (bits 0..255) must be strictly less than `p = 2^255 - 19`.
/// - `x` must exist on the curve.
/// - Non-canonical `-0` (`x == 0` with sign bit 1) is rejected.
pub fn from_bytes_canonical(s: &[u8; 32]) -> Option<P3> {
    decode_point(s, true)
}

/// Branch-free selection from a 16-entry table using `subtle` so the compiler
/// cannot convert the scan into a secret-dependent branch.
fn ct_select_table(table: &[P3; 16], index: u8) -> P3 {
    let mut out = P3::identity();
    for (i, entry) in table.iter().enumerate() {
        let choice = index.ct_eq(&(i as u8));
        for j in 0..5 {
            out.x[j] = u64::conditional_select(&out.x[j], &entry.x[j], choice);
            out.y[j] = u64::conditional_select(&out.y[j], &entry.y[j], choice);
            out.z[j] = u64::conditional_select(&out.z[j], &entry.z[j], choice);
            out.t[j] = u64::conditional_select(&out.t[j], &entry.t[j], choice);
        }
    }
    out
}

/// Constant-time fixed-base scalar multiplication.
///
/// With `std`, a lazily initialized base-point table holds, for each of the
/// 64 nibble windows of the scalar (little-endian, radix 2^16), the sixteen
/// multiples `0*B .. 15*B` scaled by `2^(4 * window)`, avoiding doublings
/// per call. In `no_std`, this delegates directly to [`scalarmult`] with the
/// base point so no global synchronization or `unsafe` is needed.
pub fn scalarmult_base(scalar: &[u8; 32]) -> P3 {
    #[cfg(feature = "std")]
    {
        let table = base_table();
        let mut r = P3::identity();
        for w in (0..64).rev() {
            let byte = scalar[w / 2];
            let nibble = if w % 2 == 0 { byte & 0x0f } else { byte >> 4 };
            let mut entry = ct_select_table(&table[w], nibble);
            r = add(&r, &entry);
            entry.zeroize();
        }
        let out = r;
        r.zeroize();
        out
    }
    #[cfg(not(feature = "std"))]
    {
        let base = from_bytes(&BASE_COMPRESSED).expect("base point decodes");
        scalarmult(&base, scalar)
    }
}

/// Lazily initialized fixed-base table (`64` windows of `16` points).
#[cfg(feature = "std")]
fn base_table() -> &'static [[P3; 16]; 64] {
    static TABLE: std::sync::OnceLock<Box<[[P3; 16]; 64]>> = std::sync::OnceLock::new();
    TABLE.get_or_init(|| Box::new(build_base_table()))
}

/// `base_table[w][d] = d * 2^(4w) * B`, built by advancing `B` through four
/// doublings per window and chaining additions within a window.
#[cfg(feature = "std")]
fn build_base_table() -> [[P3; 16]; 64] {
    let base = from_bytes(&BASE_COMPRESSED).expect("base point decodes");
    let mut table = [[P3::identity(); 16]; 64];
    let mut adv = base;
    for w in 0..64 {
        if w > 0 {
            for _ in 0..4 {
                adv = dbl(&adv);
            }
        }
        table[w][0] = P3::identity();
        table[w][1] = adv;
        for d in 2..16 {
            table[w][d] = add(&table[w][d - 1], &adv);
        }
    }
    table
}

/// Constant-time scalar multiplication over an arbitrary-length little-endian
/// scalar using 4-bit windows.
fn scalarmult_bytes(p: &P3, scalar: &[u8]) -> P3 {
    let mut table = [P3::identity(); 16];
    table[1] = *p;
    for i in 2..16 {
        table[i] = add(&table[i - 1], p);
    }

    let mut r = P3::identity();
    for j in (0..(scalar.len() * 2)).rev() {
        let nibble = (scalar[j / 2] >> ((j % 2) * 4)) & 0x0f;
        for _ in 0..4 {
            r = dbl(&r);
        }
        let mut t = ct_select_table(&table, nibble);
        r = add(&r, &t);
        t.zeroize();
    }
    table.zeroize();
    let out = r;
    r.zeroize();
    out
}

/// Constant-time scalar multiplication with 4-bit windows.
pub fn scalarmult(p: &P3, scalar: &[u8; 32]) -> P3 {
    scalarmult_bytes(p, scalar)
}

/// Constant-time 128-bit scalar multiplication with 4-bit windows (used for
/// randomized batch verification weights).
pub fn scalarmult_128(p: &P3, scalar: &[u8; 16]) -> P3 {
    scalarmult_bytes(p, scalar)
}

#[cfg(test)]
mod ge_tests {
    use super::*;
    use crate::ed25519::sc;

    #[test]
    fn group_law_sanity() {
        let b = from_bytes(&BASE_COMPRESSED).unwrap();
        let b2 = dbl(&b);
        let b2b = add(&b, &b);
        assert_eq!(to_bytes(&b2), to_bytes(&b2b));

        let identity = P3::identity();
        assert_eq!(to_bytes(&add(&b, &identity)), to_bytes(&b));
        assert_eq!(to_bytes(&add(&identity, &b)), to_bytes(&b));
    }

    #[test]
    fn scalarmult_matches_naive() {
        let b = from_bytes(&BASE_COMPRESSED).unwrap();
        let mut scalar = [0u8; 32];
        scalar[0] = 9;
        let ladder = scalarmult_base(&scalar);
        let mut naive = P3::identity();
        for _ in 0..9 {
            naive = add(&naive, &b);
        }
        assert_eq!(to_bytes(&ladder), to_bytes(&naive));
    }

    // [L]B is the identity (L is the group order).
    #[test]
    fn order_of_base() {
        let r = scalarmult_base(&sc::L);
        assert!(r.is_identity());
    }

    #[test]
    fn scalarmult_128_matches_independent_references() {
        let b = from_bytes_canonical(&BASE_COMPRESSED).unwrap();
        let p = add(&dbl(&b), &b);

        // Identity and 1-scalar edge cases.
        assert!(scalarmult_128(&p, &[0u8; 16]).is_identity());
        let mut one = [0u8; 16];
        one[0] = 1;
        assert_eq!(to_bytes(&scalarmult_128(&p, &one)), to_bytes(&p));

        // Independent algebraic check: [2^128 - 1]P + P == [2^128]P (128 doublings).
        let max_128 = [0xffu8; 16];
        let mut p_2_128 = p;
        for _ in 0..128 {
            p_2_128 = dbl(&p_2_128);
        }
        assert_eq!(
            to_bytes(&add(&scalarmult_128(&p, &max_128), &p)),
            to_bytes(&p_2_128)
        );

        // Additivity [a + b]P == [a]P + [b]P and cross-check against fixed-base table.
        let a: [u8; 16] = [
            0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54,
            0x32, 0x10,
        ];
        let b_sc: [u8; 16] = [
            0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66,
            0x77, 0x08,
        ];
        let mut sum_sc = [0u8; 16];
        let mut carry = 0u16;
        for i in 0..16 {
            let s = a[i] as u16 + b_sc[i] as u16 + carry;
            sum_sc[i] = s as u8;
            carry = s >> 8;
        }
        assert_eq!(carry, 0);
        assert_eq!(
            to_bytes(&scalarmult_128(&p, &sum_sc)),
            to_bytes(&add(&scalarmult_128(&p, &a), &scalarmult_128(&p, &b_sc)))
        );

        let mut a32 = [0u8; 32];
        a32[..16].copy_from_slice(&a);
        assert_eq!(
            to_bytes(&scalarmult_128(&b, &a)),
            to_bytes(&scalarmult_base(&a32))
        );
    }

    #[test]
    fn canonical_decode_and_small_order_basics() {
        let base = from_bytes_canonical(&BASE_COMPRESSED).unwrap();
        assert_eq!(to_bytes(&base), BASE_COMPRESSED);
        assert!(!base.is_small_order());

        assert!(P3::identity().is_identity());
        assert!(P3::identity().is_small_order());

        // Degenerate zero-Z point is never treated as identity.
        let degenerate = P3 {
            x: fe::ZERO,
            y: fe::ZERO,
            z: fe::ZERO,
            t: fe::ZERO,
        };
        assert!(!degenerate.is_identity());

        // Canonical boundary: y = p - 1 (all middle bytes 0xff, s[31] == 0x7f, s[0] == 0xec).
        let mut p_minus_1 = [0xffu8; 32];
        p_minus_1[0] = 0xec;
        p_minus_1[31] = 0x7f;
        let ord2 = from_bytes_canonical(&p_minus_1).expect("p - 1 is canonical");
        assert_eq!(to_bytes(&ord2), p_minus_1);
        assert!(ord2.is_small_order());

        // Canonical point with top byte 0x7f and a non-0xff middle byte (exercises
        // the middle-byte early return in is_canonical_y).
        let mut high_y = [0xffu8; 32];
        high_y[1] = 0xfe;
        high_y[31] = 0x7f;
        let mut found_high_y = false;
        for low in 0u8..=255 {
            high_y[0] = low;
            if let Some(pt) = from_bytes_canonical(&high_y) {
                assert_eq!(to_bytes(&pt), high_y);
                found_high_y = true;
                break;
            }
        }
        assert!(found_high_y);

        // Non-canonical y = p (2^255 - 19) is rejected even though from_bytes reduces it.
        let mut p_bytes = [0xffu8; 32];
        p_bytes[0] = 0xed;
        p_bytes[31] = 0x7f;
        assert!(from_bytes(&p_bytes).is_some());
        assert!(from_bytes_canonical(&p_bytes).is_none());

        // Non-canonical -0 encodings (y = 1 and y = p - 1 with sign bit 1).
        let mut neg_zero_id = [0u8; 32];
        neg_zero_id[0] = 1;
        neg_zero_id[31] = 0x80;
        assert!(from_bytes(&neg_zero_id).is_some());
        assert!(from_bytes_canonical(&neg_zero_id).is_none());

        let mut neg_zero_ord2 = [0xffu8; 32];
        neg_zero_ord2[0] = 0xec;
        neg_zero_ord2[31] = 0xff;
        assert!(from_bytes(&neg_zero_ord2).is_some());
        assert!(from_bytes_canonical(&neg_zero_ord2).is_none());
    }
}
