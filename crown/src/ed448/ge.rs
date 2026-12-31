//! Edwards group arithmetic for edwards448 (RFC 7748 §4.2 / RFC 8032 §5.2).
//!
//! The curve is the *untwisted* Edwards curve `x^2 + y^2 = 1 + d x^2 y^2`
//! with `d = -39081` (a = +1). Points are kept in extended coordinates
//! `(X : Y : Z : T)` with `x = X/Z`, `y = Y/Z`, `T = XY/Z`, matching the
//! shape of [`crate::ed25519::ge`]. Addition and doubling follow the
//! complete formulas in RFC 8032 §5.2.4.

use crate::internal::curve448::fe;
use crate::internal::curve448::fe::Fe;
use crate::utils::subtle::constant_time_eq;
use subtle::{ConditionallySelectable, ConstantTimeEq};
use zeroize::Zeroize;

/// Field prime `p = 2^448 - 2^224 - 1` as 56 little-endian bytes:
/// bytes `0..28` are `0xff`, byte `28` is `0xfe`, bytes `29..56` are `0xff`.
const P_BYTES: [u8; 56] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
];

/// `d = -39081` as 56-bit limbs (`p - 39081`).
pub const D: Fe = [
    72057594037888854,
    72057594037927935,
    72057594037927935,
    72057594037927935,
    72057594037927934,
    72057594037927935,
    72057594037927935,
    72057594037927935,
];

/// The base point, compressed (`y || sign(x) << 7`, 57 bytes).
pub const BASE_COMPRESSED: [u8; 57] = [
    0x14, 0xfa, 0x30, 0xf2, 0x5b, 0x79, 0x08, 0x98, 0xad, 0xc8, 0xd7, 0x4e, 0x2c, 0x13, 0xbd, 0xfd,
    0xc4, 0x39, 0x7c, 0xe6, 0x1c, 0xff, 0xd3, 0x3a, 0xd7, 0xc2, 0xa0, 0x05, 0x1e, 0x9c, 0x78, 0x87,
    0x40, 0x98, 0xa3, 0x6c, 0x73, 0x73, 0xea, 0x4b, 0x62, 0xc7, 0xc9, 0x56, 0x37, 0x20, 0x76, 0x88,
    0x24, 0xbc, 0xb6, 0x6e, 0x71, 0x46, 0x3f, 0x69, 0x00,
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

    /// Constant-time projective identity check (`X == 0`, `Z != 0`, and `Y == Z`).
    pub fn is_identity(&self) -> bool {
        let x_zero = fe::is_nonzero(&self.x) ^ 1;
        let z_nonzero = fe::is_nonzero(&self.z);
        let y_eq_z = u8::from(constant_time_eq(
            &fe::to_bytes(&self.y),
            &fe::to_bytes(&self.z),
        ));
        (x_zero & z_nonzero & y_eq_z) == 1
    }

    /// Multiply this point by the curve cofactor (`4`) via two doublings.
    pub fn mul_by_cofactor(&self) -> Self {
        dbl(&dbl(self))
    }

    /// Return `true` iff this point lies in the 4-element torsion subgroup
    /// (`[4]P == O`, covering all points of order 1, 2, and 4).
    pub fn is_small_order(&self) -> bool {
        self.mul_by_cofactor().is_identity()
    }
}

/// r = p + q via the complete RFC 8032 §5.2.4 addition for a = 1:
/// `A = Z1 Z2`, `B = A^2`, `C = X1 X2`, `D = Y1 Y2`, `E = d C D`,
/// `F = B - E`, `G = B + E`, `H = (X1 + Y1)(X2 + Y2)`,
/// `X3 = A F (H - C - D)`, `Y3 = A G (D - C)`, `Z3 = F G`.
pub fn add(p: &P3, q: &P3) -> P3 {
    let a = fe::mul(&p.z, &q.z);
    let b = fe::sq(&a);
    let c = fe::mul(&p.x, &q.x);
    let d = fe::mul(&p.y, &q.y);
    let e = fe::mul(&D, &fe::mul(&c, &d));
    let f = fe::sub(&b, &e);
    let g = fe::add(&b, &e);
    let h = fe::mul(&fe::add(&p.x, &p.y), &fe::add(&q.x, &q.y));

    let hcd = fe::sub(&fe::sub(&h, &c), &d); // X3 / (A F)
    let dc = fe::sub(&d, &c); // Y3 / (A G)

    let x = fe::mul(&fe::mul(&a, &f), &hcd);
    let y = fe::mul(&fe::mul(&a, &g), &dc);
    let z = fe::mul(&f, &g);
    // T3 = X3 Y3 / Z3 = A^2 (H - C - D) (D - C)
    let t = fe::mul(&fe::mul(&b, &hcd), &dc);
    P3 { x, y, z, t }
}

/// r = 2 * p via the RFC 8032 §5.2.4 doubling for a = 1:
/// `B = (X1 + Y1)^2`, `C = X1^2`, `D = Y1^2`, `E = C + D`, `H = Z1^2`,
/// `J = E - 2 H`, `X3 = (B - E) J`, `Y3 = E (C - D)`, `Z3 = E J`.
pub fn dbl(p: &P3) -> P3 {
    let b = fe::sq(&fe::add(&p.x, &p.y));
    let c = fe::sq(&p.x);
    let d = fe::sq(&p.y);
    let e = fe::add(&c, &d);
    let h = fe::sq(&p.z);
    let j = fe::sub(&e, &fe::add(&h, &h));

    let be = fe::sub(&b, &e);
    let cd = fe::sub(&c, &d);
    let x = fe::mul(&be, &j);
    let y = fe::mul(&e, &cd);
    let z = fe::mul(&e, &j);
    // T3 = X3 Y3 / Z3 = (B - E)(C - D)
    let t = fe::mul(&be, &cd);
    P3 { x, y, z, t }
}

/// Encode the point: 57 bytes, `y` little-endian with the sign of `x` in
/// bit 455 (the top bit of the final octet).
pub fn to_bytes(p: &P3) -> [u8; 57] {
    let recip = fe::invert(&p.z);
    let x = fe::mul(&p.x, &recip);
    let y = fe::mul(&p.y, &recip);
    let mut s = [0u8; 57];
    s[..56].copy_from_slice(&fe::to_bytes(&y));
    s[56] = fe::is_negative(&x) << 7;
    s
}

/// Return `true` iff the 448-bit little-endian y-coordinate in `bytes[..56]`
/// is strictly less than `p = 2^448 - 2^224 - 1`.
fn is_canonical_y(bytes: &[u8; 57]) -> bool {
    for i in (0..56).rev() {
        if bytes[i] < P_BYTES[i] {
            return true;
        }
        if bytes[i] > P_BYTES[i] {
            return false;
        }
    }
    false // y == p is not canonical
}

/// Decode a 57-byte compressed point strictly (variable time; public input
/// only), enforcing canonical RFC 8032 §5.2.3 encoding:
///
/// 1. Bits 448..454 (the low 7 bits of `bytes[56]`) must be zero.
/// 2. `y` (`bytes[..56]`) must be strictly less than `p = 2^448 - 2^224 - 1`.
/// 3. `x` must exist on the curve.
/// 4. Non-canonical `-0` (`x == 0` with sign bit 1) is rejected.
pub fn from_bytes_canonical(bytes: &[u8; 57]) -> Option<P3> {
    let sign = bytes[56] >> 7;
    // Bits 448..454 must be zero: y < p < 2^448.
    if (bytes[56] & 0x7f) != 0 {
        return None;
    }
    if !is_canonical_y(bytes) {
        return None;
    }

    let mut y_bytes = [0u8; 56];
    y_bytes.copy_from_slice(&bytes[..56]);
    let y = fe::from_bytes(&y_bytes);

    // x^2 = (y^2 - 1) / (d y^2 - 1)
    let y2 = fe::sq(&y);
    let u = fe::sub(&y2, &fe::ONE);
    let v = fe::sub(&fe::mul(&D, &y2), &fe::ONE);
    let w = fe::mul(&u, &fe::invert(&v));
    let x = fe::pow_p_plus_1_div_4(&w);

    // v x^2 == u must hold; otherwise no square root exists.
    if fe::is_nonzero(&fe::sub(&fe::mul(&v, &fe::sq(&x)), &u)) != 0 {
        return None;
    }
    if fe::is_nonzero(&x) == 0 && sign == 1 {
        return None;
    }
    let x = if fe::is_negative(&x) != sign {
        fe::neg(&x)
    } else {
        x
    };

    let t = fe::mul(&x, &y);
    Some(P3 {
        x,
        y,
        z: fe::ONE,
        t,
    })
}

/// Decode a 57-byte compressed point (variable time; public input only),
/// mirroring RFC 8032 §5.2.3. Returns `None` for non-decodable inputs.
pub fn from_bytes(s: &[u8; 57]) -> Option<P3> {
    from_bytes_canonical(s)
}

/// Branch-free selection from a 16-entry table using `subtle` so the compiler
/// cannot convert the scan into a secret-dependent branch.
fn ct_select_table(table: &[P3; 16], index: u8) -> P3 {
    let mut out = P3::identity();
    for (i, entry) in table.iter().enumerate() {
        let choice = index.ct_eq(&(i as u8));
        for j in 0..8 {
            out.x[j] = u64::conditional_select(&out.x[j], &entry.x[j], choice);
            out.y[j] = u64::conditional_select(&out.y[j], &entry.y[j], choice);
            out.z[j] = u64::conditional_select(&out.z[j], &entry.z[j], choice);
            out.t[j] = u64::conditional_select(&out.t[j], &entry.t[j], choice);
        }
    }
    out
}

/// Constant-time fixed-base scalar multiplication with 4-bit windows.
pub fn scalarmult_base(scalar: &[u8; 57]) -> P3 {
    let base = from_bytes(&BASE_COMPRESSED).expect("base point decodes");
    scalarmult(&base, scalar)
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

/// Constant-time scalar multiplication with 4-bit windows over the
/// 57-byte little-endian scalar (114 nibbles).
pub fn scalarmult(p: &P3, scalar: &[u8; 57]) -> P3 {
    scalarmult_bytes(p, scalar)
}

/// Constant-time 128-bit scalar multiplication with 4-bit windows (used for
/// randomized batch verification weights).
pub fn scalarmult_128(p: &P3, scalar_le: &[u8; 16]) -> P3 {
    scalarmult_bytes(p, scalar_le)
}

#[cfg(test)]
mod ge_tests {
    use super::*;
    use crate::ed448::sc;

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
        let mut scalar = [0u8; 57];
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
    fn base_point_roundtrip() {
        let b = from_bytes(&BASE_COMPRESSED).unwrap();
        assert_eq!(to_bytes(&b), BASE_COMPRESSED);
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

        // Additivity [a + b]P == [a]P + [b]P and cross-check against full scalarmult.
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

        let mut a57 = [0u8; 57];
        a57[..16].copy_from_slice(&a);
        assert_eq!(
            to_bytes(&scalarmult_128(&b, &a)),
            to_bytes(&scalarmult_base(&a57))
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

        // Canonical boundary: y = p - 1 (order-2 point (0, -1)).
        let mut p_minus_1 = [0u8; 57];
        p_minus_1[..56].copy_from_slice(&P_BYTES);
        p_minus_1[0] = 0xfe;
        let ord2 = from_bytes_canonical(&p_minus_1).expect("p - 1 is canonical");
        assert_eq!(to_bytes(&ord2), p_minus_1);
        assert!(ord2.is_small_order());

        // Non-canonical y = p, p + 1, and 2^448 - 1 are rejected.
        let mut p_enc = [0u8; 57];
        p_enc[..56].copy_from_slice(&P_BYTES);
        assert!(from_bytes_canonical(&p_enc).is_none());

        let mut p_plus_1 = [0u8; 57];
        p_plus_1[28..56].fill(0xff);
        assert!(from_bytes_canonical(&p_plus_1).is_none());

        let mut all_ff = [0xffu8; 57];
        all_ff[56] = 0x00;
        assert!(from_bytes_canonical(&all_ff).is_none());

        // Non-zero unused bits in top octet are rejected.
        for bad_top in [0x01u8, 0x40, 0x7f, 0x81, 0xff] {
            let mut bad = BASE_COMPRESSED;
            bad[56] = bad_top;
            assert!(from_bytes_canonical(&bad).is_none());
        }

        // Non-canonical -0 encodings (y = 1 and y = p - 1 with sign bit 1).
        let mut neg_zero_1 = [0u8; 57];
        neg_zero_1[0] = 1;
        neg_zero_1[56] = 0x80;
        assert!(from_bytes_canonical(&neg_zero_1).is_none());

        let mut neg_zero_pm1 = p_minus_1;
        neg_zero_pm1[56] = 0x80;
        assert!(from_bytes_canonical(&neg_zero_pm1).is_none());
    }
}
