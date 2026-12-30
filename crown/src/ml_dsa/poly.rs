//! Polynomial arithmetic and coefficient compression for ML-DSA.

use super::ntt::{mod_sub, reduce_once};
use super::params::{D_BITS, GAMMA2_Q_MINUS1_DIV32, N, Q, Q_MINUS1_DIV2};
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};

/// A degree-255 polynomial over Z_q; coefficients are stored in `0..q`.
#[derive(Clone)]
pub(crate) struct Poly {
    pub coeff: [u32; N],
}

impl Poly {
    pub fn zero() -> Self {
        Poly { coeff: [0; N] }
    }
}

/// `p += q` (elementwise), reducing into `0..q`.
pub(crate) fn poly_add(a: &Poly, b: &Poly, out: &mut Poly) {
    for i in 0..N {
        out.coeff[i] = reduce_once(a.coeff[i] as u64 + b.coeff[i] as u64);
    }
}

/// `out = a - b` in `0..q` (FIPS 204 keeps signed representatives; OpenSSL
/// stores the positive form `q - x` for negative coefficients).
pub(crate) fn poly_sub(a: &Poly, b: &Poly, out: &mut Poly) {
    for i in 0..N {
        out.coeff[i] = mod_sub(a.coeff[i], b.coeff[i]);
    }
}

/// FIPS 204 Algorithm 35 `Power2Round`: `r = r1 * 2^13 + r0 (mod q)`.
///
/// `r0` is kept as a non-negative residue (`q - |r0|` when negative).
pub(crate) fn power2_round(r: u32) -> (u32, u32) {
    let r1 = r >> D_BITS;
    let r0 = r - (r1 << D_BITS);
    // If r0 > 2^12, shift one 2^13 into r1 and make r0 negative (as q - x).
    let (_, borrow) = (1u32 << (D_BITS - 1)).overflowing_sub(r0);
    let adjust = Choice::from(borrow as u8);
    let r0_adj = mod_sub(r0, 1 << D_BITS);
    let r1_adj = r1 + 1;
    (
        u32::conditional_select(&r1, &r1_adj, adjust),
        u32::conditional_select(&r0, &r0_adj, adjust),
    )
}

/// FIPS 204 Algorithm 37 `HighBits`.
pub(crate) fn high_bits(r: u32, gamma2: u32) -> u32 {
    let mut r1 = ((r + 127) >> 7) as i32;
    if gamma2 == GAMMA2_Q_MINUS1_DIV32 {
        r1 = (r1 * 1025 + (1 << 21)) >> 22;
        (r1 & 15) as u32
    } else {
        r1 = (r1 * 11275 + (1 << 23)) >> 24;
        // Zero r1 when it exceeds 43 without secret-dependent branches.
        let gt_43 = Choice::from((((43 - r1) >> 31) & 1) as u8);
        u32::conditional_select(&(r1 as u32), &0u32, gt_43)
    }
}

/// FIPS 204 Algorithm 36 `Decompose`: returns `(r1, r0)` with
/// `r = r1 * 2 * gamma2 + r0 (mod q)`. `r0` is a signed representative
/// centred around 0.
pub(crate) fn decompose(r: u32, gamma2: u32) -> (u32, i32) {
    let r1 = high_bits(r, gamma2);
    let r0 = r as i32 - (r1 as i32) * 2 * (gamma2 as i32);
    // Fold into (-q/2, q/2] branchlessly via subtle barrier.
    let wrap = Choice::from((((Q_MINUS1_DIV2 as i32 - r0) >> 31) & 1) as u8);
    let r0_adj = r0 - (Q as i32);
    let r0 = i32::conditional_select(&r0, &r0_adj, wrap);
    (r1, r0)
}

/// FIPS 204 Algorithm 38 `LowBits`.
pub(crate) fn low_bits(r: u32, gamma2: u32) -> i32 {
    decompose(r, gamma2).1
}

/// FIPS 204 Algorithm 39 `MakeHint`.
///
/// OpenSSL folds the two `HighBits` calls into one expression by passing
/// `z = -ct0` and `r = w - cs2 + ct0`; here `r_plus_z = w - cs2` and
/// `r = r_plus_z + ct0`.
pub(crate) fn make_hint(ct0: u32, cs2: u32, gamma2: u32, w: u32) -> u32 {
    let r_plus_z = mod_sub(w, cs2);
    let r = reduce_once(r_plus_z as u64 + ct0 as u64);
    let neq = !high_bits(r, gamma2).ct_eq(&high_bits(r_plus_z, gamma2));
    u32::conditional_select(&0u32, &1u32, neq)
}

/// FIPS 204 Algorithm 40 `UseHint`.
pub(crate) fn use_hint(hint: u32, r: u32, gamma2: u32) -> u32 {
    let (r1, r0) = decompose(r, gamma2);
    if hint == 0 {
        return r1;
    }
    if gamma2 == GAMMA2_Q_MINUS1_DIV32 {
        if r0 > 0 {
            (r1 + 1) & 15
        } else {
            (r1.wrapping_sub(1)) & 15
        }
    } else if r0 > 0 {
        if r1 == 43 {
            0
        } else {
            r1 + 1
        }
    } else if r1 == 0 {
        43
    } else {
        r1 - 1
    }
}

/// Maximum `|coeff| mod q` (centred absolute value) over a polynomial
/// (branchless via `subtle::ConditionallySelectable`).
pub(crate) fn poly_max_mod(p: &Poly) -> u32 {
    let mut mx = 0u32;
    for &c in &p.coeff {
        let (_, gt_half) = Q_MINUS1_DIV2.overflowing_sub(c);
        let abs = u32::conditional_select(&c, &Q.wrapping_sub(c), Choice::from(gt_half as u8));
        let (_, gt_mx) = mx.overflowing_sub(abs);
        mx = u32::conditional_select(&mx, &abs, Choice::from(gt_mx as u8));
    }
    mx
}

/// Maximum absolute value over a polynomial whose coefficients are signed
/// values stored as two's complement in a `u32` (used for `r0`),
/// branchless via `subtle::ConditionallySelectable`.
pub(crate) fn poly_max_signed(p: &Poly) -> u32 {
    let mut mx = 0u32;
    for &c in &p.coeff {
        let is_neg = Choice::from((c >> 31) as u8);
        let abs = u32::conditional_select(&c, &c.wrapping_neg(), is_neg);
        let (_, gt_mx) = mx.overflowing_sub(abs);
        mx = u32::conditional_select(&mx, &abs, Choice::from(gt_mx as u8));
    }
    mx
}

/// Sum of coefficients (hint polynomials only contain 0/1).
pub(crate) fn poly_count_ones(p: &Poly) -> usize {
    p.coeff.iter().map(|&c| c as usize).sum()
}
