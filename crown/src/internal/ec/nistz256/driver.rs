//! Windowed P-256 scalar multiplication driving the nistz256 assembly.
//!
//! This is the Rust port of the drivers in OpenSSL's
//! `crypto/ec/ecp_nistz256.c`:
//!
//! - [`mul_limbs`] / [`mul`] is `ecp_nistz256_windowed_mul`: a 5-bit
//!   Booth-recode windowed ladder over a scatter/gather table of 16 Jacobian
//!   points.
//! - [`mul_base_limbs`] / [`mul_base`] uses the statically precomputed 7-bit
//!   generator table (`ecp_nistz256_precomputed`, 37 rows of 64 affine points)
//!   that the perlasm module carries in `.rodata`.
//!
//! Both are pure-stack, zero-`alloc`, and constant-time with respect to the
//! scalar, including the final affine conversion which inverts Z via
//! constant-time Fermat inversion and constant-time Montgomery multiplication
//! in the nistz256 assembly domain.

use crate::internal::ec::field;
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};
use zeroize::{Zeroize, Zeroizing};

#[cfg(feature = "alloc")]
use crate::internal::bn::Bn;
#[cfg(feature = "alloc")]
use crate::internal::ec::{Curve, Point};

use super::asm;

const LIMBS: usize = 4;
type Fe = [u64; LIMBS];
type Jac = [u64; 12];

/// The P-256 prime `2^256 - 2^224 + 2^192 + 2^96 - 1` in little-endian
/// limbs, used to recognise the curve.
#[cfg(feature = "alloc")]
const P256_P: [u64; LIMBS] = [
    0xffff_ffff_ffff_ffff,
    0x0000_0000_ffff_ffff,
    0x0000_0000_0000_0000,
    0xffff_ffff_0000_0001,
];

/// `OPENSSL_ia32cap_P`-independent feature check: the caller has to pass a
/// real P-256 curve (SM2 shares the limb count and must stay on the
/// software path).
#[cfg(feature = "alloc")]
pub(crate) fn is_p256(c: &Curve) -> bool {
    c.p.limbs == P256_P
}

/// 64-byte aligned w5 table storage; the gather routines use unaligned
/// loads, but keeping the table aligned costs nothing.
#[repr(align(64))]
struct W5Table([u64; 16 * 12]);

impl Drop for W5Table {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// `ecp_nistz256_scatter_w5` loads its input with `movdqa`, so the point
/// has to be 16-byte aligned.
#[repr(align(16))]
struct AlignedPoint([u64; 12]);

impl Drop for AlignedPoint {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

fn scatter_w5(table: &mut [u64], point: &[u64; 12], index: i32) {
    let aligned = AlignedPoint(*point);
    asm::scatter_w5(table, &aligned.0, index);
}

/// Affine point (plain domain limbs) to Montgomery Jacobian `(X : Y : R)`.
fn to_jac_limbs(px: &Fe, py: &Fe, infinity: bool) -> Jac {
    if infinity {
        return [0u64; 12];
    }
    let mut out = [0u64; 12];
    out[0..4].copy_from_slice(&asm::to_mont(px));
    out[4..8].copy_from_slice(&asm::to_mont(py));
    // Z = R mod p (one in the Montgomery domain).
    let one = [1u64, 0, 0, 0];
    out[8..12].copy_from_slice(&asm::to_mont(&one));
    out
}

/// Constant-time modular inversion `z^(p - 2) mod p` in the P-256 Montgomery
/// domain using the assembly field squaring and multiplication routines.
fn p256_inv_mont(z_m: &Fe) -> Fe {
    let exp = &field::P256.field.m_minus_2;
    let mut acc = Zeroizing::new(asm::to_mont(&[1u64, 0, 0, 0]));
    for i in (0..field::P256.field.bit_len).rev() {
        *acc = asm::sqr_mont(&acc);
        if ((exp[i / 64] >> (i % 64)) & 1) == 1 {
            *acc = asm::mul_mont(&acc, z_m);
        }
    }
    *acc
}

/// Montgomery Jacobian to affine plain-domain limbs `(x, y, infinity)`.
fn from_jac_limbs(j: &Jac) -> (Fe, Fe, bool) {
    let mut z_m: Fe = [j[8], j[9], j[10], j[11]];
    let z_plain = Zeroizing::new(asm::from_mont(&z_m));
    let z_m_zero = (z_m[0] | z_m[1] | z_m[2] | z_m[3]).ct_eq(&0u64);
    let z_p_zero = (z_plain[0] | z_plain[1] | z_plain[2] | z_plain[3]).ct_eq(&0u64);
    let is_inf: Choice = z_m_zero | z_p_zero;

    let x_m: Fe = [j[0], j[1], j[2], j[3]];
    let y_m: Fe = [j[4], j[5], j[6], j[7]];
    let z_inv_m = Zeroizing::new(p256_inv_mont(&z_m));
    let z_inv2_m = Zeroizing::new(asm::sqr_mont(&z_inv_m));
    let z_inv3_m = Zeroizing::new(asm::mul_mont(&z_inv2_m, &z_inv_m));
    let ax_m = Zeroizing::new(asm::mul_mont(&x_m, &z_inv2_m));
    let ay_m = Zeroizing::new(asm::mul_mont(&y_m, &z_inv3_m));
    let mut x = Zeroizing::new(asm::from_mont(&ax_m));
    let mut y = Zeroizing::new(asm::from_mont(&ay_m));
    for i in 0..LIMBS {
        x[i] = u64::conditional_select(&x[i], &0u64, is_inf);
        y[i] = u64::conditional_select(&y[i], &0u64, is_inf);
    }
    z_m.zeroize();
    (*x, *y, bool::from(is_inf))
}

/// Conditional move: `dst = src` when `movement == 1`, constant time.
fn copy_conditional(dst: &mut [u64], src: &[u64], movement: u64) {
    let mask1 = movement.wrapping_neg();
    let mask2 = !mask1;
    for (d, s) in dst.iter_mut().zip(src.iter()) {
        *d = (s & mask1) ^ (*d & mask2);
    }
}

/// Booth recode a 5-bit window.
fn booth_recode_w5(input: u32) -> u32 {
    let s = !((input >> 5).wrapping_sub(1));
    let mut d = (1 << 6) - input - 1;
    d = (d & s) | (input & !s);
    d = (d >> 1) + (d & 1);
    (d << 1) + (s & 1)
}

/// Booth recode a 7-bit window.
fn booth_recode_w7(input: u32) -> u32 {
    let s = !((input >> 7).wrapping_sub(1));
    let mut d = (1 << 8) - input - 1;
    d = (d & s) | (input & !s);
    d = (d >> 1) + (d & 1);
    (d << 1) + (s & 1)
}

/// Constant-time reduction of 4-limb `k` modulo the P-256 group order `n`.
fn reduce_p256_scalar(k: &Fe) -> Fe {
    let mut full = field::limbs_zero();
    full[..LIMBS].copy_from_slice(k);
    let mut red = field::sc_reduce_limbs(&full, &field::P256.scalar);
    full.zeroize();
    let out = [red[0], red[1], red[2], red[3]];
    red.zeroize();
    out
}

/// Encode a reduced 4-limb scalar as 33 little-endian bytes (32 bytes + zero guard).
fn scalar_bytes_from_limbs(k: &Fe) -> [u8; 33] {
    let mut out = [0u8; 33];
    for i in 0..LIMBS {
        out[i * 8..(i + 1) * 8].copy_from_slice(&k[i].to_le_bytes());
    }
    out
}

/// Pure-stack `k * (px, py)` on P-256 (windowed, w5). Zero `alloc`, zero `Bn`.
pub(crate) fn mul_limbs(px: &Fe, py: &Fe, infinity: bool, k: &Fe) -> (Fe, Fe, bool) {
    let k_red = Zeroizing::new(reduce_p256_scalar(k));
    if infinity || (k_red[0] | k_red[1] | k_red[2] | k_red[3]) == 0 {
        return ([0u64; LIMBS], [0u64; LIMBS], true);
    }
    let scalar = Zeroizing::new(scalar_bytes_from_limbs(&k_red));
    let base = Zeroizing::new(to_jac_limbs(px, py, false));

    // table[i - 1] = i * P for i in 1..=16, built with the assembly point
    // ops and scattered constant-time.
    let mut table = W5Table([0u64; 16 * 12]);
    scatter_w5(&mut table.0, &base, 1);
    let t1 = asm::point_double(&base);
    scatter_w5(&mut table.0, &t1, 2);
    let t2 = asm::point_add(&t1, &base);
    scatter_w5(&mut table.0, &t2, 3);
    let t1 = asm::point_double(&t1);
    scatter_w5(&mut table.0, &t1, 4);
    let t2 = asm::point_double(&t2);
    scatter_w5(&mut table.0, &t2, 6);
    let t3 = asm::point_add(&t1, &base);
    scatter_w5(&mut table.0, &t3, 5);
    let t4 = asm::point_add(&t2, &base);
    scatter_w5(&mut table.0, &t4, 7);
    let t1 = asm::point_double(&t1);
    scatter_w5(&mut table.0, &t1, 8);
    let t2 = asm::point_double(&t2);
    scatter_w5(&mut table.0, &t2, 12);
    let t3 = asm::point_double(&t3);
    scatter_w5(&mut table.0, &t3, 10);
    let t4 = asm::point_double(&t4);
    scatter_w5(&mut table.0, &t4, 14);
    let t2 = asm::point_add(&t2, &base);
    scatter_w5(&mut table.0, &t2, 13);
    let t3 = asm::point_add(&t3, &base);
    scatter_w5(&mut table.0, &t3, 11);
    let t4 = asm::point_add(&t4, &base);
    scatter_w5(&mut table.0, &t4, 15);
    let t2 = asm::point_add(&t1, &base);
    scatter_w5(&mut table.0, &t2, 9);
    let t1 = asm::point_double(&t1);
    scatter_w5(&mut table.0, &t1, 16);

    // First window (bits 255..250).
    let mut index = 255u32;
    let mut wvalue = (scalar[((index - 1) / 8) as usize] as u32 >> ((index - 1) % 8)) & 0x3f;
    wvalue = booth_recode_w5(wvalue);
    let mut r = Zeroizing::new([0u64; 12]);
    asm::gather_w5(&mut r, &table.0, (wvalue >> 1) as i32);
    let mut ry: Fe = [r[4], r[5], r[6], r[7]];
    let neg_y = Zeroizing::new(asm::neg(&ry));
    copy_conditional(&mut r[4..8], neg_y.as_slice(), (wvalue & 1) as u64);
    ry.zeroize();

    while index >= 5 {
        // The first window was already folded in above (idx == 255).
        if index != 255 {
            let offset = ((index - 1) / 8) as usize;
            let mut wvalue =
                (scalar[offset] as u32 | (scalar[offset + 1] as u32) << 8) >> ((index - 1) % 8);
            wvalue &= 0x3f;
            wvalue = booth_recode_w5(wvalue);
            let mut t = Zeroizing::new([0u64; 12]);
            asm::gather_w5(&mut t, &table.0, (wvalue >> 1) as i32);
            let mut ty: Fe = [t[4], t[5], t[6], t[7]];
            let neg_y = Zeroizing::new(asm::neg(&ty));
            copy_conditional(&mut t[4..8], neg_y.as_slice(), (wvalue & 1) as u64);
            ty.zeroize();
            *r = asm::point_add(&r, &t);
        }

        index -= 5;
        for _ in 0..5 {
            *r = asm::point_double(&r);
        }
    }

    // Final window.
    let mut wvalue = ((scalar[0] as u32) << 1) & 0x3f;
    wvalue = booth_recode_w5(wvalue);
    let mut t = Zeroizing::new([0u64; 12]);
    asm::gather_w5(&mut t, &table.0, (wvalue >> 1) as i32);
    let mut ty: Fe = [t[4], t[5], t[6], t[7]];
    let neg_y = Zeroizing::new(asm::neg(&ty));
    copy_conditional(&mut t[4..8], neg_y.as_slice(), (wvalue & 1) as u64);
    ty.zeroize();
    *r = asm::point_add(&r, &t);

    from_jac_limbs(&r)
}

extern "C" {
    /// The 37 × 64 affine generator multiples emitted by
    /// `ecp_nistz256-x86_64.pl` / `ecp_nistz256-armv8.pl` (151 552 bytes).
    static crown_asm_ecp_nistz256_precomputed: [u64; 37 * 512];
}

/// Test hook: a row of the precomputed generator table.
#[cfg(all(test, feature = "alloc"))]
pub(crate) fn precomputed_row_for_test(i: usize) -> &'static [u64] {
    assert!(i < 37, "precomputed row index out of bounds: {i}");
    let table = core::ptr::addr_of!(crown_asm_ecp_nistz256_precomputed);
    // SAFETY: `crown_asm_ecp_nistz256_precomputed` is a static immutable `.rodata`
    // array of `37 * 512` `u64` words emitted by the nistz256 assembly, and
    // `i < 37` was bounds-checked above.
    unsafe { core::slice::from_raw_parts(table.cast::<u64>().add(i * 512), 512) }
}

/// Pure-stack `k * G` on P-256 using the precomputed generator table (w7).
/// Zero `alloc`, zero `Bn`.
pub(crate) fn mul_base_limbs(k: &Fe) -> (Fe, Fe, bool) {
    let k_red = Zeroizing::new(reduce_p256_scalar(k));
    if (k_red[0] | k_red[1] | k_red[2] | k_red[3]) == 0 {
        return ([0u64; LIMBS], [0u64; LIMBS], true);
    }
    let scalar = Zeroizing::new(scalar_bytes_from_limbs(&k_red));
    let table = core::ptr::addr_of!(crown_asm_ecp_nistz256_precomputed);
    let row = |i: usize| -> &'static [u64] {
        debug_assert!(i < 37);
        // SAFETY: `crown_asm_ecp_nistz256_precomputed` is a static immutable
        // blob of `37 * 512` `u64` words emitted by the assembly; each row is
        // 64 affine points of 8 limbs, and callers pass `i in 0..37`.
        unsafe { core::slice::from_raw_parts(table.cast::<u64>().add(i * 512), 512) }
    };

    // First window (bits 255..249).
    let mut wvalue = ((scalar[0] as u32) << 1) & 0xff;
    wvalue = booth_recode_w7(wvalue);
    let mut p = Zeroizing::new([0u64; 12]);
    let mut first = Zeroizing::new([0u64; 8]);
    asm::gather_w7(&mut first, row(0), (wvalue >> 1) as i32);
    p[0..8].copy_from_slice(first.as_slice());
    let mut py: Fe = [p[4], p[5], p[6], p[7]];
    let neg_y = Zeroizing::new(asm::neg(&py));
    copy_conditional(&mut p[4..8], neg_y.as_slice(), (wvalue & 1) as u64);
    py.zeroize();
    // Affine infinity is (0, 0); Jacobian infinity is Z = 0. Use one as Z
    // for the live point, zero for infinity.
    let one = [1u64, 0, 0, 0];
    let one_m = asm::to_mont(&one);
    let infty = p[0..8].iter().fold(0u64, |acc, &limb| acc | limb);
    // All ones when the gathered point is not the implicit infinity, zero
    // when it is (constant time).
    let mask = u64::conditional_select(&u64::MAX, &0, infty.ct_eq(&0));
    for (i, &limb) in one_m.iter().enumerate() {
        p[8 + i] = limb & mask;
    }

    let mut index = 7u32;
    for i in 1..37 {
        let offset = ((index - 1) / 8) as usize;
        let mut wvalue =
            (scalar[offset] as u32 | (scalar[offset + 1] as u32) << 8) >> ((index - 1) % 8);
        wvalue &= 0xff;
        index += 7;
        wvalue = booth_recode_w7(wvalue);
        let mut t = Zeroizing::new([0u64; 8]);
        asm::gather_w7(&mut t, row(i), (wvalue >> 1) as i32);
        let mut ty: Fe = [t[4], t[5], t[6], t[7]];
        let neg_y = Zeroizing::new(asm::neg(&ty));
        copy_conditional(&mut t[4..8], neg_y.as_slice(), (wvalue & 1) as u64);
        ty.zeroize();
        *p = asm::point_add_affine(&p, &t);
    }
    from_jac_limbs(&p)
}

#[cfg(feature = "alloc")]
fn limbs_of(v: &Bn) -> Fe {
    let mut out = [0u64; LIMBS];
    for (slot, &limb) in out.iter_mut().zip(v.limbs.iter()) {
        *slot = limb;
    }
    out
}

#[cfg(feature = "alloc")]
fn bn_of(limbs: Fe) -> Bn {
    let mut bn = Bn {
        limbs: alloc::vec::Vec::from(limbs),
    };
    bn.normalize();
    bn
}

/// Test hook: affine to Montgomery Jacobian.
#[cfg(all(test, feature = "alloc"))]
pub(crate) fn to_jac_for_test(p: &Point) -> Jac {
    to_jac_limbs(&limbs_of(&p.x), &limbs_of(&p.y), p.infinity)
}

/// `k * p` on P-256 (windowed, w5), `Bn` wrapper for legacy `ec::Point`.
#[cfg(feature = "alloc")]
pub(crate) fn mul(p: &Point, k: &Bn, n: &Bn) -> Option<Point> {
    let k_mod = Zeroizing::new(k.mod_mul_odd_consttime(&Bn::one(), n).ok()?);
    let kl = Zeroizing::new(limbs_of(&k_mod));
    let px = limbs_of(&p.x);
    let py = limbs_of(&p.y);
    let (rx, ry, inf) = mul_limbs(&px, &py, p.infinity, &kl);
    if inf {
        Some(Point::infinity())
    } else {
        Some(Point {
            x: bn_of(rx),
            y: bn_of(ry),
            infinity: false,
        })
    }
}

/// `k * G` on P-256 using the precomputed generator table (w7), `Bn` wrapper.
#[cfg(feature = "alloc")]
pub(crate) fn mul_base(k: &Bn, n: &Bn) -> Option<Point> {
    let k_mod = Zeroizing::new(k.mod_mul_odd_consttime(&Bn::one(), n).ok()?);
    let kl = Zeroizing::new(limbs_of(&k_mod));
    let (rx, ry, inf) = mul_base_limbs(&kl);
    if inf {
        Some(Point::infinity())
    } else {
        Some(Point {
            x: bn_of(rx),
            y: bn_of(ry),
            infinity: false,
        })
    }
}
