#![allow(dead_code, unused_mut, unused_imports)]
//! RSAZ assembly helpers (rsaz-x86_64.pl / rsaz-avx2.pl) for x86_64.
//!
//! OpenSSL's `crypto/bn/asm/rsaz-x86_64.pl` provides 512-bit Montgomery
//! primitives (R = 2^512, 8 limbs) used by `RSAZ_512_mod_exp`, and
//! `crypto/bn/asm/rsaz-avx2.pl` provides the 1024-bit AVX2 family used by
//! `RSAZ_1024_mod_exp_avx2`. Both are translated, exported, unit-tested
//! and dispatched: [`mod_exp`] ports `crypto/bn/rsaz_exp.c` and
//! [`crate::internal::bn::Montgomery::pow_consttime`] routes 512- and 1024-bit
//! moduli (RSA-1024/2048 CRT halves) through it, falling back to the mont5
//! `bn_mul_mont`/`bn_power5` stack for everything else.
//!
//! C ABI (`$win64=0`, unix SysV):
//!
//! ```text
//! void rsaz_512_mul(BN_ULONG out[8], const BN_ULONG a[8], const BN_ULONG b[8],
//!                   const BN_ULONG n[8], BN_ULONG n0);
//! void rsaz_512_sqr(BN_ULONG out[8], const BN_ULONG a[8], const BN_ULONG n[8],
//!                   BN_ULONG n0, int times);
//! void rsaz_512_mul_by_one(BN_ULONG out[8], const BN_ULONG a[8],
//!                          const BN_ULONG n[8], BN_ULONG n0);
//! void rsaz_512_mul_gather4(BN_ULONG out[8], const BN_ULONG a[8],
//!                           const BN_ULONG tbl[], const BN_ULONG n[8],
//!                           BN_ULONG n0, unsigned power);
//! void rsaz_512_mul_scatter4(BN_ULONG out[8], const BN_ULONG a[8],
//!                            const BN_ULONG n[8], BN_ULONG n0,
//!                            BN_ULONG tbl[], unsigned power);
//! void rsaz_512_scatter4(BN_ULONG tbl[], const BN_ULONG val[8], int power);
//! void rsaz_512_gather4(BN_ULONG val[8], const BN_ULONG tbl[], int power);
//!
//! void rsaz_1024_sqr_avx2(void *rp, const void *ap, const void *np,
//!                         BN_ULONG n0, int rep);
//! void rsaz_1024_mul_avx2(void *rp, const void *ap, const void *bp,
//!                         const void *np, BN_ULONG n0);
//! void rsaz_1024_norm2red_avx2(void *red, const void *norm);
//! void rsaz_1024_red2norm_avx2(void *norm, const void *red);
//! void rsaz_1024_scatter5_avx2(void *tbl, const void *val, int i);
//! void rsaz_1024_gather5_avx2(void *val, const void *tbl, int i);
//! int  rsaz_avx2_eligible(void);
//! ```
//!
//! `n0` is always `-n^-1 mod 2^64`. The 1024-bit family operates on the
//! 29-bit-digit redundant form (36 digits laid out as 40 u64 words, 320
//! bytes); `norm2red`/`red2norm` convert to and from the ordinary 16-limb
//! little-endian form. Montgomery R for the AVX2 AMM is 2^1044 = 2^(29*36).
//!
//! See `rsaz/NOTES.md` for config pins and re-verification.

#[cfg(crown_x86_64_asm_exp)]
core::arch::global_asm!(
    include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/asm/bn/rsaz_x86_64.s")),
    options(att_syntax)
);

#[cfg(crown_x86_64_asm_exp)]
core::arch::global_asm!(
    include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/asm/bn/rsaz_avx2_x86_64.s"
    )),
    options(att_syntax)
);

#[cfg(crown_x86_64_asm_exp)]
extern "C" {
    fn crown_asm_rsaz_512_sqr(out: *mut u64, inp: *const u64, n: *const u64, n0: u64, times: i32);
    fn crown_asm_rsaz_512_mul(out: *mut u64, a: *const u64, b: *const u64, n: *const u64, n0: u64);
    fn crown_asm_rsaz_512_mul_gather4(
        out: *mut u64,
        a: *const u64,
        tbl: *const u64,
        n: *const u64,
        n0: u64,
        power: u32,
    );
    fn crown_asm_rsaz_512_mul_scatter4(
        out: *mut u64,
        a: *const u64,
        n: *const u64,
        n0: u64,
        tbl: *mut u64,
        power: u32,
    );
    fn crown_asm_rsaz_512_mul_by_one(out: *mut u64, a: *const u64, n: *const u64, n0: u64);
    fn crown_asm_rsaz_512_scatter4(tbl: *mut u64, val: *const u64, power: i32);
    fn crown_asm_rsaz_512_gather4(val: *mut u64, tbl: *const u64, power: i32);

    fn crown_asm_rsaz_1024_sqr_avx2(
        rp: *mut u64,
        ap: *const u64,
        np: *const u64,
        n0: u64,
        rep: i32,
    );
    fn crown_asm_rsaz_1024_mul_avx2(
        rp: *mut u64,
        ap: *const u64,
        bp: *const u64,
        np: *const u64,
        n0: u64,
    );
    fn crown_asm_rsaz_1024_norm2red_avx2(red: *mut u64, norm: *const u64);
    fn crown_asm_rsaz_1024_red2norm_avx2(norm: *mut u64, red: *const u64);
    fn crown_asm_rsaz_1024_scatter5_avx2(tbl: *mut u64, val: *const u64, i: i32);
    fn crown_asm_rsaz_1024_gather5_avx2(val: *mut u64, tbl: *const u64, i: i32);
    fn crown_asm_rsaz_avx2_eligible() -> i32;
}

/// Word count of the 512-bit helpers' operands (R = 2^512).
pub const LIMBS_512: usize = 8;

/// Word count of a 1024-bit number in normal form (R = 2^1024 for the C
/// callers; the AMM's internal R is 2^1044).
pub const LIMBS_1024: usize = 16;

/// Word count of the AVX2 29-bit-digit redundant form (36 digits + 4 zero
/// pad words, 320 bytes).
pub const RED_LEN: usize = 40;

/// Table stride in u64 words for `scatter4`/`gather4` (128 bytes per limb).
pub const SCATTER4_STRIDE: usize = 16;

/// Table span in u64 words for `scatter5`/`gather5` (9 groups * 512 bytes).
pub const SCATTER5_WORDS: usize = 576;

/// `out = a^2` Montgomery-squared `times` times modulo `n`.
///
/// One iteration computes `a^2 * R^-1 mod n` with R = 2^512; feeding the
/// output back in keeps the value in Montgomery form, matching the
/// square-and-multiply loop in `RSAZ_512_mod_exp`.
#[cfg(crown_x86_64_asm_exp)]
pub fn sqr_512(out: &mut [u64], a: &[u64], n: &[u64], n0: u64, times: u32) {
    assert_eq!(out.len(), LIMBS_512);
    assert_eq!(a.len(), LIMBS_512);
    assert_eq!(n.len(), LIMBS_512);
    assert!(
        times >= 1 && times <= i32::MAX as u32,
        "rsaz_512_sqr requires 1 <= times <= i32::MAX"
    );
    // SAFETY: `out`, `a`, and `n` each hold exactly 8 `u64` limbs and `times`
    // is a positive `i32`.
    unsafe {
        crown_asm_rsaz_512_sqr(out.as_mut_ptr(), a.as_ptr(), n.as_ptr(), n0, times as i32);
    }
}

/// `out = a * b * R^-1 mod n` with R = 2^512 (Montgomery multiplication).
#[cfg(crown_x86_64_asm_exp)]
pub fn mul_512(out: &mut [u64], a: &[u64], b: &[u64], n: &[u64], n0: u64) {
    assert_eq!(out.len(), LIMBS_512);
    assert_eq!(a.len(), LIMBS_512);
    assert_eq!(b.len(), LIMBS_512);
    assert_eq!(n.len(), LIMBS_512);
    // SAFETY: `out`, `a`, `b`, and `n` each hold exactly 8 `u64` limbs.
    unsafe {
        crown_asm_rsaz_512_mul(out.as_mut_ptr(), a.as_ptr(), b.as_ptr(), n.as_ptr(), n0);
    }
}

/// `out = a * R^-1 mod n` (Montgomery reduction by the constant 1).
#[cfg(crown_x86_64_asm_exp)]
pub fn mul_by_one_512(out: &mut [u64], a: &[u64], n: &[u64], n0: u64) {
    assert_eq!(out.len(), LIMBS_512);
    assert_eq!(a.len(), LIMBS_512);
    assert_eq!(n.len(), LIMBS_512);
    // SAFETY: `out`, `a`, and `n` each hold exactly 8 `u64` limbs.
    unsafe {
        crown_asm_rsaz_512_mul_by_one(out.as_mut_ptr(), a.as_ptr(), n.as_ptr(), n0);
    }
}

/// `out = a * tbl[power] * R^-1 mod n`, gathering from a scattered table.
#[cfg(crown_x86_64_asm_exp)]
pub fn mul_gather4_512(out: &mut [u64], a: &[u64], tbl: &[u64], n: &[u64], n0: u64, power: u32) {
    assert_eq!(out.len(), LIMBS_512);
    assert_eq!(a.len(), LIMBS_512);
    assert_eq!(n.len(), LIMBS_512);
    assert!(tbl.len() >= SCATTER4_STRIDE * LIMBS_512);
    assert!(power < SCATTER4_STRIDE as u32);
    // SAFETY: `out`, `a`, `n` hold 8 limbs, `tbl` holds at least 16 * 8 limbs,
    // and `power < 16`.
    unsafe {
        crown_asm_rsaz_512_mul_gather4(
            out.as_mut_ptr(),
            a.as_ptr(),
            tbl.as_ptr(),
            n.as_ptr(),
            n0,
            power,
        );
    }
}

/// `out = a * out * R^-1 mod n` (reading `out` as the multiplicand) and
/// scattering the result as table entry `power`. Used to build successive
/// powers of `a` in the scattered window table.
#[cfg(crown_x86_64_asm_exp)]
pub fn mul_scatter4_512(
    out: &mut [u64],
    a: &[u64],
    n: &[u64],
    n0: u64,
    tbl: &mut [u64],
    power: u32,
) {
    assert_eq!(out.len(), LIMBS_512);
    assert_eq!(a.len(), LIMBS_512);
    assert_eq!(n.len(), LIMBS_512);
    assert!(tbl.len() >= SCATTER4_STRIDE * LIMBS_512);
    assert!(power < SCATTER4_STRIDE as u32);
    // SAFETY: `out`, `a`, `n` hold 8 limbs, `tbl` holds at least 16 * 8 limbs,
    // and `power < 16`.
    unsafe {
        crown_asm_rsaz_512_mul_scatter4(
            out.as_mut_ptr(),
            a.as_ptr(),
            n.as_ptr(),
            n0,
            tbl.as_mut_ptr(),
            power,
        );
    }
}

/// Store `val` as table entry `power`. Layout is structure-of-arrays:
/// limb `i` of entry `power` lives at `tbl[power + i * 16]`.
#[cfg(crown_x86_64_asm_exp)]
pub fn scatter4_512(tbl: &mut [u64], val: &[u64], power: u32) {
    assert_eq!(val.len(), LIMBS_512);
    assert!(tbl.len() >= SCATTER4_STRIDE * LIMBS_512);
    assert!(power < SCATTER4_STRIDE as u32);
    // SAFETY: `val` holds 8 limbs, `tbl` holds at least 16 * 8 limbs, and
    // `power < 16`.
    unsafe {
        crown_asm_rsaz_512_scatter4(tbl.as_mut_ptr(), val.as_ptr(), power as i32);
    }
}

/// Load table entry `power` into `val` (inverse of [`scatter4_512`]).
#[cfg(crown_x86_64_asm_exp)]
pub fn gather4_512(val: &mut [u64], tbl: &[u64], power: u32) {
    assert_eq!(val.len(), LIMBS_512);
    assert!(tbl.len() >= SCATTER4_STRIDE * LIMBS_512);
    assert!(power < SCATTER4_STRIDE as u32);
    // SAFETY: `val` holds 8 limbs, `tbl` holds at least 16 * 8 limbs, and
    // `power < 16`.
    unsafe {
        crown_asm_rsaz_512_gather4(val.as_mut_ptr(), tbl.as_ptr(), power as i32);
    }
}

/// `rp = ap * bp * R^-1 mod np` in the 29-bit-digit redundant form
/// (R = 2^1044). All four buffers are [`RED_LEN`] words.
#[cfg(crown_x86_64_asm_exp)]
pub fn mul_1024_avx2(out: &mut [u64], a: &[u64], b: &[u64], n: &[u64], n0: u64) {
    assert_eq!(out.len(), RED_LEN);
    assert_eq!(a.len(), RED_LEN);
    assert_eq!(b.len(), RED_LEN);
    assert_eq!(n.len(), RED_LEN);
    assert!(has_avx2(), "AVX2 required for rsaz_1024_mul_avx2");
    // SAFETY: All four buffers hold `RED_LEN` (40) `u64` words and AVX2
    // support was verified above via `has_avx2()`.
    unsafe {
        crown_asm_rsaz_1024_mul_avx2(out.as_mut_ptr(), a.as_ptr(), b.as_ptr(), n.as_ptr(), n0);
    }
}

/// `rp = ap^(2^rep) * R^-(2^rep - 1) mod np` — `rep` successive Montgomery
/// squarings in the redundant form.
#[cfg(crown_x86_64_asm_exp)]
pub fn sqr_1024_avx2(out: &mut [u64], a: &[u64], n: &[u64], n0: u64, rep: u32) {
    assert_eq!(out.len(), RED_LEN);
    assert_eq!(a.len(), RED_LEN);
    assert_eq!(n.len(), RED_LEN);
    assert!(
        rep >= 1 && rep <= i32::MAX as u32,
        "rsaz_1024_sqr_avx2 requires 1 <= rep <= i32::MAX"
    );
    assert!(has_avx2(), "AVX2 required for rsaz_1024_sqr_avx2");
    // SAFETY: All buffers hold `RED_LEN` (40) `u64` words, `rep` is a positive
    // `i32`, and AVX2 support was verified above via `has_avx2()`.
    unsafe {
        crown_asm_rsaz_1024_sqr_avx2(out.as_mut_ptr(), a.as_ptr(), n.as_ptr(), n0, rep as i32);
    }
}

/// Convert a normal 16-limb little-endian value into the 40-word
/// 29-bit-digit redundant form.
#[cfg(crown_x86_64_asm_exp)]
pub fn norm2red_1024(red: &mut [u64], norm: &[u64]) {
    assert_eq!(red.len(), RED_LEN);
    assert_eq!(norm.len(), LIMBS_1024);
    // SAFETY: `red` holds 40 `u64` words and `norm` holds 16 `u64` words.
    unsafe {
        crown_asm_rsaz_1024_norm2red_avx2(red.as_mut_ptr(), norm.as_ptr());
    }
}

/// Convert a 40-word redundant-form value back to 16 normal limbs.
#[cfg(crown_x86_64_asm_exp)]
pub fn red2norm_1024(norm: &mut [u64], red: &[u64]) {
    assert_eq!(norm.len(), LIMBS_1024);
    assert_eq!(red.len(), RED_LEN);
    // SAFETY: `norm` holds 16 `u64` words and `red` holds 40 `u64` words.
    unsafe {
        crown_asm_rsaz_1024_red2norm_avx2(norm.as_mut_ptr(), red.as_ptr());
    }
}

/// Store redundant-form `val` as scatter5 table entry `i` (0..32).
#[cfg(crown_x86_64_asm_exp)]
pub fn scatter5_1024_avx2(tbl: &mut [u64], val: &[u64], i: u32) {
    assert_eq!(val.len(), RED_LEN);
    assert!(tbl.len() >= SCATTER5_WORDS);
    assert!(i < 32);
    assert!(has_avx2(), "AVX2 required for rsaz_1024_scatter5_avx2");
    // SAFETY: `val` holds 40 words, `tbl` holds at least `SCATTER5_WORDS`,
    // `i < 32`, and AVX2 support was verified above.
    unsafe {
        crown_asm_rsaz_1024_scatter5_avx2(tbl.as_mut_ptr(), val.as_ptr(), i as i32);
    }
}

/// Load scatter5 table entry `i` into `val` (inverse of [`scatter5_1024_avx2`]).
///
/// The table buffer must be 32-byte aligned: the routine loads it with
/// `vmovdqa` (OpenSSL 64-byte-aligns its storage).
#[cfg(crown_x86_64_asm_exp)]
pub fn gather5_1024_avx2(val: &mut [u64], tbl: &[u64], i: u32) {
    assert_eq!(val.len(), RED_LEN);
    assert!(tbl.len() >= SCATTER5_WORDS);
    assert!(i < 32);
    assert!(
        (tbl.as_ptr() as usize).is_multiple_of(32),
        "rsaz_1024_gather5_avx2 table must be 32-byte aligned"
    );
    assert!(has_avx2(), "AVX2 required for rsaz_1024_gather5_avx2");
    // SAFETY: `val` holds 40 words, `tbl` holds at least `SCATTER5_WORDS` and
    // is 32-byte aligned for `vmovdqa`, `i < 32`, and AVX2 support was verified.
    unsafe {
        crown_asm_rsaz_1024_gather5_avx2(val.as_mut_ptr(), tbl.as_ptr(), i as i32);
    }
}

/// True when the CPU and OS expose AVX2 (`crown_asm_OPENSSL_ia32cap_P[2]` bit 5).
#[cfg(crown_x86_64_asm_exp)]
#[inline]
pub(crate) fn has_avx2() -> bool {
    crate::utils::cpuid::ia32cap(2) & (1 << 5) != 0
}

/// True when OpenSSL's `rsaz_avx2_eligible` heuristic selects the AVX2
/// 1024-bit RSAZ driver: AVX2 is present and BMI2+ADX are not both present
/// (CPUs with BMI2+ADX prefer the ADX `mont5` path instead).
#[cfg(crown_x86_64_asm_exp)]
pub fn avx2_eligible() -> bool {
    let _ = crate::utils::cpuid::ia32cap(2);
    // SAFETY: `crown_asm_OPENSSL_ia32cap_P` was initialized above via `ia32cap(2)`
    // and `crown_asm_rsaz_avx2_eligible` only reads its capability word.
    unsafe { crown_asm_rsaz_avx2_eligible() != 0 }
}

// ---------------------------------------------------------------------------
// Drivers: ports of crypto/bn/rsaz_exp.c
// ---------------------------------------------------------------------------

use crate::internal::bn::{Bn, Montgomery};
use alloc::vec::Vec;
use subtle::{ConditionallySelectable, ConstantTimeEq, ConstantTimeLess};
use zeroize::Zeroize;

/// 64-byte aligned scratch storage for the scatter tables.
#[repr(align(64))]
struct Aligned<const N: usize>([u64; N]);

/// Widen `v` to `num` limbs.
///
/// Scans a fixed `num` slots and selects zeros past `v.limbs.len()`, so a short
/// secret exponent is not distinguished by a `.zip()` trip count.
fn pad(v: &Bn, num: usize) -> Vec<u64> {
    let mut out = alloc::vec![0u64; num];
    let zero_slice = [0u64; 1];
    let actual_len = v.limbs.len();
    let (slice, last_idx) = if actual_len == 0 {
        (&zero_slice[..], 0usize)
    } else {
        (&v.limbs[..], actual_len - 1)
    };
    for (idx, slot) in out.iter_mut().enumerate() {
        let clamped = idx.min(last_idx);
        let in_bounds = (idx as u64).ct_lt(&(actual_len as u64));
        *slot = u64::conditional_select(&0u64, &slice[clamped], in_bounds);
    }
    out
}

/// Subtract `m` once when `v >= m`, for results below `2*m`.
///
/// Always performs the subtraction and a word-wise select. There is no
/// early-exit comparison and no branch on the predicate.
fn reduce_once(v: &mut [u64], m: &[u64]) {
    debug_assert_eq!(v.len(), m.len());
    let mut diff = alloc::vec![0u64; v.len()];
    let mut borrow = 0u64;
    for i in 0..v.len() {
        let (d1, b1) = v[i].overflowing_sub(m[i]);
        let (d2, b2) = d1.overflowing_sub(borrow);
        diff[i] = d2;
        borrow = u64::from(b1) | u64::from(b2);
    }
    // `v < m` iff the subtraction borrowed. `v >= m` selects the difference.
    let ge = borrow.ct_eq(&0);
    for i in 0..v.len() {
        v[i] = u64::conditional_select(&v[i], &diff[i], ge);
    }
    diff.zeroize();
}

/// RSAZ-backed `a^e mod n` returned in Montgomery form, matching
/// [`Montgomery::pow_consttime`]'s contract.
///
/// Returns `None` when the modulus size or CPU features do not apply, so
/// the caller falls back to the mont5 stack.
#[cfg(crown_x86_64_asm_exp)]
pub(crate) fn mod_exp(mont: &Montgomery, a_mont: &Bn, e: &Bn) -> Option<Bn> {
    let num = mont.limbs;
    if !matches!(num, LIMBS_512 | LIMBS_1024) {
        return None;
    }
    if num == LIMBS_1024 && !avx2_eligible() {
        return None;
    }
    // A zero exponent is a real input (a^0 = 1). Running it through the same
    // windowed permutation as every other exponent keeps the limb count and
    // the control flow independent of `e`.
    // RSAZ takes the base in the normal domain.
    let mut a_norm = mont.from_mont(a_mont);
    let mut base = pad(&a_norm, num);
    let mut exponent = pad(e, num);
    let mut m = pad(&mont.n, num);
    let mut rr = pad(&mont.r2, num);
    let n0 = mont.n0;
    let normal: Vec<u64> = if num == LIMBS_512 {
        let mut b = [0u64; LIMBS_512];
        let mut x = [0u64; LIMBS_512];
        let mut md = [0u64; LIMBS_512];
        let mut r = [0u64; LIMBS_512];
        b.copy_from_slice(&base);
        x.copy_from_slice(&exponent);
        md.copy_from_slice(&m);
        r.copy_from_slice(&rr);
        let mut produced = mod_exp_512(&b, &x, &md, n0, &r);
        let out = produced.to_vec();
        produced.zeroize();
        b.zeroize();
        x.zeroize();
        md.zeroize();
        r.zeroize();
        out
    } else {
        let mut b = [0u64; LIMBS_1024];
        let mut x = [0u64; LIMBS_1024];
        let mut md = [0u64; LIMBS_1024];
        let mut r = [0u64; LIMBS_1024];
        b.copy_from_slice(&base);
        x.copy_from_slice(&exponent);
        md.copy_from_slice(&m);
        r.copy_from_slice(&rr);
        let mut produced = mod_exp_1024(&b, &x, &md, n0, &r);
        let out = produced.to_vec();
        produced.zeroize();
        b.zeroize();
        x.zeroize();
        md.zeroize();
        r.zeroize();
        out
    };
    // `reduce_once` already folded the single conditional subtraction, so the
    // value is in `[0, n)`. Re-enter Montgomery form at a fixed limb width
    // (no `normalize`, no `lt` branch on the secret result).
    let mut result = Bn { limbs: normal };
    let mut limbs = alloc::vec![0u64; num];
    mont.to_mont_limbs_ct(&result, &mut limbs);
    let out = Bn { limbs };
    result.zeroize();
    a_norm.zeroize();
    base.zeroize();
    exponent.zeroize();
    m.zeroize();
    rr.zeroize();
    Some(out)
}

/// `RSAZ_512_mod_exp` (R = 2^512).
#[cfg(crown_x86_64_asm_exp)]
fn mod_exp_512(
    base: &[u64; LIMBS_512],
    exponent: &[u64; LIMBS_512],
    m: &[u64; LIMBS_512],
    n0: u64,
    rr: &[u64; LIMBS_512],
) -> [u64; LIMBS_512] {
    let mut table = Aligned::<{ 16 * LIMBS_512 }>([0u64; 16 * LIMBS_512]);
    let mut a_inv = [0u64; LIMBS_512];
    let mut temp = [0u64; LIMBS_512];

    // table[0] = R mod m = -m
    let mut minus_m = [0u64; LIMBS_512];
    minus_m[0] = 0u64.wrapping_sub(m[0]);
    for i in 1..LIMBS_512 {
        minus_m[i] = !m[i];
    }
    scatter4_512(&mut table.0, &minus_m, 0);

    // table[1] = base * R
    mul_512(&mut a_inv, base, rr, m, n0);
    scatter4_512(&mut table.0, &a_inv, 1);

    // table[2] = (base * R)^2 / R
    let a_owned = a_inv;
    sqr_512(&mut temp, &a_owned, m, n0, 1);
    scatter4_512(&mut table.0, &temp, 2);

    // table[3..16]
    for index in 3..16u32 {
        let a_owned = a_inv;
        mul_scatter4_512(&mut temp, &a_owned, m, n0, &mut table.0, index);
    }

    let mut bytes = [0u8; 64];
    for (i, &limb) in exponent.iter().enumerate() {
        bytes[i * 8..i * 8 + 8].copy_from_slice(&limb.to_le_bytes());
    }

    let mut wvalue = bytes[63];
    gather4_512(&mut temp, &table.0, u32::from(wvalue >> 4));
    let t_owned = temp;
    sqr_512(&mut temp, &t_owned, m, n0, 4);
    let t_owned = temp;
    mul_gather4_512(
        &mut temp,
        &t_owned,
        &table.0,
        m,
        n0,
        u32::from(wvalue & 0x0f),
    );

    for index in (0..=62).rev() {
        wvalue = bytes[index];
        let t_owned = temp;
        sqr_512(&mut temp, &t_owned, m, n0, 4);
        let t_owned = temp;
        mul_gather4_512(&mut temp, &t_owned, &table.0, m, n0, u32::from(wvalue >> 4));
        let t_owned = temp;
        sqr_512(&mut temp, &t_owned, m, n0, 4);
        let t_owned = temp;
        mul_gather4_512(
            &mut temp,
            &t_owned,
            &table.0,
            m,
            n0,
            u32::from(wvalue & 0x0f),
        );
    }

    let mut t_owned = temp;
    mul_by_one_512(&mut temp, &t_owned, m, n0);
    t_owned.zeroize();
    reduce_once(&mut temp, m);
    let out = temp;
    temp.zeroize();
    table.0.zeroize();
    a_inv.zeroize();
    bytes.zeroize();
    minus_m.zeroize();
    out
}

/// `RSAZ_1024_mod_exp_avx2` (AMM R = 2^1044, redundant 29-bit digits).
#[cfg(crown_x86_64_asm_exp)]
fn mod_exp_1024(
    base: &[u64; LIMBS_1024],
    exponent: &[u64; LIMBS_1024],
    m: &[u64; LIMBS_1024],
    n0: u64,
    rr: &[u64; LIMBS_1024],
) -> [u64; LIMBS_1024] {
    let mut m_red = [0u64; RED_LEN];
    norm2red_1024(&mut m_red, m);
    let mut a_red = [0u64; RED_LEN];
    norm2red_1024(&mut a_red, base);
    let mut r2_red = [0u64; RED_LEN];
    norm2red_1024(&mut r2_red, rr);

    let mut one = [0u64; RED_LEN];
    one[0] = 1;
    let mut two80 = [0u64; RED_LEN];
    two80[2] = 1 << 22;

    let mut table = Aligned::<SCATTER5_WORDS>([0u64; SCATTER5_WORDS]);
    let mut result = [0u64; RED_LEN];
    let mut a_inv = [0u64; RED_LEN];

    // R2 = RR^2 * 2^80 (bridges 2^1024 and the AMM's 2^1044).
    let x = r2_red;
    mul_1024_avx2(&mut r2_red, &x, &x, &m_red, n0);
    let x = r2_red;
    mul_1024_avx2(&mut r2_red, &x, &two80, &m_red, n0);

    macro_rules! sqr_into {
        ($out:expr, $a:expr) => {{
            let a = $a;
            sqr_1024_avx2(&mut $out, &a, &m_red, n0, 1);
        }};
    }
    macro_rules! mul_into {
        ($out:expr, $a:expr, $b:expr) => {{
            let a = $a;
            let b = $b;
            mul_1024_avx2(&mut $out, &a, &b, &m_red, n0);
        }};
    }
    macro_rules! scatter {
        ($val:expr, $i:expr) => {{
            let v = $val;
            scatter5_1024_avx2(&mut table.0, &v, $i);
        }};
    }
    macro_rules! gather {
        ($val:expr, $i:expr) => {{
            gather5_1024_avx2(&mut $val, &table.0, $i);
        }};
    }

    // table[0] = one (R_amm mod m), table[1] = base * R_amm.
    mul_into!(result, r2_red, one);
    scatter!(result, 0);
    mul_into!(a_inv, a_red, r2_red);
    scatter!(a_inv, 1);

    sqr_into!(result, a_inv);
    scatter!(result, 2);
    sqr_into!(result, result);
    scatter!(result, 4);
    sqr_into!(result, result);
    scatter!(result, 8);
    sqr_into!(result, result);
    scatter!(result, 16);
    mul_into!(result, result, a_inv);
    scatter!(result, 17);

    gather!(result, 2);
    mul_into!(result, result, a_inv);
    scatter!(result, 3);
    sqr_into!(result, result);
    scatter!(result, 6);
    sqr_into!(result, result);
    scatter!(result, 12);
    sqr_into!(result, result);
    scatter!(result, 24);
    mul_into!(result, result, a_inv);
    scatter!(result, 25);

    gather!(result, 4);
    mul_into!(result, result, a_inv);
    scatter!(result, 5);
    sqr_into!(result, result);
    scatter!(result, 10);
    sqr_into!(result, result);
    scatter!(result, 20);
    mul_into!(result, result, a_inv);
    scatter!(result, 21);

    gather!(result, 6);
    mul_into!(result, result, a_inv);
    scatter!(result, 7);
    sqr_into!(result, result);
    scatter!(result, 14);
    sqr_into!(result, result);
    scatter!(result, 28);
    mul_into!(result, result, a_inv);
    scatter!(result, 29);

    gather!(result, 8);
    mul_into!(result, result, a_inv);
    scatter!(result, 9);
    sqr_into!(result, result);
    scatter!(result, 18);
    mul_into!(result, result, a_inv);
    scatter!(result, 19);

    gather!(result, 10);
    mul_into!(result, result, a_inv);
    scatter!(result, 11);
    sqr_into!(result, result);
    scatter!(result, 22);
    mul_into!(result, result, a_inv);
    scatter!(result, 23);

    gather!(result, 12);
    mul_into!(result, result, a_inv);
    scatter!(result, 13);
    sqr_into!(result, result);
    scatter!(result, 26);
    mul_into!(result, result, a_inv);
    scatter!(result, 27);

    gather!(result, 14);
    mul_into!(result, result, a_inv);
    scatter!(result, 15);
    sqr_into!(result, result);
    scatter!(result, 30);
    mul_into!(result, result, a_inv);
    scatter!(result, 31);

    // First window: the top 8 bits of the exponent.
    let mut bytes = [0u8; 128];
    for (i, &limb) in exponent.iter().enumerate() {
        bytes[i * 8..i * 8 + 8].copy_from_slice(&limb.to_le_bytes());
    }
    let mut wvalue = u32::from(bytes[127] >> 3);
    gather!(result, wvalue);

    let mut index: i32 = 1014;
    while index > -1 {
        let r_owned = result;
        sqr_1024_avx2(&mut result, &r_owned, &m_red, n0, 5);
        let low = bytes[(index / 8) as usize] as u32;
        let high = bytes[(index / 8 + 1) as usize] as u32;
        wvalue = ((high << 8) | low) >> (index % 8) & 31;
        index -= 5;
        gather!(a_inv, wvalue);
        mul_into!(result, result, a_inv);
    }

    let r_owned = result;
    sqr_1024_avx2(&mut result, &r_owned, &m_red, n0, 4);
    wvalue = u32::from(bytes[0] & 15);
    gather!(a_inv, wvalue);
    mul_into!(result, result, a_inv);

    // Leave Montgomery form; `one` acts as the AMM's 1.
    mul_into!(result, result, one);

    let mut normal = [0u64; LIMBS_1024];
    red2norm_1024(&mut normal, &result);
    reduce_once(&mut normal, m);
    let out = normal;
    normal.zeroize();
    result.zeroize();
    a_inv.zeroize();
    table.0.zeroize();
    bytes.zeroize();
    m_red.zeroize();
    a_red.zeroize();
    r2_red.zeroize();
    one.zeroize();
    two80.zeroize();
    out
}
