#![allow(dead_code, unused_imports)]
//! Curve25519 field arithmetic in radix-2^64 (four 64-bit limbs).
//!
//! Values are little-endian limb vectors, partially reduced mod
//! `2^256 - 38` (= 2p). Only [`to_bytes`] fully reduces to `[0, p)`.
//! When the `asm` feature is enabled the x25519-x86_64.pl helpers in
//! [`crate::ed25519::asm`] implement the arithmetic; otherwise these
//! portable routines match the same invariants.

use subtle::{Choice, ConditionallySelectable};

pub type Fe64 = [u64; 4];

pub const ZERO: Fe64 = [0, 0, 0, 0];
#[cfg(test)]
pub const ONE: Fe64 = [1, 0, 0, 0];

/// Load a 32-byte little-endian value; the top bit is masked off, as in
/// OpenSSL's `fe64_frombytes` / X25519 point decoding.
pub fn from_bytes(s: &[u8; 32]) -> Fe64 {
    let mut h = ZERO;
    for i in 0..4 {
        h[i] = u64::from_le_bytes(s[i * 8..i * 8 + 8].try_into().unwrap());
    }
    h[3] &= 0x7fff_ffff_ffff_ffff;
    h
}

/// Fully reduce and serialize as 32 little-endian bytes.
pub fn to_bytes(h: &Fe64) -> [u8; 32] {
    #[cfg(crown_x86_64_asm_exp)]
    if crate::ed25519::asm::fe64_eligible() {
        return crate::ed25519::asm::fe64_tobytes(h);
    }
    to_bytes_generic(h)
}

fn to_bytes_generic(h: &Fe64) -> [u8; 32] {
    // Fold bit 255 using 2^255 ≡ 19, then conditionally subtract p.
    let mut n = *h;
    let top = n[3] >> 63;
    n[3] &= 0x7fff_ffff_ffff_ffff;
    let mut c = 19u128 * top as u128;
    for limb in n.iter_mut() {
        let s = *limb as u128 + c;
        *limb = s as u64;
        c = s >> 64;
    }
    debug_assert_eq!(c, 0);

    // t = n + 19; if t >= 2^255 then n >= p, and t - 2^255 = n - p.
    let mut t = n;
    let mut c = 19u128;
    for limb in t.iter_mut() {
        let s = *limb as u128 + c;
        *limb = s as u64;
        c = s >> 64;
    }
    debug_assert_eq!(c, 0);

    let ge_p = Choice::from((t[3] >> 63) as u8);
    t[3] &= 0x7fff_ffff_ffff_ffff;
    for i in 0..4 {
        n[i] = u64::conditional_select(&n[i], &t[i], ge_p);
    }

    let mut out = [0u8; 32];
    for i in 0..4 {
        out[i * 8..i * 8 + 8].copy_from_slice(&n[i].to_le_bytes());
    }
    out
}

pub fn add(f: &Fe64, g: &Fe64) -> Fe64 {
    #[cfg(crown_x86_64_asm_exp)]
    if crate::ed25519::asm::fe64_eligible() {
        return crate::ed25519::asm::fe64_add(f, g);
    }
    add_generic(f, g)
}

fn add_generic(f: &Fe64, g: &Fe64) -> Fe64 {
    let mut h = ZERO;
    let mut c = 0u128;
    for i in 0..4 {
        let s = f[i] as u128 + g[i] as u128 + c;
        h[i] = s as u64;
        c = s >> 64;
    }
    // 2^256 ≡ 38 (mod 2^256-38)
    fold38(&mut h, c as u64);
    h
}

pub fn sub(f: &Fe64, g: &Fe64) -> Fe64 {
    #[cfg(crown_x86_64_asm_exp)]
    if crate::ed25519::asm::fe64_eligible() {
        return crate::ed25519::asm::fe64_sub(f, g);
    }
    sub_generic(f, g)
}

fn sub_generic(f: &Fe64, g: &Fe64) -> Fe64 {
    let mut h = ZERO;
    let mut borrow = 0u64;
    for i in 0..4 {
        let (d1, b1) = f[i].overflowing_sub(g[i]);
        let (d2, b2) = d1.overflowing_sub(borrow);
        h[i] = d2;
        borrow = (b1 as u64) | (b2 as u64);
    }
    // Borrowed 2^256 ≡ 38 (mod 2^256 - 38): two unconditional branchless
    // subtract-folds absorb any double-borrow.
    fold38_sub(&mut h, borrow);
    h
}

pub fn mul(f: &Fe64, g: &Fe64) -> Fe64 {
    #[cfg(crown_x86_64_asm_exp)]
    if crate::ed25519::asm::fe64_eligible() {
        return crate::ed25519::asm::fe64_mul(f, g);
    }
    mul_generic(f, g)
}

fn mul_generic(f: &Fe64, g: &Fe64) -> Fe64 {
    let mut t = [0u64; 8];
    for i in 0..4 {
        let mut carry = 0u128;
        for j in 0..4 {
            let idx = i + j;
            let s = t[idx] as u128 + (f[i] as u128) * (g[j] as u128) + carry;
            t[idx] = s as u64;
            carry = s >> 64;
        }
        t[i + 4] = carry as u64;
    }
    reduce_wide(&t)
}

pub fn sq(f: &Fe64) -> Fe64 {
    #[cfg(crown_x86_64_asm_exp)]
    if crate::ed25519::asm::fe64_eligible() {
        return crate::ed25519::asm::fe64_sqr(f);
    }
    mul_generic(f, f)
}

/// `h = f * 121666` (the Curve25519 a24+1 used by the Montgomery ladder).
pub fn mul121666(f: &Fe64) -> Fe64 {
    #[cfg(crown_x86_64_asm_exp)]
    if crate::ed25519::asm::fe64_eligible() {
        return crate::ed25519::asm::fe64_mul121666(f);
    }
    mul121666_generic(f)
}

fn mul121666_generic(f: &Fe64) -> Fe64 {
    let mut h = ZERO;
    let mut carry = 0u128;
    for i in 0..4 {
        let s = f[i] as u128 * 121666 + carry;
        h[i] = s as u64;
        carry = s >> 64;
    }
    fold38(&mut h, carry as u64);
    h
}

/// Constant-time swap of two field elements when `bit` is 0 or 1.
pub fn cswap(a: &mut Fe64, b: &mut Fe64, bit: u64) {
    let choice = Choice::from((bit & 1) as u8);
    for i in 0..4 {
        u64::conditional_swap(&mut a[i], &mut b[i], choice);
    }
}

/// Reciprocal `z^(p-2)` via the ref10 addition chain.
pub fn invert(z: &Fe64) -> Fe64 {
    let sq = |x: &Fe64| sq(x);
    let mut t0 = sq(z);
    let mut t1 = sq(&t0);
    t1 = sq(&t1);
    t1 = mul(z, &t1);
    t0 = mul(&t0, &t1);

    let mut t2 = sq(&t0);
    t1 = mul(&t1, &t2);

    t2 = sq(&t1);
    for _ in 1..5 {
        t2 = sq(&t2);
    }
    t1 = mul(&t2, &t1);

    t2 = sq(&t1);
    for _ in 1..10 {
        t2 = sq(&t2);
    }
    t2 = mul(&t2, &t1);

    let mut t3 = sq(&t2);
    for _ in 1..20 {
        t3 = sq(&t3);
    }
    t2 = mul(&t3, &t2);

    for _ in 0..10 {
        t2 = sq(&t2);
    }
    t1 = mul(&t2, &t1);

    t2 = sq(&t1);
    for _ in 1..50 {
        t2 = sq(&t2);
    }
    t2 = mul(&t2, &t1);

    t3 = sq(&t2);
    for _ in 1..100 {
        t3 = sq(&t3);
    }
    t2 = mul(&t3, &t2);

    t2 = sq(&t2);
    for _ in 1..50 {
        t2 = sq(&t2);
    }
    t1 = mul(&t2, &t1);

    t1 = sq(&t1);
    for _ in 1..5 {
        t1 = sq(&t1);
    }
    mul(&t1, &t0)
}

fn fold38(h: &mut Fe64, mut extra: u64) {
    // Two unconditional folds absorb any u64 carry: fold 1 leaves carry <= 1
    // (clearing h[2..4] whenever carry == 1), so fold 2 always ends with 0.
    for _ in 0..2 {
        let mut c = 38u128 * extra as u128;
        for limb in h.iter_mut() {
            let s = *limb as u128 + c;
            *limb = s as u64;
            c = s >> 64;
        }
        extra = c as u64;
    }
    debug_assert_eq!(extra, 0);
}

fn fold38_sub(h: &mut Fe64, mut borrow: u64) {
    // Two unconditional branchless subtract-folds absorb both single and
    // double borrows modulo 2^256 - 38.
    for _ in 0..2 {
        let mut sub = 38u64 & 0u64.wrapping_sub(borrow);
        for limb in h.iter_mut() {
            let (d, b) = limb.overflowing_sub(sub);
            *limb = d;
            sub = b as u64;
        }
        borrow = sub;
    }
    debug_assert_eq!(borrow, 0);
}

fn reduce_wide(t: &[u64; 8]) -> Fe64 {
    // value = t[0..4] + t[4..8] * 2^256 ≡ t[0..4] + t[4..8] * 38
    let mut h = ZERO;
    let mut c = 0u128;
    for i in 0..4 {
        let s = t[i] as u128 + 38u128 * (t[i + 4] as u128) + c;
        h[i] = s as u64;
        c = s >> 64;
    }
    fold38(&mut h, c as u64);
    h
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Portable routines must agree with the x25519-x86_64.pl helpers.
    #[cfg(crown_x86_64_asm_exp)]
    #[test]
    fn generic_matches_asm() {
        use crate::ed25519::asm;
        if !asm::fe64_eligible() {
            return;
        }
        let mut x = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        for n in 0..16 {
            let mut a = [0u64; 4];
            let mut b = [0u64; 4];
            for i in 0..4 {
                a[i] = next();
                b[i] = next();
            }
            a[3] &= 0x7fff_ffff_ffff_ffff;
            b[3] &= 0x7fff_ffff_ffff_ffff;

            let got = to_bytes_generic(&add_generic(&a, &b));
            let want = asm::fe64_tobytes(&asm::fe64_add(&a, &b));
            assert_eq!(got, want, "add n={n}");

            let got = to_bytes_generic(&sub_generic(&a, &b));
            let want = asm::fe64_tobytes(&asm::fe64_sub(&a, &b));
            assert_eq!(got, want, "sub n={n}");

            let got = to_bytes_generic(&mul_generic(&a, &b));
            let want = asm::fe64_tobytes(&asm::fe64_mul(&a, &b));
            assert_eq!(got, want, "mul n={n}");

            let got = to_bytes_generic(&mul121666_generic(&a));
            let want = asm::fe64_tobytes(&asm::fe64_mul121666(&a));
            assert_eq!(got, want, "mul121666 n={n}");
        }
    }

    #[test]
    fn invert_roundtrip() {
        let mut z = [0u64; 4];
        z[0] = 12345;
        z[1] = 6789;
        z[3] = 0x1234;
        let zi = invert(&z);
        let prod = mul(&z, &zi);
        assert_eq!(to_bytes(&prod), to_bytes(&ONE), "z * z^-1 == 1");
    }

    #[test]
    fn edge_carries_borrows_and_reductions() {
        // p = 2^255 - 19, 2p = 2^256 - 38, max = 2^256 - 1.
        let p_fe: Fe64 = [
            0xffff_ffff_ffff_ffed,
            u64::MAX,
            u64::MAX,
            0x7fff_ffff_ffff_ffff,
        ];
        let p_minus_1: Fe64 = [
            0xffff_ffff_ffff_ffec,
            u64::MAX,
            u64::MAX,
            0x7fff_ffff_ffff_ffff,
        ];
        let two_p: Fe64 = [0xffff_ffff_ffff_ffda, u64::MAX, u64::MAX, u64::MAX];
        let max_fe: Fe64 = [u64::MAX; 4];

        // Canonical reductions at exact boundaries: p -> 0, 2p -> 0, 2^256-1 -> 37.
        assert_eq!(to_bytes_generic(&p_fe), [0u8; 32]);
        assert_eq!(to_bytes_generic(&two_p), [0u8; 32]);
        let mut expect_37 = [0u8; 32];
        expect_37[0] = 37;
        assert_eq!(to_bytes_generic(&max_fe), expect_37);
        assert_eq!(to_bytes_generic(&add_generic(&p_minus_1, &ONE)), [0u8; 32]);

        // Double-borrow subtraction: 0 - (2^256 - 1) ≡ -37 ≡ p - 37 (mod p).
        let diff_max = sub_generic(&ZERO, &max_fe);
        let mut expect_p_minus_37 = to_bytes_generic(&p_minus_1);
        expect_p_minus_37[0] = 0xc8; // 0xed - 37 = 0xc8 (237 - 37 = 200)
        assert_eq!(to_bytes_generic(&diff_max), expect_p_minus_37);

        // 0 - (2^256 - 38) ≡ 0, 0 - (2^256 - 37) ≡ p - 1.
        assert_eq!(to_bytes_generic(&sub_generic(&ZERO, &two_p)), [0u8; 32]);
        let two_p_plus_1: Fe64 = [0xffff_ffff_ffff_ffdb, u64::MAX, u64::MAX, u64::MAX];
        assert_eq!(
            to_bytes_generic(&sub_generic(&ZERO, &two_p_plus_1)),
            to_bytes_generic(&p_minus_1)
        );

        // Double-carry addition and multiplication at max limb saturation.
        let sum_max = add_generic(&max_fe, &max_fe);
        let mut expect_74 = [0u8; 32];
        expect_74[0] = 74;
        assert_eq!(to_bytes_generic(&sum_max), expect_74);

        // (2^256 - 1)^2 ≡ 37^2 = 1369 (mod p).
        let sq_max = mul_generic(&max_fe, &max_fe);
        let mut expect_1369 = [0u8; 32];
        expect_1369[0] = (1369u16 & 0xff) as u8;
        expect_1369[1] = (1369u16 >> 8) as u8;
        assert_eq!(to_bytes_generic(&sq_max), expect_1369);

        // mul121666 on max_fe: 37 * 121666 = 4501642.
        let m121 = mul121666_generic(&max_fe);
        let mut expect_m121 = [0u8; 32];
        expect_m121[..4].copy_from_slice(&4_501_642u32.to_le_bytes());
        assert_eq!(to_bytes_generic(&m121), expect_m121);

        // fold38 with max extra = u64::MAX on max_fe:
        // (2^256 - 1) + 38 * (2^64 - 1) ≡ 37 + 38 * (2^64 - 1) (mod p).
        let mut folded = max_fe;
        fold38(&mut folded, u64::MAX);
        let expected_v = 37u128 + 38u128 * (u64::MAX as u128);
        let mut expect_folded = [0u8; 32];
        expect_folded[..16].copy_from_slice(&expected_v.to_le_bytes());
        assert_eq!(to_bytes_generic(&folded), expect_folded);

        // cswap behavior for bit = 0 and bit = 1.
        let mut a = p_minus_1;
        let mut b = ONE;
        cswap(&mut a, &mut b, 0);
        assert_eq!(a, p_minus_1);
        assert_eq!(b, ONE);
        cswap(&mut a, &mut b, 1);
        assert_eq!(a, ONE);
        assert_eq!(b, p_minus_1);
    }
}
