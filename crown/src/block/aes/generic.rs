#![allow(dead_code)] // software AES path: fallback and test oracle

//! Constant-time bitsliced pure Rust AES-128/192/256 implementation.
//!
//! Uses a 32-bit bitsliced representation (BearSSL `aes_ct` layout: 8 `u32`
//! bit-planes holding two 16-byte AES blocks, with bit `8*row + 2*col + blk`
//! of `q[b]` storing bit `b` of byte `(row, col)` of block `blk`) and a
//! Canright normal-basis tower-field `GF(((2^2)^2)^2)` S-box / inverse S-box.
//!
//! There are zero secret-dependent memory lookups and zero secret-dependent
//! branches across key expansion, encryption, and decryption.

use crate::block::aes::{
    BlockExpanded, AES128_KEY_SIZE, AES128_ROUNDS, AES192_KEY_SIZE, AES192_ROUNDS, AES256_KEY_SIZE,
    AES256_ROUNDS, POWX,
};
use zeroize::Zeroize;

/// Involutive 4 × (8×8) bit-matrix transposition between byte-packed columns
/// (`q[2*c + blk]` holding column `c` of block `blk` in little-endian byte
/// order) and 8 bit-planes (`q[b]` holding bit `b` of all 32 state bytes).
#[inline]
fn ortho(q: &mut [u32; 8]) {
    macro_rules! swapn {
        ($a:expr, $b:expr, $shift:expr, $mask:expr) => {{
            let a = q[$a];
            let b = q[$b];
            let t = ((a >> $shift) ^ b) & $mask;
            q[$b] = b ^ t;
            q[$a] = a ^ (t << $shift);
        }};
    }

    // Stage 1: transpose 2×2 bit blocks.
    swapn!(0, 1, 1, 0x5555_5555);
    swapn!(2, 3, 1, 0x5555_5555);
    swapn!(4, 5, 1, 0x5555_5555);
    swapn!(6, 7, 1, 0x5555_5555);

    // Stage 2: transpose 2-bit strips across 4×4 blocks.
    swapn!(0, 2, 2, 0x3333_3333);
    swapn!(1, 3, 2, 0x3333_3333);
    swapn!(4, 6, 2, 0x3333_3333);
    swapn!(5, 7, 2, 0x3333_3333);

    // Stage 3: transpose 4-bit strips across 8×8 blocks.
    swapn!(0, 4, 4, 0x0F0F_0F0F);
    swapn!(1, 5, 4, 0x0F0F_0F0F);
    swapn!(2, 6, 4, 0x0F0F_0F0F);
    swapn!(3, 7, 4, 0x0F0F_0F0F);
}

/// Multiplication in `GF(2^2)` with normal basis `[W^2, W]`.
#[inline(always)]
fn gf4_mul(a1: u32, a0: u32, b1: u32, b0: u32) -> (u32, u32) {
    let c = (a1 ^ a0) & (b1 ^ b0);
    ((a1 & b1) ^ c, (a0 & b0) ^ c)
}

/// Scaling by `N = W^2` in `GF(2^2)` normal basis `[W^2, W]`.
#[inline(always)]
fn gf4_mul_n(a1: u32, a0: u32) -> (u32, u32) {
    (a0, a1 ^ a0)
}

/// Multiplication in `GF(2^4)` with normal basis `[Z^4, Z]` over `GF(2^2)`.
#[inline(always)]
#[allow(clippy::too_many_arguments)]
fn gf16_mul(
    a3: u32,
    a2: u32,
    a1: u32,
    a0: u32,
    b3: u32,
    b2: u32,
    b1: u32,
    b0: u32,
) -> (u32, u32, u32, u32) {
    let (p1_1, p1_0) = gf4_mul(a3, a2, b3, b2);
    let (p0_1, p0_0) = gf4_mul(a1, a0, b1, b0);
    let (c1, c0) = gf4_mul(a3 ^ a1, a2 ^ a0, b3 ^ b1, b2 ^ b0);
    let (cn1, cn0) = gf4_mul_n(c1, c0);
    (p1_1 ^ cn1, p1_0 ^ cn0, p0_1 ^ cn1, p0_0 ^ cn0)
}

/// Inversion in `GF(2^4)` (with `0 -> 0`) in normal basis `[Z^4, Z]`.
#[inline(always)]
fn gf16_inv(a3: u32, a2: u32, a1: u32, a0: u32) -> (u32, u32, u32, u32) {
    let s1 = a3 ^ a1;
    let s0 = a2 ^ a0;
    // Square in GF(2^2) is swap `(s0, s1)`; scale by N = W^2 gives `(s1, s0 ^ s1)`.
    let (sn1, sn0) = gf4_mul_n(s0, s1);
    let (p1, p0) = gf4_mul(a3, a2, a1, a0);
    let d1 = sn1 ^ p1;
    let d0 = sn0 ^ p0;
    // Inverse in GF(2^2) is squaring = swap `(d0, d1)`.
    let (i1, i0) = (d0, d1);
    let (r3, r2) = gf4_mul(a1, a0, i1, i0);
    let (r1, r0) = gf4_mul(a3, a2, i1, i0);
    (r3, r2, r1, r0)
}

/// Multiplicative inversion in `GF(2^8)` (with `0 -> 0`) represented in the
/// Canright normal-basis tower field `GF(((2^2)^2)^2)` with `nu = W * Z^4`.
#[inline(always)]
fn tower_inv(a: [u32; 8]) -> [u32; 8] {
    let [a0, a1, a2, a3, a4, a5, a6, a7] = a;
    let s0 = a4 ^ a0;
    let s1 = a5 ^ a1;
    let s2 = a6 ^ a2;
    let s3 = a7 ^ a3;

    // (hi + lo)^2 * nu in the GF(2^4) normal basis.
    let sn0 = s1 ^ s3;
    let sn1 = s0 ^ s2;
    let sn2 = s2;
    let sn3 = s2 ^ s3;

    let (p3, p2, p1, p0) = gf16_mul(a7, a6, a5, a4, a3, a2, a1, a0);
    let (i3, i2, i1, i0) = gf16_inv(sn3 ^ p3, sn2 ^ p2, sn1 ^ p1, sn0 ^ p0);
    let (r7, r6, r5, r4) = gf16_mul(a3, a2, a1, a0, i3, i2, i1, i0);
    let (r3, r2, r1, r0) = gf16_mul(a7, a6, a5, a4, i3, i2, i1, i0);
    [r0, r1, r2, r3, r4, r5, r6, r7]
}

/// Bitsliced AES `SubBytes` across all 32 bytes in `q`.
#[inline]
pub(super) fn sub_bytes(q: &mut [u32; 8]) {
    let [x0, x1, x2, x3, x4, x5, x6, x7] = *q;

    // A2X: polynomial basis GF(2^8) -> Canright normal-basis tower field.
    let t = [
        x0 ^ x4 ^ x6,
        x0 ^ x2 ^ x5,
        x0 ^ x1 ^ x3 ^ x4 ^ x5 ^ x6,
        x0 ^ x3 ^ x4,
        x0 ^ x2 ^ x3 ^ x7,
        x0 ^ x1 ^ x3 ^ x5,
        x0 ^ x3 ^ x4 ^ x6 ^ x7,
        x0 ^ x3 ^ x6 ^ x7,
    ];

    let [r0, r1, r2, r3, r4, r5, r6, r7] = tower_inv(t);

    // Fused X2S = Aff * X2A, followed by XOR with 0x63 (bits 0, 1, 5, 6).
    q[0] = !(r1 ^ r2 ^ r3 ^ r4 ^ r5 ^ r6 ^ r7);
    q[1] = !(r0 ^ r2 ^ r7);
    q[2] = r1 ^ r5 ^ r7;
    q[3] = r0 ^ r1 ^ r3 ^ r5 ^ r7;
    q[4] = r0 ^ r1 ^ r2 ^ r6 ^ r7;
    q[5] = !(r0 ^ r4 ^ r5 ^ r7);
    q[6] = !(r1 ^ r2 ^ r3 ^ r5 ^ r6 ^ r7);
    q[7] = r1 ^ r2 ^ r4 ^ r5;
}

/// Bitsliced AES `InvSubBytes` across all 32 bytes in `q`.
#[inline]
pub(super) fn inv_sub_bytes(q: &mut [u32; 8]) {
    // Undo the +0x63 affine constant (bits 0, 1, 5, 6).
    let x0 = !q[0];
    let x1 = !q[1];
    let x2 = q[2];
    let x3 = q[3];
    let x4 = q[4];
    let x5 = !q[5];
    let x6 = !q[6];
    let x7 = q[7];

    // Fused S2X = A2X * InvAff_linear.
    let t = [
        x0 ^ x1 ^ x2 ^ x6 ^ x7,
        x1 ^ x5 ^ x7,
        x0 ^ x1 ^ x2 ^ x3 ^ x4 ^ x5,
        x0 ^ x1 ^ x3 ^ x6 ^ x7,
        x0 ^ x6,
        x2 ^ x3 ^ x4 ^ x6,
        x4 ^ x5 ^ x7,
        x1 ^ x3 ^ x4 ^ x5 ^ x6 ^ x7,
    ];

    let [r0, r1, r2, r3, r4, r5, r6, r7] = tower_inv(t);

    // X2A: Canright normal-basis tower field -> polynomial basis GF(2^8).
    q[0] = r0 ^ r2 ^ r5;
    q[1] = r0 ^ r1 ^ r3 ^ r4 ^ r5 ^ r7;
    q[2] = r2 ^ r4 ^ r5 ^ r6;
    q[3] = r0 ^ r2 ^ r3 ^ r5 ^ r6 ^ r7;
    q[4] = r6 ^ r7;
    q[5] = r0 ^ r1 ^ r4 ^ r6;
    q[6] = r2 ^ r5 ^ r6 ^ r7;
    q[7] = r2 ^ r3 ^ r5 ^ r7;
}

#[inline]
fn shift_rows(q: &mut [u32; 8]) {
    for x in q.iter_mut() {
        let v = *x;
        *x = (v & 0x0000_00FF)
            | ((v & 0x0000_FC00) >> 2)
            | ((v & 0x0000_0300) << 6)
            | ((v & 0x00F0_0000) >> 4)
            | ((v & 0x000F_0000) << 4)
            | ((v & 0xC000_0000) >> 6)
            | ((v & 0x3F00_0000) << 2);
    }
}

#[inline]
fn inv_shift_rows(q: &mut [u32; 8]) {
    for x in q.iter_mut() {
        let v = *x;
        *x = (v & 0x0000_00FF)
            | ((v & 0x0000_3F00) << 2)
            | ((v & 0x0000_C000) >> 6)
            | ((v & 0x00F0_0000) >> 4)
            | ((v & 0x000F_0000) << 4)
            | ((v & 0xFC00_0000) >> 2)
            | ((v & 0x0300_0000) << 6);
    }
}

#[inline]
fn mix_columns(q: &mut [u32; 8]) {
    let mut ab = [0u32; 8];
    let mut bcd = [0u32; 8];
    for i in 0..8 {
        let r1 = q[i].rotate_right(8);
        let t = q[i] ^ r1;
        ab[i] = t;
        bcd[i] = r1 ^ t.rotate_right(16);
    }
    q[0] = ab[7] ^ bcd[0];
    q[1] = ab[0] ^ ab[7] ^ bcd[1];
    q[2] = ab[1] ^ bcd[2];
    q[3] = ab[2] ^ ab[7] ^ bcd[3];
    q[4] = ab[3] ^ ab[7] ^ bcd[4];
    q[5] = ab[4] ^ bcd[5];
    q[6] = ab[5] ^ bcd[6];
    q[7] = ab[6] ^ bcd[7];
}

#[inline]
fn inv_mix_columns(q: &mut [u32; 8]) {
    // InvMixColumns(s) = MixColumns(s ^ 4 * (s ^ rotr16(s))), since
    // (4*Y^2 + 5) * (3*Y^3 + Y^2 + Y + 2) == 0xb*Y^3 + 0xd*Y^2 + 0x9*Y + 0xe
    // modulo (Y^4 + 1) in GF(2^8)[Y].
    let mut v = [0u32; 8];
    for i in 0..8 {
        v[i] = q[i] ^ q[i].rotate_right(16);
    }
    // Multiply `v` by 4 (xtime(xtime(v))) in GF(2^8) mod 0x11b and XOR into q.
    q[0] ^= v[6];
    q[1] ^= v[7] ^ v[6];
    q[2] ^= v[0] ^ v[7];
    q[3] ^= v[1] ^ v[6];
    q[4] ^= v[2] ^ v[7] ^ v[6];
    q[5] ^= v[3] ^ v[7];
    q[6] ^= v[4];
    q[7] ^= v[5];

    mix_columns(q);
}

#[inline]
fn add_round_key(q: &mut [u32; 8], skey: &[u32; 8]) {
    for i in 0..8 {
        q[i] ^= skey[i];
    }
}

/// Constant-time bitsliced AES single-block encryption.
pub fn encrypt_block_generic(c: &BlockExpanded, inout: &mut [u8]) {
    assert!(inout.len() >= 16);

    let mut q = [
        u32::from_le_bytes(inout[0..4].try_into().unwrap()),
        0,
        u32::from_le_bytes(inout[4..8].try_into().unwrap()),
        0,
        u32::from_le_bytes(inout[8..12].try_into().unwrap()),
        0,
        u32::from_le_bytes(inout[12..16].try_into().unwrap()),
        0,
    ];

    ortho(&mut q);
    add_round_key(&mut q, &c.skey[0]);

    for r in 1..c.rounds {
        sub_bytes(&mut q);
        shift_rows(&mut q);
        mix_columns(&mut q);
        add_round_key(&mut q, &c.skey[r]);
    }

    sub_bytes(&mut q);
    shift_rows(&mut q);
    add_round_key(&mut q, &c.skey[c.rounds]);
    ortho(&mut q);

    inout[0..4].copy_from_slice(&q[0].to_le_bytes());
    inout[4..8].copy_from_slice(&q[2].to_le_bytes());
    inout[8..12].copy_from_slice(&q[4].to_le_bytes());
    inout[12..16].copy_from_slice(&q[6].to_le_bytes());
}

/// Constant-time bitsliced AES single-block decryption.
pub fn decrypt_block_generic(c: &BlockExpanded, inout: &mut [u8]) {
    assert!(inout.len() >= 16);

    let mut q = [
        u32::from_le_bytes(inout[0..4].try_into().unwrap()),
        0,
        u32::from_le_bytes(inout[4..8].try_into().unwrap()),
        0,
        u32::from_le_bytes(inout[8..12].try_into().unwrap()),
        0,
        u32::from_le_bytes(inout[12..16].try_into().unwrap()),
        0,
    ];

    ortho(&mut q);
    add_round_key(&mut q, &c.skey[c.rounds]);
    inv_shift_rows(&mut q);
    inv_sub_bytes(&mut q);

    for r in (1..c.rounds).rev() {
        add_round_key(&mut q, &c.skey[r]);
        inv_mix_columns(&mut q);
        inv_shift_rows(&mut q);
        inv_sub_bytes(&mut q);
    }

    add_round_key(&mut q, &c.skey[0]);
    ortho(&mut q);

    inout[0..4].copy_from_slice(&q[0].to_le_bytes());
    inout[4..8].copy_from_slice(&q[2].to_le_bytes());
    inout[8..12].copy_from_slice(&q[4].to_le_bytes());
    inout[12..16].copy_from_slice(&q[6].to_le_bytes());
}

/// Constant-time `SubWord` on a big-endian FIPS-197 key schedule word.
#[inline]
fn subw(w: u32) -> u32 {
    let mut q = [w.swap_bytes(), 0, 0, 0, 0, 0, 0, 0];
    ortho(&mut q);
    sub_bytes(&mut q);
    ortho(&mut q);
    q[0].swap_bytes()
}

#[inline]
fn rotw(w: u32) -> u32 {
    w.rotate_left(8)
}

#[cfg(all(target_arch = "x86_64", feature = "unstable"))]
#[inline]
fn inv_mix_column_word(w: u32) -> u32 {
    let mut q = [w.swap_bytes(), 0, 0, 0, 0, 0, 0, 0];
    ortho(&mut q);
    inv_mix_columns(&mut q);
    ortho(&mut q);
    q[0].swap_bytes()
}

/// Constant-time FIPS-197 forward key expansion in little-endian word order
/// (`rd_key[j] == u32::from_le_bytes(round_key_bytes[4*j..4*j+4])`), matching
/// the `AES_KEY` memory layout consumed by hardware AES instructions (such as
/// RISC-V `Zvkned` AES-192) without any secret-indexed S-box table lookup.
pub(crate) fn expand_fips197_le_words(key: &[u8]) -> ([u32; 60], u32) {
    let rounds = match key.len() {
        AES128_KEY_SIZE => AES128_ROUNDS,
        AES192_KEY_SIZE => AES192_ROUNDS,
        AES256_KEY_SIZE => AES256_ROUNDS,
        _ => unreachable!(),
    };
    let nk = key.len() / 4;
    let n = (rounds + 1) * 4;
    let mut enc_be = [0u32; 60];

    for j in 0..nk {
        enc_be[j] =
            u32::from_be_bytes([key[4 * j], key[4 * j + 1], key[4 * j + 2], key[4 * j + 3]]);
    }

    let mut i = nk;
    while i < n {
        let mut t = enc_be[i - 1];
        if i.is_multiple_of(nk) {
            t = subw(rotw(t)) ^ ((POWX[i / nk - 1] as u32) << 24);
        } else if nk > 6 && i % nk == 4 {
            t = subw(t);
        }
        enc_be[i] = enc_be[i - nk] ^ t;
        i += 1;
    }

    let mut rd_key = [0u32; 60];
    for idx in 0..n {
        rd_key[idx] = enc_be[idx].swap_bytes();
    }
    enc_be.zeroize();
    (rd_key, rounds as u32)
}

impl BlockExpanded {
    pub(crate) fn expand_key_generic(&mut self, key: &[u8]) {
        let nk = key.len() / 4;
        let n = self.round_keys_size();
        let mut enc = [0u32; 60];

        for j in 0..nk {
            enc[j] =
                u32::from_be_bytes([key[4 * j], key[4 * j + 1], key[4 * j + 2], key[4 * j + 3]]);
        }

        let mut i = nk;
        while i < n {
            let mut t = enc[i - 1];
            if i.is_multiple_of(nk) {
                t = subw(rotw(t)) ^ ((POWX[i / nk - 1] as u32) << 24);
            } else if nk > 6 && i % nk == 4 {
                t = subw(t);
            }
            enc[i] = enc[i - nk] ^ t;
            i += 1;
        }

        // Convert each 4-word round key into its bitsliced representation.
        for r in 0..=self.rounds {
            let w0 = enc[4 * r].swap_bytes();
            let w1 = enc[4 * r + 1].swap_bytes();
            let w2 = enc[4 * r + 2].swap_bytes();
            let w3 = enc[4 * r + 3].swap_bytes();
            let mut rk = [w0, w0, w1, w1, w2, w2, w3, w3];
            ortho(&mut rk);
            self.skey[r] = rk;
            rk.zeroize();
        }

        #[cfg(all(target_arch = "x86_64", feature = "unstable"))]
        {
            self.enc = enc;
            let mut j = 0;
            while j < n {
                let ei = n - j - 4;
                for k in 0..4 {
                    let mut x = enc[ei + k];
                    if j > 0 && j + 4 < n {
                        x = inv_mix_column_word(x);
                    }
                    self.dec[j + k] = x;
                }
                j += 4;
            }
        }

        enc.zeroize();
    }
}

#[cfg(test)]
pub(super) fn sbox_byte(x: u8) -> u8 {
    let mut q = [x as u32, 0, 0, 0, 0, 0, 0, 0];
    ortho(&mut q);
    sub_bytes(&mut q);
    ortho(&mut q);
    q[0] as u8
}

#[cfg(test)]
pub(super) fn inv_sbox_byte(x: u8) -> u8 {
    let mut q = [x as u32, 0, 0, 0, 0, 0, 0, 0];
    ortho(&mut q);
    inv_sub_bytes(&mut q);
    ortho(&mut q);
    q[0] as u8
}

#[cfg(test)]
mod fips197_schedule_tests {
    use super::expand_fips197_le_words;

    #[test]
    fn fips197_appendix_a_key_expansion_vectors() {
        // FIPS 197 Appendix A.1 (AES-128): final round key w[40..44]
        let k128 = [
            0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf,
            0x4f, 0x3c,
        ];
        let (rk128, r128) = expand_fips197_le_words(&k128);
        assert_eq!(r128, 10);
        assert_eq!(rk128[0].swap_bytes(), 0x2b7e_1516);
        assert_eq!(rk128[40].swap_bytes(), 0xd014_f9a8);
        assert_eq!(rk128[41].swap_bytes(), 0xc9ee_2589);
        assert_eq!(rk128[42].swap_bytes(), 0xe13f_0cc8);
        assert_eq!(rk128[43].swap_bytes(), 0xb663_0ca6);

        // FIPS 197 Appendix A.2 (AES-192): final round key w[48..52]
        let k192 = [
            0x8e, 0x73, 0xb0, 0xf7, 0xda, 0x0e, 0x64, 0x52, 0xc8, 0x10, 0xf3, 0x2b, 0x80, 0x90,
            0x79, 0xe5, 0x62, 0xf8, 0xea, 0xd2, 0x52, 0x2c, 0x6b, 0x7b,
        ];
        let (rk192, r192) = expand_fips197_le_words(&k192);
        assert_eq!(r192, 12);
        assert_eq!(rk192[48].swap_bytes(), 0xe98b_a06f);
        assert_eq!(rk192[49].swap_bytes(), 0x448c_773c);
        assert_eq!(rk192[50].swap_bytes(), 0x8ecc_7204);
        assert_eq!(rk192[51].swap_bytes(), 0x0100_2202);

        // FIPS 197 Appendix A.3 (AES-256): final round key w[56..60]
        let k256 = [
            0x60, 0x3d, 0xeb, 0x10, 0x15, 0xca, 0x71, 0xbe, 0x2b, 0x73, 0xae, 0xf0, 0x85, 0x7d,
            0x77, 0x81, 0x1f, 0x35, 0x2c, 0x07, 0x3b, 0x61, 0x08, 0xd7, 0x2d, 0x98, 0x10, 0xa3,
            0x09, 0x14, 0xdf, 0xf4,
        ];
        let (rk256, r256) = expand_fips197_le_words(&k256);
        assert_eq!(r256, 14);
        assert_eq!(rk256[56].swap_bytes(), 0xfe48_90d1);
        assert_eq!(rk256[57].swap_bytes(), 0xe618_8d0b);
        assert_eq!(rk256[58].swap_bytes(), 0x046d_f344);
        assert_eq!(rk256[59].swap_bytes(), 0x706c_631e);
    }
}
