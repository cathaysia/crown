//! Cross-OS accelerated Poly1305 using 4-way parallel radix-2^44 `u128`
//! accumulation for non-ELF `aarch64` and `x86_64` targets.
//!
//! Each element in `GF(2^130 - 5)` is represented in three limbs
//! `(h0, h1, h2)` with weights `(1, 2^44, 2^88)` (`44 + 44 + 42 = 130` bits).
//! Messages of 64+ bytes lazily derive `(r^2, r^3, r^4)` and evaluate four
//! blocks in parallel:
//!
//! `h' = (h + m0)·r⁴ + m1·r³ + m2·r² + m3·r  (mod 2^130 - 5)`
//!
//! collapsing four serial multiply-reduce latency chains into a single wide
//! `u128` accumulation and reduction per 64 bytes, with zero secret-dependent
//! branches.

use zeroize::Zeroize;

const TAG_SIZE: usize = 16;

const R_MASK0: u64 = 0x0fff_fffc_0fff_ffff;
const R_MASK1: u64 = 0x0fff_fffc_0fff_fffc;

const MASK44: u64 = (1u64 << 44) - 1;
const MASK42: u64 = (1u64 << 42) - 1;
const FULL_BLOCK_HIBIT: u64 = 1u64 << 40; // 2^128 in the 2^88 limb

/// Precomputed key power `r^k` in radix-2^44 with `s1 = 20·l1` and `s2 = 20·l2`
/// (since `2^132 = 4·2^130 ≡ 20 (mod 2^130 - 5)`).
#[derive(Clone, Copy)]
struct KeyPow {
    l0: u64,
    l1: u64,
    l2: u64,
    s1: u64,
    s2: u64,
}

impl KeyPow {
    const ZERO: Self = Self {
        l0: 0,
        l1: 0,
        l2: 0,
        s1: 0,
        s2: 0,
    };

    #[inline]
    fn from_limbs(l0: u64, l1: u64, l2: u64) -> Self {
        Self {
            l0,
            l1,
            l2,
            s1: l1 * 20,
            s2: l2 * 20,
        }
    }

    #[inline]
    fn mul(self, rhs: Self) -> Self {
        let d0 = (self.l0 as u128) * (rhs.l0 as u128)
            + (self.l1 as u128) * (rhs.s2 as u128)
            + (self.l2 as u128) * (rhs.s1 as u128);
        let mut d1 = (self.l0 as u128) * (rhs.l1 as u128)
            + (self.l1 as u128) * (rhs.l0 as u128)
            + (self.l2 as u128) * (rhs.s2 as u128);
        let mut d2 = (self.l0 as u128) * (rhs.l2 as u128)
            + (self.l1 as u128) * (rhs.l1 as u128)
            + (self.l2 as u128) * (rhs.l0 as u128);

        let mut l0 = (d0 as u64) & MASK44;
        d1 += d0 >> 44;
        let mut l1 = (d1 as u64) & MASK44;
        d2 += d1 >> 44;
        let mut l2 = (d2 as u64) & MASK42;
        let c = d2 >> 42;

        let t = (l0 as u128) + c * 5;
        l0 = (t as u64) & MASK44;
        l1 += (t >> 44) as u64;

        // Normalize strictly to l0 < 2^44, l1 < 2^44, l2 < 2^42.
        l2 += l1 >> 44;
        l1 &= MASK44;
        let c2 = l2 >> 42;
        l2 &= MASK42;
        l0 += c2 * 5;
        l1 += l0 >> 44;
        l0 &= MASK44;
        l2 += l1 >> 44;
        l1 &= MASK44;

        Self::from_limbs(l0, l1, l2)
    }
}

#[inline(always)]
fn load_block(chunk: &[u8; 16], hibit: u64) -> (u64, u64, u64) {
    let lo = u64::from_le_bytes(chunk[0..8].try_into().unwrap());
    let hi = u64::from_le_bytes(chunk[8..16].try_into().unwrap());
    let m0 = lo & MASK44;
    let m1 = ((lo >> 44) | (hi << 20)) & MASK44;
    let m2 = (hi >> 24) | hibit;
    (m0, m1, m2)
}

#[inline(always)]
fn update_one(h: &mut [u64; 3], r: &KeyPow, chunk: &[u8; 16], hibit: u64) {
    let (m0, m1, m2) = load_block(chunk, hibit);
    let a0 = h[0] + m0;
    let a1 = h[1] + m1;
    let a2 = h[2] + m2;

    let d0 = (a0 as u128) * (r.l0 as u128)
        + (a1 as u128) * (r.s2 as u128)
        + (a2 as u128) * (r.s1 as u128);
    let mut d1 = (a0 as u128) * (r.l1 as u128)
        + (a1 as u128) * (r.l0 as u128)
        + (a2 as u128) * (r.s2 as u128);
    let mut d2 = (a0 as u128) * (r.l2 as u128)
        + (a1 as u128) * (r.l1 as u128)
        + (a2 as u128) * (r.l0 as u128);

    let mut h0 = (d0 as u64) & MASK44;
    d1 += d0 >> 44;
    let mut h1 = (d1 as u64) & MASK44;
    d2 += d1 >> 44;
    let h2 = (d2 as u64) & MASK42;
    let c = d2 >> 42;

    let t = (h0 as u128) + c * 5;
    h0 = (t as u64) & MASK44;
    h1 += (t >> 44) as u64;

    h[0] = h0;
    h[1] = h1;
    h[2] = h2;
}

#[inline(always)]
fn update_four(h: &mut [u64; 3], pows: &[KeyPow; 4], chunk64: &[u8; 64]) {
    let b0: &[u8; 16] = chunk64[0..16].try_into().unwrap();
    let b1: &[u8; 16] = chunk64[16..32].try_into().unwrap();
    let b2: &[u8; 16] = chunk64[32..48].try_into().unwrap();
    let b3: &[u8; 16] = chunk64[48..64].try_into().unwrap();

    let (m0_0, m0_1, m0_2) = load_block(b0, FULL_BLOCK_HIBIT);
    let (m1_0, m1_1, m1_2) = load_block(b1, FULL_BLOCK_HIBIT);
    let (m2_0, m2_1, m2_2) = load_block(b2, FULL_BLOCK_HIBIT);
    let (m3_0, m3_1, m3_2) = load_block(b3, FULL_BLOCK_HIBIT);

    let a0 = h[0] + m0_0;
    let a1 = h[1] + m0_1;
    let a2 = h[2] + m0_2;

    let r1 = &pows[0];
    let r2 = &pows[1];
    let r3 = &pows[2];
    let r4 = &pows[3];

    let d0 = (a0 as u128) * (r4.l0 as u128)
        + (a1 as u128) * (r4.s2 as u128)
        + (a2 as u128) * (r4.s1 as u128)
        + (m1_0 as u128) * (r3.l0 as u128)
        + (m1_1 as u128) * (r3.s2 as u128)
        + (m1_2 as u128) * (r3.s1 as u128)
        + (m2_0 as u128) * (r2.l0 as u128)
        + (m2_1 as u128) * (r2.s2 as u128)
        + (m2_2 as u128) * (r2.s1 as u128)
        + (m3_0 as u128) * (r1.l0 as u128)
        + (m3_1 as u128) * (r1.s2 as u128)
        + (m3_2 as u128) * (r1.s1 as u128);

    let mut d1 = (a0 as u128) * (r4.l1 as u128)
        + (a1 as u128) * (r4.l0 as u128)
        + (a2 as u128) * (r4.s2 as u128)
        + (m1_0 as u128) * (r3.l1 as u128)
        + (m1_1 as u128) * (r3.l0 as u128)
        + (m1_2 as u128) * (r3.s2 as u128)
        + (m2_0 as u128) * (r2.l1 as u128)
        + (m2_1 as u128) * (r2.l0 as u128)
        + (m2_2 as u128) * (r2.s2 as u128)
        + (m3_0 as u128) * (r1.l1 as u128)
        + (m3_1 as u128) * (r1.l0 as u128)
        + (m3_2 as u128) * (r1.s2 as u128);

    let mut d2 = (a0 as u128) * (r4.l2 as u128)
        + (a1 as u128) * (r4.l1 as u128)
        + (a2 as u128) * (r4.l0 as u128)
        + (m1_0 as u128) * (r3.l2 as u128)
        + (m1_1 as u128) * (r3.l1 as u128)
        + (m1_2 as u128) * (r3.l0 as u128)
        + (m2_0 as u128) * (r2.l2 as u128)
        + (m2_1 as u128) * (r2.l1 as u128)
        + (m2_2 as u128) * (r2.l0 as u128)
        + (m3_0 as u128) * (r1.l2 as u128)
        + (m3_1 as u128) * (r1.l1 as u128)
        + (m3_2 as u128) * (r1.l0 as u128);

    let mut h0 = (d0 as u64) & MASK44;
    d1 += d0 >> 44;
    let mut h1 = (d1 as u64) & MASK44;
    d2 += d1 >> 44;
    let h2 = (d2 as u64) & MASK42;
    let c = d2 >> 42;

    let t = (h0 as u128) + c * 5;
    h0 = (t as u64) & MASK44;
    h1 += (t >> 44) as u64;

    h[0] = h0;
    h[1] = h1;
    h[2] = h2;
}

#[inline]
fn finalize(mut h: [u64; 3], s: u128) -> [u8; TAG_SIZE] {
    // Full carry propagation into [0, 2^130).
    let mut h0 = h[0];
    let mut h1 = h[1];
    let mut h2 = h[2];

    h2 += h1 >> 44;
    h1 &= MASK44;
    let c = h2 >> 42;
    h2 &= MASK42;
    h0 += c * 5;
    h1 += h0 >> 44;
    h0 &= MASK44;
    h2 += h1 >> 44;
    h1 &= MASK44;

    // Constant-time conditional subtraction of (2^130 - 5):
    // g = h + 5; if g >= 2^130 then h >= 2^130 - 5 and (g mod 2^130) = h - p.
    let mut g0 = h0 + 5;
    let c0 = g0 >> 44;
    g0 &= MASK44;
    let mut g1 = h1 + c0;
    let c1 = g1 >> 44;
    g1 &= MASK44;
    let g2 = h2 + c1;

    let mask = 0u64.wrapping_sub(g2 >> 42);
    h0 = (h0 & !mask) | (g0 & mask);
    h1 = (h1 & !mask) | (g1 & mask);
    h2 = (h2 & !mask) | ((g2 & MASK42) & mask);

    // Compute (h + s) mod 2^128.
    let h_low = (h0 as u128) | ((h1 as u128) << 44) | ((h2 as u128) << 88);
    h.zeroize();
    h_low.wrapping_add(s).to_le_bytes()
}

pub(crate) struct MacIntrinsics {
    h: [u64; 3],
    /// `[r^1, r^2, r^3, r^4]`; indices 1..4 are lazily initialized once a
    /// 64-byte batch is processed.
    pows: [KeyPow; 4],
    pows_ready: bool,
    s: u128,
    buffer: [u8; TAG_SIZE],
    offset: usize,
}

impl MacIntrinsics {
    pub fn new(key: &[u8; 32]) -> Self {
        let r_lo = u64::from_le_bytes(key[0..8].try_into().unwrap()) & R_MASK0;
        let r_hi = u64::from_le_bytes(key[8..16].try_into().unwrap()) & R_MASK1;
        let r1 = KeyPow::from_limbs(
            r_lo & MASK44,
            ((r_lo >> 44) | (r_hi << 20)) & MASK44,
            r_hi >> 24,
        );
        let s = u128::from_le_bytes(key[16..32].try_into().unwrap());

        Self {
            h: [0; 3],
            pows: [r1, KeyPow::ZERO, KeyPow::ZERO, KeyPow::ZERO],
            pows_ready: false,
            s,
            buffer: [0u8; TAG_SIZE],
            offset: 0,
        }
    }

    #[inline]
    fn ensure_pows(&mut self) {
        if !self.pows_ready {
            let r1 = self.pows[0];
            let r2 = r1.mul(r1);
            let r3 = r2.mul(r1);
            let r4 = r2.mul(r2);
            self.pows[1] = r2;
            self.pows[2] = r3;
            self.pows[3] = r4;
            self.pows_ready = true;
        }
    }

    pub fn write(&mut self, mut p: &[u8]) -> usize {
        let total = p.len();

        if self.offset > 0 {
            let take = (TAG_SIZE - self.offset).min(p.len());
            self.buffer[self.offset..self.offset + take].copy_from_slice(&p[..take]);
            self.offset += take;
            p = &p[take..];

            if self.offset < TAG_SIZE {
                return total;
            }
            self.offset = 0;
            update_one(&mut self.h, &self.pows[0], &self.buffer, FULL_BLOCK_HIBIT);
        }

        if p.len() >= 64 {
            self.ensure_pows();
            let (chunks64, rem) = p.as_chunks::<64>();
            for chunk in chunks64 {
                update_four(&mut self.h, &self.pows, chunk);
            }
            p = rem;
        }

        let (chunks16, rem) = p.as_chunks::<16>();
        for chunk in chunks16 {
            update_one(&mut self.h, &self.pows[0], chunk, FULL_BLOCK_HIBIT);
        }

        if !rem.is_empty() {
            self.buffer[..rem.len()].copy_from_slice(rem);
            self.offset = rem.len();
        }

        total
    }

    pub fn sum(&self) -> [u8; TAG_SIZE] {
        let mut h = self.h;
        if self.offset > 0 {
            let mut block = [0u8; TAG_SIZE];
            block[..self.offset].copy_from_slice(&self.buffer[..self.offset]);
            block[self.offset] = 1;
            update_one(&mut h, &self.pows[0], &block, 0);
            block.zeroize();
        }
        finalize(h, self.s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mac::poly1305::sum::generic::{sum_generic, MacGeneric};
    use alloc::vec::Vec;

    #[test]
    fn intrinsics_poly1305_matches_generic_across_lengths_and_streaming() {
        let keys: [[u8; 32]; 4] = [
            [0x00; 32],
            [0xff; 32],
            core::array::from_fn(|i| (i as u8).wrapping_mul(37).wrapping_add(11)),
            core::array::from_fn(|i| (i as u8).wrapping_mul(91).wrapping_add(253)),
        ];

        let lengths = [
            0usize, 1, 15, 16, 17, 31, 32, 47, 48, 63, 64, 65, 79, 80, 127, 128, 129, 255, 256,
            257, 1024, 4097,
        ];

        for (ki, key) in keys.iter().enumerate() {
            for &len in &lengths {
                let msg: Vec<u8> = (0..len)
                    .map(|i| {
                        if ki == 1 {
                            0xff
                        } else {
                            (i as u8).wrapping_mul(59).wrapping_add(ki as u8)
                        }
                    })
                    .collect();

                let expected = sum_generic(&msg, key);

                // One-shot
                let mut hw = MacIntrinsics::new(key);
                hw.write(&msg);
                let tag1 = hw.sum();
                let tag2 = hw.sum(); // sum() must not mutate state
                assert_eq!(tag1, expected, "one-shot ki={ki} len={len}");
                assert_eq!(tag2, expected, "repeated sum ki={ki} len={len}");

                // Streaming with odd chunk sizes
                let mut hw_s = MacIntrinsics::new(key);
                let mut sw_s = MacGeneric::new(key);
                let chunks = [1usize, 7, 15, 16, 17, 63, 64, 65, 131];
                let mut off = 0usize;
                let mut ci = 0usize;
                while off < msg.len() {
                    let step = chunks[ci % chunks.len()].min(msg.len() - off);
                    hw_s.write(&msg[off..off + step]);
                    sw_s.write(&msg[off..off + step]);
                    off += step;
                    ci += 1;
                }
                assert_eq!(hw_s.sum(), sw_s.sum(), "streaming ki={ki} len={len}");
                assert_eq!(
                    hw_s.sum(),
                    expected,
                    "streaming vs oneshot ki={ki} len={len}"
                );
            }
        }
    }

    #[test]
    fn intrinsics_poly1305_matches_rustcrypto() {
        use poly1305::universal_hash::KeyInit;

        for len in [0usize, 1, 16, 63, 64, 65, 256, 1000, 4096] {
            let key: [u8; 32] =
                core::array::from_fn(|i| (i as u8).wrapping_mul(43).wrapping_add(len as u8));
            let msg: Vec<u8> = (0..len)
                .map(|i| (i as u8).wrapping_mul(73).wrapping_add(19))
                .collect();

            let mut hw = MacIntrinsics::new(&key);
            hw.write(&msg);
            let got = hw.sum();

            let rc = poly1305::Poly1305::new(key.as_slice().into()).compute_unpadded(&msg);
            assert_eq!(&got[..], &rc[..], "rustcrypto mismatch len={len}");
        }
    }

    #[test]
    fn intrinsics_poly1305_finalize_prime_boundary_and_carry() {
        use poly1305::universal_hash::KeyInit;

        // With r = 1:
        // - 48B (`update_one`): [b0, 0xff..15] + 32 zero bytes => h = 2^130 - (256 - b0)
        //   b0 = 0xfa -> 2^130 - 6, 0xfb -> 2^130 - 5, 0xff -> 2^130 - 1.
        // - 64B (`update_four`): [b0, 0xff..15] + 48 bytes of 0xff =>
        //   b0 = 0xf8 -> 2^130 - 6, 0xf9 -> 2^130 - 5, 0xfd -> 2^130 - 1,
        //   b0 = 0xff -> triggers unnormalized h1 == 2^44 carry into h2 in finalize().
        let mut cases: Vec<Vec<u8>> = Vec::new();
        for b0 in [0xfau8, 0xfb, 0xff] {
            let mut m = alloc::vec![0u8; 48];
            m[0] = b0;
            m[1..16].fill(0xff);
            cases.push(m);
        }
        for b0 in [0xf8u8, 0xf9, 0xfd, 0xff] {
            let mut m = alloc::vec![0xffu8; 64];
            m[0] = b0;
            cases.push(m);
        }

        for s_fill in [0x00u8, 0xffu8] {
            let mut key = [0u8; 32];
            key[0] = 1;
            key[16..32].fill(s_fill);

            for (ci, msg) in cases.iter().enumerate() {
                let mut hw = MacIntrinsics::new(&key);
                hw.write(msg);
                let got = hw.sum();
                let expected = sum_generic(msg, &key);
                let rc = poly1305::Poly1305::new(key.as_slice().into()).compute_unpadded(msg);
                assert_eq!(got, expected, "generic mismatch case={ci} s={s_fill:#x}");
                assert_eq!(
                    &got[..],
                    &rc[..],
                    "rustcrypto mismatch case={ci} s={s_fill:#x}"
                );
            }
        }
    }
}
