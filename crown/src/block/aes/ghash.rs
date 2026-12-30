//! Constant-time GHASH field arithmetic over GF(2¹²⁸) shared by GCM and GMAC.
//!
//! In NIST SP 800-38D, a 16-byte block represents a polynomial over GF(2) in
//! bit-reversed big-endian order:
//!
//! - the coefficient of x⁰ is bit 7 of byte 0 (`be64(b[0..8]) >> 63`),
//! - the coefficient of x⁶³ is bit 0 of byte 7 (`be64(b[0..8]) & 1`),
//! - the coefficient of x⁶⁴ is bit 7 of byte 8 (`be64(b[8..16]) >> 63`),
//! - the coefficient of x¹²⁷ is bit 0 of byte 15 (`be64(b[8..16]) & 1`),
//!
//! modulo the irreducible polynomial `x¹²⁸ + x⁷ + x² + x + 1`.
//!
//! The portable implementation follows BearSSL's `ghash_ctmul64` approach:
//! bit-reverse each 64-bit word into standard little-endian polynomial bit
//! order, perform Karatsuba carryless multiplication via bit-interleaved
//! 64-bit integer multiplications (`bmul64`), and reduce modulo
//! `x¹²⁸ + x⁷ + x² + x + 1`. This uses zero lookup tables and zero
//! secret-dependent branches.

use zeroize::Zeroize;

const GCM_BLOCK_SIZE: usize = 16;

/// Compute GHASH_H(inputs), zero-padding each input slice to a 16-byte block
/// boundary before absorbing it.
#[allow(dead_code)]
pub(crate) fn ghash(out: &mut [u8; GCM_BLOCK_SIZE], h: &[u8; GCM_BLOCK_SIZE], inputs: &[&[u8]]) {
    let mut state = [0u8; GCM_BLOCK_SIZE];
    ghash_absorb(&mut state, h, inputs);
    *out = state;
}

/// GHASH `inputs` continuing from `state` (rather than from zero). On return
/// `state` holds the accumulated value. Used to chain AAD -> stitch -> tail.
#[allow(dead_code)]
pub(crate) fn ghash_absorb(
    state: &mut [u8; GCM_BLOCK_SIZE],
    h: &[u8; GCM_BLOCK_SIZE],
    inputs: &[&[u8]],
) {
    #[cfg(crown_x86_64_asm)]
    {
        if crate::block::aes::gcm::asm::ghash_clmul_supported() {
            crate::block::aes::gcm::asm::ghash_absorb(state, h, inputs);
            return;
        }
    }

    #[cfg(crown_aarch64_asm)]
    {
        if crate::block::aes::gcm::asm::ghash_pmull_supported() {
            crate::block::aes::gcm::asm::ghash_absorb(state, h, inputs);
            return;
        }
    }

    #[cfg(crown_riscv64_asm)]
    {
        // Zvkg, then Zvkb+Zvbc, then Zbc; without any of them the portable
        // constant-time implementation below stays in charge.
        if crate::block::aes::gcm::asm::riscv_ghash_tier().is_some() {
            crate::block::aes::gcm::asm::ghash_absorb(state, h, inputs);
            return;
        }
    }

    #[cfg(any(
        all(feature = "asm", target_arch = "aarch64", not(crown_aarch64_asm)),
        all(feature = "asm", target_arch = "x86_64", not(crown_x86_64_asm))
    ))]
    {
        if crate::block::aes::ghash_intrinsics::supported() {
            crate::block::aes::ghash_intrinsics::ghash_absorb(state, h, inputs);
            return;
        }
    }

    generic_ghash_absorb(state, h, inputs);
}

/// Portable constant-time GHASH continuing from `state`, used as the software
/// fallback when hardware carryless multiplication is unavailable.
#[allow(dead_code)]
pub(crate) fn generic_ghash_absorb(
    state: &mut [u8; GCM_BLOCK_SIZE],
    h: &[u8; GCM_BLOCK_SIZE],
    inputs: &[&[u8]],
) {
    let mut table = GhashTable::new_with_state(h, state);
    for input in inputs {
        table.absorb_padded(input);
    }
    table.sum_into(state);
}

/// Portable constant-time GHASH entry point used as the software reference and
/// fallback for assembly dispatch paths.
#[allow(dead_code)]
pub(crate) fn generic_ghash(
    out: &mut [u8; GCM_BLOCK_SIZE],
    h: &[u8; GCM_BLOCK_SIZE],
    inputs: &[&[u8]],
) {
    let mut table = GhashTable::new(h);
    for input in inputs {
        table.absorb_padded(input);
    }
    table.sum_into(out);
}

/// Constant-time 64×64 -> low 64-bit carryless (GF(2)[x]) multiplication.
///
/// Bits are spaced 4 positions apart so integer multiplications cannot carry
/// across residue classes within the low 64 bits: at most 15 terms accumulate
/// in any 4-bit lane up to bit 59, and any carry from bit 60..63 lands at bit
/// 64+ and is discarded by 64-bit wrapping multiplication.
#[inline]
fn bmul64(x: u64, y: u64) -> u64 {
    const M0: u64 = 0x1111_1111_1111_1111;
    const M1: u64 = 0x2222_2222_2222_2222;
    const M2: u64 = 0x4444_4444_4444_4444;
    const M3: u64 = 0x8888_8888_8888_8888;

    let x0 = x & M0;
    let x1 = x & M1;
    let x2 = x & M2;
    let x3 = x & M3;

    let y0 = y & M0;
    let y1 = y & M1;
    let y2 = y & M2;
    let y3 = y & M3;

    let z0 =
        (x0.wrapping_mul(y0) ^ x1.wrapping_mul(y3) ^ x2.wrapping_mul(y2) ^ x3.wrapping_mul(y1))
            & M0;
    let z1 =
        (x0.wrapping_mul(y1) ^ x1.wrapping_mul(y0) ^ x2.wrapping_mul(y3) ^ x3.wrapping_mul(y2))
            & M1;
    let z2 =
        (x0.wrapping_mul(y2) ^ x1.wrapping_mul(y1) ^ x2.wrapping_mul(y0) ^ x3.wrapping_mul(y3))
            & M2;
    let z3 =
        (x0.wrapping_mul(y3) ^ x1.wrapping_mul(y2) ^ x2.wrapping_mul(y1) ^ x3.wrapping_mul(y0))
            & M3;

    z0 | z1 | z2 | z3
}

/// Reusable constant-time GHASH multiplier: precomputes the bit-reversed and
/// Karatsuba-combined key words once and absorbs inputs incrementally. Shared
/// by callers that need repeated multiplies under one key (e.g. GMAC).
pub(crate) struct GhashTable {
    h0: u64,
    h1: u64,
    h2: u64,
    h0r: u64,
    h1r: u64,
    h2r: u64,
    y0: u64,
    y1: u64,
}

impl Zeroize for GhashTable {
    fn zeroize(&mut self) {
        self.h0.zeroize();
        self.h1.zeroize();
        self.h2.zeroize();
        self.h0r.zeroize();
        self.h1r.zeroize();
        self.h2r.zeroize();
        self.y0.zeroize();
        self.y1.zeroize();
    }
}

impl Drop for GhashTable {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl GhashTable {
    pub(crate) fn new(h: &[u8; GCM_BLOCK_SIZE]) -> Self {
        Self::new_with_state(h, &[0u8; GCM_BLOCK_SIZE])
    }

    fn new_with_state(h: &[u8; GCM_BLOCK_SIZE], state: &[u8; GCM_BLOCK_SIZE]) -> Self {
        let h0r = u64::from_be_bytes([h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]]);
        let h1r = u64::from_be_bytes([h[8], h[9], h[10], h[11], h[12], h[13], h[14], h[15]]);
        let h0 = h0r.reverse_bits();
        let h1 = h1r.reverse_bits();
        let h2 = h0 ^ h1;
        let h2r = h0r ^ h1r;

        let y0 = u64::from_be_bytes([
            state[0], state[1], state[2], state[3], state[4], state[5], state[6], state[7],
        ])
        .reverse_bits();
        let y1 = u64::from_be_bytes([
            state[8], state[9], state[10], state[11], state[12], state[13], state[14], state[15],
        ])
        .reverse_bits();

        Self {
            h0,
            h1,
            h2,
            h0r,
            h1r,
            h2r,
            y0,
            y1,
        }
    }

    /// XOR `block` into the accumulator and multiply by H in GF(2¹²⁸).
    /// `block` must be exactly one GHASH block.
    pub(crate) fn absorb_block(&mut self, block: &[u8; GCM_BLOCK_SIZE]) {
        let b0 = u64::from_be_bytes([
            block[0], block[1], block[2], block[3], block[4], block[5], block[6], block[7],
        ])
        .reverse_bits();
        let b1 = u64::from_be_bytes([
            block[8], block[9], block[10], block[11], block[12], block[13], block[14], block[15],
        ])
        .reverse_bits();
        self.y0 ^= b0;
        self.y1 ^= b1;
        self.mul_acc();
    }

    /// Zero-pad `data` to a whole block and absorb it.
    pub(crate) fn absorb_padded(&mut self, data: &[u8]) {
        let full = (data.len() >> 4) << 4;
        for chunk in data[..full].as_chunks::<GCM_BLOCK_SIZE>().0 {
            self.absorb_block(chunk);
        }
        if data.len() != full {
            let mut partial = [0u8; GCM_BLOCK_SIZE];
            partial[..data.len() - full].copy_from_slice(&data[full..]);
            self.absorb_block(&partial);
        }
    }

    /// Copy the current accumulator out as big-endian bytes.
    pub(crate) fn sum_into(&self, out: &mut [u8; GCM_BLOCK_SIZE]) {
        out[0..8].copy_from_slice(&self.y0.reverse_bits().to_be_bytes());
        out[8..16].copy_from_slice(&self.y1.reverse_bits().to_be_bytes());
    }

    /// Constant-time `Y = Y * H mod (x¹²⁸ + x⁷ + x² + x + 1)` in standard
    /// little-endian polynomial bit order.
    #[inline]
    fn mul_acc(&mut self) {
        let y0 = self.y0;
        let y1 = self.y1;
        let y2 = y0 ^ y1;

        let y0r = y0.reverse_bits();
        let y1r = y1.reverse_bits();
        let y2r = y0r ^ y1r;

        // Low 64 bits of Y0*H0, Y1*H1, (Y0^Y1)*(H0^H1).
        let zw0 = bmul64(y0, self.h0);
        let zw1 = bmul64(y1, self.h1);
        let zw2 = bmul64(y2, self.h2);

        // Bit-reversed high 63 bits of Y0*H0, Y1*H1, (Y0^Y1)*(H0^H1).
        let zr0 = bmul64(y0r, self.h0r);
        let zr1 = bmul64(y1r, self.h1r);
        let zr2 = bmul64(y2r, self.h2r);

        // Reconstruct the 255-bit carryless product z0 + x⁶⁴·z1 + x¹²⁸·z2 + x¹⁹²·z3.
        let mut z0 = zw0;
        let mut z1 = (zr0.reverse_bits() >> 1) ^ zw2 ^ zw0 ^ zw1;
        let mut z2 = zw1 ^ ((zr2 ^ zr0 ^ zr1).reverse_bits() >> 1);
        let z3 = zr1.reverse_bits() >> 1;

        // Reduce modulo x¹²⁸ + x⁷ + x² + x + 1:
        // first fold x¹⁹²·z3 = x⁶⁴·(x⁷ + x² + x + 1)·z3 into (z1, z2),
        // then fold x¹²⁸·z2 = (x⁷ + x² + x + 1)·z2 into (z0, z1).
        z1 ^= z3 ^ (z3 << 1) ^ (z3 << 2) ^ (z3 << 7);
        z2 ^= (z3 >> 63) ^ (z3 >> 62) ^ (z3 >> 57);

        z0 ^= z2 ^ (z2 << 1) ^ (z2 << 2) ^ (z2 << 7);
        z1 ^= (z2 >> 63) ^ (z2 >> 62) ^ (z2 >> 57);

        self.y0 = z0;
        self.y1 = z1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

    fn decode_hex_16(s: &str) -> [u8; 16] {
        let bytes = decode_hex(s);
        bytes.try_into().expect("expected 16 bytes")
    }

    fn decode_hex(s: &str) -> Vec<u8> {
        let clean: Vec<u8> = s.bytes().filter(|b| b.is_ascii_hexdigit()).collect();
        assert_eq!(clean.len() % 2, 0);
        clean
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| {
                let hi = (c[0] as char).to_digit(16).unwrap() as u8;
                let lo = (c[1] as char).to_digit(16).unwrap() as u8;
                (hi << 4) | lo
            })
            .collect()
    }

    /// Reference bit-by-bit GF(2¹²⁸) multiplication directly from NIST SP 800-38D §6.3 Algorithm 1.
    fn ref_gf128_mul(x: &[u8; 16], y: &[u8; 16]) -> [u8; 16] {
        let mut z = 0u128;
        let mut v = u128::from_be_bytes(*y);
        let x_val = u128::from_be_bytes(*x);
        const R: u128 = 0xe100_0000_0000_0000_0000_0000_0000_0000;
        for i in 0..128 {
            if (x_val >> (127 - i)) & 1 == 1 {
                z ^= v;
            }
            let lsb = v & 1;
            v >>= 1;
            if lsb == 1 {
                v ^= R;
            }
        }
        z.to_be_bytes()
    }

    fn ref_ghash(h: &[u8; 16], inputs: &[&[u8]]) -> [u8; 16] {
        let mut y = [0u8; 16];
        for input in inputs {
            let mut offset = 0;
            while offset < input.len() {
                let mut block = [0u8; 16];
                let take = (input.len() - offset).min(16);
                block[..take].copy_from_slice(&input[offset..offset + take]);
                for i in 0..16 {
                    y[i] ^= block[i];
                }
                y = ref_gf128_mul(&y, h);
                offset += take;
            }
        }
        y
    }

    /// Schoolbook 64×64 -> low 64-bit carryless multiplication for testing `bmul64`.
    fn ref_bmul64(x: u64, y: u64) -> u64 {
        let mut acc = 0u64;
        for i in 0..64 {
            if (y >> i) & 1 == 1 {
                acc ^= x << i;
            }
        }
        acc
    }

    #[test]
    fn bmul64_matches_schoolbook() {
        let edge_cases = [
            0u64,
            1,
            2,
            0x8000_0000_0000_0000,
            0x1111_1111_1111_1111,
            0x5555_5555_5555_5555,
            0xaaaa_aaaa_aaaa_aaaa,
            0xffff_ffff_ffff_ffff,
            0x0123_4567_89ab_cdef,
            0xfedc_ba98_7654_3210,
        ];
        for &a in &edge_cases {
            for &b in &edge_cases {
                assert_eq!(bmul64(a, b), ref_bmul64(a, b), "a={a:#x}, b={b:#x}");
            }
        }

        // Pseudo-random sweep across 256 pairs.
        let mut state = 0x1234_5678_9abc_def0u64;
        let mut next = || {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
            state
        };
        for _ in 0..256 {
            let a = next();
            let b = next();
            assert_eq!(bmul64(a, b), ref_bmul64(a, b), "a={a:#x}, b={b:#x}");
        }
    }

    /// NIST SP 800-38D / McGrew-Viega GCM specification Appendix B GHASH vectors.
    #[test]
    fn nist_sp800_38d_ghash_vectors() {
        // Test Case 1: H = AES_0(0), empty A and C, length block = 0.
        let h1 = decode_hex_16("66e94bd4ef8a2c3b884cfa59ca342b2e");
        let len1 = [0u8; 16];
        let mut out = [0u8; 16];
        generic_ghash(&mut out, &h1, &[&[], &[], &len1]);
        assert_eq!(out, [0u8; 16]);

        // Test Case 2: H = AES_0(0), A = empty, C = 16 bytes, len_block = 0 || 128.
        let c2 = decode_hex("0388dace60b6a392f328c2b971b2fe78");
        let len2 = decode_hex_16("00000000000000000000000000000080");
        let expect2 = decode_hex_16("f38cbb1ad69223dcc3457ae5b6b0f885");
        generic_ghash(&mut out, &h1, &[&[], &c2, &len2]);
        assert_eq!(out, expect2);
        let mut out_dispatch = [0u8; 16];
        ghash(&mut out_dispatch, &h1, &[&[], &c2, &len2]);
        assert_eq!(out_dispatch, expect2);

        // Test Case 3: AES-128, 64-byte ciphertext, empty AAD.
        // K = feffe9928665731c6d6a8f9467308308, IV = cafebabefacedbaddecaf888
        // Published NIST tag T3 = 4d5c2af327cd64a62cf35abd2ba6fab4 -> GHASH = T3 ^ E(K, J0).
        let k3 = decode_hex_16("feffe9928665731c6d6a8f9467308308");
        let mut e_k_j0 = decode_hex_16("cafebabefacedbaddecaf88800000001");
        crate::block::aes::Aes::new(&k3)
            .unwrap()
            .encrypt_block_internal(&mut e_k_j0);
        let h3 = decode_hex_16("b83b533708bf535d0aa6e52980d53b78");
        let c3 = decode_hex(
            "42831ec2217774244b7221b784d0d49c\
             e3aa212f2c02a4e035c17e2329aca12e\
             21d514b25466931c7d8f6a5aac84aa05\
             1ba30b396a0aac973d58e091473f5985",
        );
        let len3 = decode_hex_16("00000000000000000000000000000200");
        let t3 = decode_hex_16("4d5c2af327cd64a62cf35abd2ba6fab4");
        let mut expect3 = [0u8; 16];
        for i in 0..16 {
            expect3[i] = t3[i] ^ e_k_j0[i];
        }
        assert_eq!(expect3, ref_ghash(&h3, &[&c3, &len3]));
        generic_ghash(&mut out, &h3, &[&c3, &len3]);
        assert_eq!(out, expect3);
        ghash(&mut out_dispatch, &h3, &[&c3, &len3]);
        assert_eq!(out_dispatch, expect3);

        // Test Case 4: AES-128, 20-byte AAD (partial block) + 60-byte ciphertext (partial block).
        // Published NIST tag T4 = 5bc94fbc3221a5db94fae95ae7121a47.
        let a4 = decode_hex("feedfacedeadbeeffeedfacedeadbeefabaddad2");
        let c4 = decode_hex(
            "42831ec2217774244b7221b784d0d49c\
             e3aa212f2c02a4e035c17e2329aca12e\
             21d514b25466931c7d8f6a5aac84aa05\
             1ba30b396a0aac973d58e091",
        );
        let len4 = decode_hex_16("00000000000000a000000000000001e0");
        let t4 = decode_hex_16("5bc94fbc3221a5db94fae95ae7121a47");
        let mut expect4 = [0u8; 16];
        for i in 0..16 {
            expect4[i] = t4[i] ^ e_k_j0[i];
        }
        assert_eq!(expect4, ref_ghash(&h3, &[&a4, &c4, &len4]));
        generic_ghash(&mut out, &h3, &[&a4, &c4, &len4]);
        assert_eq!(out, expect4);
        ghash(&mut out_dispatch, &h3, &[&a4, &c4, &len4]);
        assert_eq!(out_dispatch, expect4);
    }

    #[test]
    fn edge_cases_and_incremental_vs_oneshot() {
        let keys: [[u8; 16]; 6] = [
            [0x00; 16],                                          // H = 0
            [0xff; 16],                                          // H = all-ones
            [0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], // H = 1 (multiplicative identity in GF(2^128))
            [0x40, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], // H = x
            [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01], // H = x^127
            decode_hex_16("66e94bd4ef8a2c3b884cfa59ca342b2e"),
        ];

        for h in &keys {
            // Empty input leaves accumulator at zero.
            let mut out = [0xffu8; 16];
            generic_ghash(&mut out, h, &[]);
            assert_eq!(out, [0u8; 16]);
            generic_ghash(&mut out, h, &[&[]]);
            assert_eq!(out, [0u8; 16]);

            // Various lengths including partial blocks and multi-block inputs.
            for len in [1usize, 7, 15, 16, 17, 31, 32, 33, 48, 65] {
                let data: Vec<u8> = (0..len)
                    .map(|i| (i as u8).wrapping_mul(37).wrapping_add(11))
                    .collect();
                let expect = ref_ghash(h, &[&data]);

                let mut got_generic = [0u8; 16];
                generic_ghash(&mut got_generic, h, &[&data]);
                assert_eq!(got_generic, expect, "generic_ghash len={len}");

                let mut got_dispatch = [0u8; 16];
                ghash(&mut got_dispatch, h, &[&data]);
                assert_eq!(got_dispatch, expect, "ghash len={len}");

                // Incremental GhashTable block-by-block matches one-shot.
                let mut table = GhashTable::new(h);
                table.absorb_padded(&data);
                let mut got_table = [0u8; 16];
                table.sum_into(&mut got_table);
                assert_eq!(got_table, expect, "GhashTable len={len}");
            }

            // Chained ghash_absorb with non-zero initial state matches one-shot multi-slice.
            let part1 = b"associated data!!"; // 17 bytes (partial)
            let part2 = b"0123456789abcdef0123456789abcdef"; // 32 bytes (2 full blocks)
            let part3 = b"tail"; // 4 bytes
            let expect = ref_ghash(h, &[part1, part2, part3]);

            let mut chained = [0u8; 16];
            ghash_absorb(&mut chained, h, &[part1]);
            ghash_absorb(&mut chained, h, &[part2]);
            ghash_absorb(&mut chained, h, &[part3]);
            assert_eq!(chained, expect);

            let mut table = GhashTable::new(h);
            table.absorb_padded(part1);
            table.absorb_padded(part2);
            table.absorb_padded(part3);
            let mut table_out = [0u8; 16];
            table.sum_into(&mut table_out);
            assert_eq!(table_out, expect);
        }
    }

    #[test]
    fn ghash_table_zeroize_clears_key_and_state() {
        let h = decode_hex_16("66e94bd4ef8a2c3b884cfa59ca342b2e");
        let mut table = GhashTable::new(&h);
        table.absorb_padded(b"some authenticated data");
        assert!(table.h0 != 0 || table.h1 != 0);
        assert!(table.y0 != 0 || table.y1 != 0);

        table.zeroize();
        assert_eq!(table.h0, 0);
        assert_eq!(table.h1, 0);
        assert_eq!(table.h2, 0);
        assert_eq!(table.h0r, 0);
        assert_eq!(table.h1r, 0);
        assert_eq!(table.h2r, 0);
        assert_eq!(table.y0, 0);
        assert_eq!(table.y1, 0);
    }
}
