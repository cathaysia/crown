//! Cross-OS `core::arch` hardware-accelerated GHASH (PMULL on `aarch64`,
//! PCLMULQDQ on `x86_64`).

/// Returns `true` when hardware carryless multiplication for GHASH is
/// available on this CPU.
#[inline]
pub(crate) fn supported() -> bool {
    #[cfg(target_arch = "aarch64")]
    {
        #[cfg(feature = "std")]
        {
            cfg!(target_endian = "little")
                && std::arch::is_aarch64_feature_detected!("aes")
                && std::arch::is_aarch64_feature_detected!("pmull")
        }
        #[cfg(not(feature = "std"))]
        {
            // Rust/LLVM's aarch64 `aes` target feature covers both FEAT_AES and
            // FEAT_PMULL (`vmull_p64` requires `#[target_feature(enable = "aes")]`).
            cfg!(all(target_endian = "little", target_feature = "aes"))
        }
    }
    #[cfg(target_arch = "x86_64")]
    {
        #[cfg(feature = "std")]
        {
            std::arch::is_x86_feature_detected!("pclmulqdq")
                && std::arch::is_x86_feature_detected!("ssse3")
                && std::arch::is_x86_feature_detected!("sse2")
        }
        #[cfg(not(feature = "std"))]
        {
            cfg!(all(
                target_feature = "pclmulqdq",
                target_feature = "ssse3",
                target_feature = "sse2"
            ))
        }
    }
}

/// Absorbs zero-padded `inputs` into GHASH accumulator `state` under hash
/// subkey `h` using hardware carryless multiplication.
///
/// # Panics
/// Panics if [`supported()`] is `false`.
pub(crate) fn ghash_absorb(state: &mut [u8; 16], h: &[u8; 16], inputs: &[&[u8]]) {
    assert!(
        supported(),
        "crypto/ghash: hardware PMULL/PCLMULQDQ not supported"
    );
    #[cfg(target_arch = "aarch64")]
    // SAFETY: `supported()` verified ARMv8 AES+PMULL and little-endian layout.
    unsafe {
        aarch64_pmull::ghash_absorb(state, h, inputs);
    }
    #[cfg(target_arch = "x86_64")]
    // SAFETY: `supported()` verified PCLMULQDQ, SSSE3, and SSE2 availability.
    unsafe {
        x86_64_clmul::ghash_absorb(state, h, inputs);
    }
}

#[cfg(target_arch = "aarch64")]
mod aarch64_pmull {
    use core::arch::aarch64::{
        vcombine_u64, vcreate_u64, vgetq_lane_u64, vld1q_u8, vmull_p64, vrbitq_u8,
        vreinterpretq_u64_u8, vreinterpretq_u8_u64, vst1q_u8,
    };
    use zeroize::Zeroize;

    /// Reduction polynomial `x^7 + x^2 + x + 1` in standard little-endian
    /// polynomial bit order.
    const GHASH_POLY: u64 = 0x87;

    /// Converts a 16-byte NIST SP 800-38D block into standard little-endian
    /// GF(2)[x] polynomial words `(lo, hi)` where `B(x) = lo(x) + x^64 * hi(x)`.
    #[target_feature(enable = "aes")]
    #[inline]
    fn load_poly(block: &[u8; 16]) -> (u64, u64) {
        // SAFETY: `block` is a valid 16-byte array and `vld1q_u8` permits unaligned loads.
        let raw = unsafe { vld1q_u8(block.as_ptr()) };
        let rev = vrbitq_u8(raw);
        let v64 = vreinterpretq_u64_u8(rev);
        (vgetq_lane_u64::<0>(v64), vgetq_lane_u64::<1>(v64))
    }

    #[target_feature(enable = "aes")]
    #[inline]
    fn store_poly(block: &mut [u8; 16], lo: u64, hi: u64) {
        let v64 = vcombine_u64(vcreate_u64(lo), vcreate_u64(hi));
        let out = vrbitq_u8(vreinterpretq_u8_u64(v64));
        // SAFETY: `block` is a valid 16-byte mutable array and `vst1q_u8` permits unaligned stores.
        unsafe {
            vst1q_u8(block.as_mut_ptr(), out);
        }
    }

    /// Unreduced Karatsuba product, 256 bits, little-endian polynomial.
    #[derive(Clone, Copy)]
    struct Wide {
        z0: u64,
        z1: u64,
        z2: u64,
        z3: u64,
    }

    #[target_feature(enable = "aes")]
    #[inline]
    fn mul_wide(y0: u64, y1: u64, h0: u64, h1: u64, h2: u64) -> Wide {
        let p0 = vmull_p64(y0, h0);
        let p2 = vmull_p64(y1, h1);
        let p1 = vmull_p64(y0 ^ y1, h2) ^ p0 ^ p2;
        Wide {
            z0: p0 as u64,
            z1: ((p0 >> 64) as u64) ^ (p1 as u64),
            z2: ((p1 >> 64) as u64) ^ (p2 as u64),
            z3: (p2 >> 64) as u64,
        }
    }

    #[target_feature(enable = "aes")]
    #[inline]
    fn xor_wide(a: Wide, b: Wide) -> Wide {
        Wide {
            z0: a.z0 ^ b.z0,
            z1: a.z1 ^ b.z1,
            z2: a.z2 ^ b.z2,
            z3: a.z3 ^ b.z3,
        }
    }

    /// Fold a 256-bit product modulo `x^128 + x^7 + x^2 + x + 1`.
    ///
    /// Reduction is XOR-linear, so several unreduced products can be summed
    /// before a single call.
    #[target_feature(enable = "aes")]
    #[inline]
    fn reduce_wide(p: Wide) -> (u64, u64) {
        let mut z0 = p.z0;
        let mut z1 = p.z1;
        let mut z2 = p.z2;
        let z3 = p.z3;

        let r3 = vmull_p64(z3, GHASH_POLY);
        z1 ^= r3 as u64;
        z2 ^= (r3 >> 64) as u64;

        let r2 = vmull_p64(z2, GHASH_POLY);
        z0 ^= r2 as u64;
        z1 ^= (r2 >> 64) as u64;
        (z0, z1)
    }

    #[target_feature(enable = "aes")]
    #[inline]
    fn mul_reduce(y0: u64, y1: u64, h0: u64, h1: u64, h2: u64) -> (u64, u64) {
        reduce_wide(mul_wide(y0, y1, h0, h1, h2))
    }

    #[target_feature(enable = "aes")]
    #[inline]
    fn absorb_block(y0: &mut u64, y1: &mut u64, b0: u64, b1: u64, h0: u64, h1: u64, h2: u64) {
        *y0 ^= b0;
        *y1 ^= b1;
        (*y0, *y1) = mul_reduce(*y0, *y1, h0, h1, h2);
    }

    #[target_feature(enable = "aes")]
    pub(super) fn ghash_absorb(state: &mut [u8; 16], h: &[u8; 16], inputs: &[&[u8]]) {
        let (h0, h1) = load_poly(h);
        let hx = h0 ^ h1;
        let (h2_0, h2_1) = mul_reduce(h0, h1, h0, h1, hx);
        let h2x = h2_0 ^ h2_1;
        let (h3_0, h3_1) = mul_reduce(h2_0, h2_1, h0, h1, hx);
        let h3x = h3_0 ^ h3_1;
        let (h4_0, h4_1) = mul_reduce(h2_0, h2_1, h2_0, h2_1, h2x);
        let h4x = h4_0 ^ h4_1;

        let (mut y0, mut y1) = load_poly(state);

        for &input in inputs {
            let mut rest = input;
            while rest.len() >= 64 {
                let (c0_0, c0_1) = load_poly(rest[..16].try_into().unwrap());
                let (c1_0, c1_1) = load_poly(rest[16..32].try_into().unwrap());
                let (c2_0, c2_1) = load_poly(rest[32..48].try_into().unwrap());
                let (c3_0, c3_1) = load_poly(rest[48..64].try_into().unwrap());
                // (Y ⊕ C0)·H^4 ⊕ C1·H^3 ⊕ C2·H^2 ⊕ C3·H, one delayed reduction.
                let acc = xor_wide(
                    xor_wide(
                        mul_wide(y0 ^ c0_0, y1 ^ c0_1, h4_0, h4_1, h4x),
                        mul_wide(c1_0, c1_1, h3_0, h3_1, h3x),
                    ),
                    xor_wide(
                        mul_wide(c2_0, c2_1, h2_0, h2_1, h2x),
                        mul_wide(c3_0, c3_1, h0, h1, hx),
                    ),
                );
                (y0, y1) = reduce_wide(acc);
                rest = &rest[64..];
            }
            let (chunks, rem) = rest.as_chunks::<16>();
            for chunk in chunks {
                let (b0, b1) = load_poly(chunk);
                absorb_block(&mut y0, &mut y1, b0, b1, h0, h1, hx);
            }
            if !rem.is_empty() {
                let mut partial = [0u8; 16];
                partial[..rem.len()].copy_from_slice(rem);
                let (b0, b1) = load_poly(&partial);
                partial.zeroize();
                absorb_block(&mut y0, &mut y1, b0, b1, h0, h1, hx);
            }
        }

        store_poly(state, y0, y1);
        let mut powers = [
            h0, h1, hx, h2_0, h2_1, h2x, h3_0, h3_1, h3x, h4_0, h4_1, h4x,
        ];
        powers.zeroize();
        y0.zeroize();
        y1.zeroize();
    }
}

#[cfg(target_arch = "x86_64")]
mod x86_64_clmul {
    use core::arch::x86_64::{
        __m128i, _mm_clmulepi64_si128, _mm_loadu_si128, _mm_or_si128, _mm_set_epi64x, _mm_set_epi8,
        _mm_setzero_si128, _mm_shuffle_epi32, _mm_shuffle_epi8, _mm_slli_epi64, _mm_slli_si128,
        _mm_srli_epi64, _mm_srli_si128, _mm_storeu_si128, _mm_xor_si128,
    };
    use zeroize::Zeroize;

    #[target_feature(enable = "pclmulqdq,ssse3,sse2")]
    #[inline]
    fn load_128(block: &[u8; 16]) -> __m128i {
        // SAFETY: `block` is a valid 16-byte array and `_mm_loadu_si128` permits unaligned loads.
        unsafe { _mm_loadu_si128(block.as_ptr().cast::<__m128i>()) }
    }

    #[target_feature(enable = "pclmulqdq,ssse3,sse2")]
    #[inline]
    fn store_128(block: &mut [u8; 16], v: __m128i) {
        // SAFETY: `block` is a valid 16-byte mutable array and `_mm_storeu_si128` permits unaligned stores.
        unsafe { _mm_storeu_si128(block.as_mut_ptr().cast::<__m128i>(), v) }
    }

    #[target_feature(enable = "pclmulqdq,ssse3,sse2")]
    #[inline]
    fn karatsuba(v: __m128i) -> __m128i {
        _mm_xor_si128(v, _mm_shuffle_epi32::<0x4E>(v))
    }

    /// Unreduced reflected product `(lo, hi)` before the 1-bit shift.
    #[target_feature(enable = "pclmulqdq,ssse3,sse2")]
    #[inline]
    fn mul_wide(x: __m128i, h: __m128i, h_xor: __m128i) -> (__m128i, __m128i) {
        let p0 = _mm_clmulepi64_si128::<0x00>(x, h);
        let p2 = _mm_clmulepi64_si128::<0x11>(x, h);
        let x_xor = karatsuba(x);
        let mid = _mm_xor_si128(
            _mm_xor_si128(_mm_clmulepi64_si128::<0x00>(x_xor, h_xor), p0),
            p2,
        );
        let lo = _mm_xor_si128(p0, _mm_slli_si128::<8>(mid));
        let hi = _mm_xor_si128(p2, _mm_srli_si128::<8>(mid));
        (lo, hi)
    }

    #[target_feature(enable = "pclmulqdq,ssse3,sse2")]
    #[inline]
    fn xor_wide(a: (__m128i, __m128i), b: (__m128i, __m128i)) -> (__m128i, __m128i) {
        (_mm_xor_si128(a.0, b.0), _mm_xor_si128(a.1, b.1))
    }

    /// 1-bit reflected shift and Montgomery reduction. XOR-linear, so four
    /// unreduced products may be summed first.
    #[target_feature(enable = "pclmulqdq,ssse3,sse2")]
    #[inline]
    fn reduce_wide(lo: __m128i, hi: __m128i, poly: __m128i) -> __m128i {
        let lo_carry = _mm_srli_epi64::<63>(lo);
        let hi_carry = _mm_srli_epi64::<63>(hi);
        let t_lo = _mm_or_si128(_mm_slli_epi64::<1>(lo), _mm_slli_si128::<8>(lo_carry));
        let t_hi = _mm_or_si128(
            _mm_slli_epi64::<1>(hi),
            _mm_or_si128(_mm_srli_si128::<8>(lo_carry), _mm_slli_si128::<8>(hi_carry)),
        );
        let p = _mm_clmulepi64_si128::<0x10>(t_lo, poly);
        let v = _mm_xor_si128(_mm_shuffle_epi32::<0x4E>(t_lo), p);
        let q = _mm_clmulepi64_si128::<0x10>(v, poly);
        _mm_xor_si128(_mm_xor_si128(t_hi, q), _mm_shuffle_epi32::<0x4E>(v))
    }

    #[target_feature(enable = "pclmulqdq,ssse3,sse2")]
    #[inline]
    fn mul_reduce(x: __m128i, h: __m128i, h_xor: __m128i, poly: __m128i) -> __m128i {
        let (lo, hi) = mul_wide(x, h, h_xor);
        reduce_wide(lo, hi, poly)
    }

    #[target_feature(enable = "pclmulqdq,ssse3,sse2")]
    pub(super) fn ghash_absorb(state: &mut [u8; 16], h: &[u8; 16], inputs: &[&[u8]]) {
        let bswap = _mm_set_epi8(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15);
        let poly = _mm_set_epi64x(0xc200_0000_0000_0000u64 as i64, 0);

        let h1 = _mm_shuffle_epi8(load_128(h), bswap);
        let h1x = karatsuba(h1);
        let h2 = mul_reduce(h1, h1, h1x, poly);
        let h2x = karatsuba(h2);
        let h3 = mul_reduce(h2, h1, h1x, poly);
        let h3x = karatsuba(h3);
        let h4 = mul_reduce(h2, h2, h2x, poly);
        let h4x = karatsuba(h4);
        let mut y = _mm_shuffle_epi8(load_128(state), bswap);

        for &input in inputs {
            let mut rest = input;
            while rest.len() >= 64 {
                let c0 = _mm_shuffle_epi8(load_128(rest[..16].try_into().unwrap()), bswap);
                let c1 = _mm_shuffle_epi8(load_128(rest[16..32].try_into().unwrap()), bswap);
                let c2 = _mm_shuffle_epi8(load_128(rest[32..48].try_into().unwrap()), bswap);
                let c3 = _mm_shuffle_epi8(load_128(rest[48..64].try_into().unwrap()), bswap);
                let (lo, hi) = xor_wide(
                    xor_wide(
                        mul_wide(_mm_xor_si128(y, c0), h4, h4x),
                        mul_wide(c1, h3, h3x),
                    ),
                    xor_wide(mul_wide(c2, h2, h2x), mul_wide(c3, h1, h1x)),
                );
                y = reduce_wide(lo, hi, poly);
                rest = &rest[64..];
            }
            let (chunks, rem) = rest.as_chunks::<16>();
            for chunk in chunks {
                let blk = _mm_shuffle_epi8(load_128(chunk), bswap);
                y = mul_reduce(_mm_xor_si128(y, blk), h1, h1x, poly);
            }
            if !rem.is_empty() {
                let mut partial = [0u8; 16];
                partial[..rem.len()].copy_from_slice(rem);
                let blk = _mm_shuffle_epi8(load_128(&partial), bswap);
                partial.zeroize();
                y = mul_reduce(_mm_xor_si128(y, blk), h1, h1x, poly);
            }
        }

        store_128(state, _mm_shuffle_epi8(y, bswap));
        let mut powers = [y, h1, h1x, h2, h2x, h3, h3x, h4, h4x];
        let mut spill = [0u8; 16];
        for v in &mut powers {
            store_128(&mut spill, *v);
            *v = _mm_setzero_si128();
            spill.zeroize();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block::aes::ghash::generic_ghash;
    use alloc::vec::Vec;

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

    fn decode_hex_16(s: &str) -> [u8; 16] {
        decode_hex(s).try_into().unwrap()
    }

    fn require_supported() -> bool {
        #[cfg(all(target_arch = "aarch64", target_os = "macos"))]
        {
            assert!(supported(), "Apple Silicon must support ARMv8 PMULL");
            true
        }
        #[cfg(not(all(target_arch = "aarch64", target_os = "macos")))]
        {
            supported()
        }
    }

    #[cfg(all(target_arch = "aarch64", target_os = "macos"))]
    #[test]
    fn apple_silicon_supports_pmull_ghash() {
        assert!(supported(), "Apple Silicon must support ARMv8 PMULL");
    }

    #[test]
    fn intrinsics_ghash_matches_generic_across_lengths() {
        if !require_supported() {
            return;
        }
        let keys: [[u8; 16]; 6] = [
            [0x00; 16],
            [0xff; 16],
            [0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            [0x40, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01],
            decode_hex_16("66e94bd4ef8a2c3b884cfa59ca342b2e"),
        ];
        let mut lengths: alloc::vec::Vec<usize> = (0..=512).collect();
        lengths.push(1024);

        for h in &keys {
            for &len in &lengths {
                let data: Vec<u8> = (0..len)
                    .map(|i| (i as u8).wrapping_mul(53).wrapping_add(7))
                    .collect();

                let mut expect = [0u8; 16];
                generic_ghash(&mut expect, h, &[&data]);

                let mut got = [0u8; 16];
                ghash_absorb(&mut got, h, &[&data]);
                assert_eq!(got, expect, "ghash mismatch len={len}");
            }
        }
    }

    #[test]
    fn intrinsics_ghash_chained_and_nonzero_initial_state() {
        if !require_supported() {
            return;
        }
        let h = decode_hex_16("b83b533708bf535d0aa6e52980d53b78");
        let init = decode_hex_16("0123456789abcdef1032547698badcfe");
        let s1 = b"short aad";
        let s2 = [0xa5u8; 48];
        let s3 = b"trailing partial block!";

        // Compare chained ghash_absorb (starting from a non-zero accumulated
        // state) against one-shot generic_ghash over the same block sequence.
        let mut init_from_block_sw = [0u8; 16];
        generic_ghash(&mut init_from_block_sw, &h, &[&init, s1, &s2, s3]);

        let mut chained = [0u8; 16];
        ghash_absorb(&mut chained, &h, &[&init]);
        assert_ne!(chained, [0u8; 16]);
        ghash_absorb(&mut chained, &h, &[s1]);
        ghash_absorb(&mut chained, &h, &[&s2, s3]);
        assert_eq!(chained, init_from_block_sw);

        // Also verify arbitrary non-zero initial state: one-shot multi-slice vs chained.
        let mut oneshot = init;
        ghash_absorb(&mut oneshot, &h, &[s1, &s2, s3]);
        let mut step = init;
        ghash_absorb(&mut step, &h, &[s1]);
        ghash_absorb(&mut step, &h, &[&s2]);
        ghash_absorb(&mut step, &h, &[s3]);
        assert_eq!(step, oneshot);

        // Empty slice leaves non-zero state untouched.
        let mut untouched = init;
        ghash_absorb(&mut untouched, &h, &[]);
        assert_eq!(untouched, init);
        ghash_absorb(&mut untouched, &h, &[&[]]);
        assert_eq!(untouched, init);
    }

    #[test]
    fn intrinsics_ghash_nist_sp800_38d_vectors() {
        if !require_supported() {
            return;
        }
        // Test Case 2
        let h1 = decode_hex_16("66e94bd4ef8a2c3b884cfa59ca342b2e");
        let c2 = decode_hex("0388dace60b6a392f328c2b971b2fe78");
        let len2 = decode_hex_16("00000000000000000000000000000080");
        let expect2 = decode_hex_16("f38cbb1ad69223dcc3457ae5b6b0f885");
        let mut got = [0u8; 16];
        ghash_absorb(&mut got, &h1, &[&[], &c2, &len2]);
        assert_eq!(got, expect2);

        // Test Case 4 (20-byte AAD + 60-byte ciphertext + length block).
        let k3 = decode_hex_16("feffe9928665731c6d6a8f9467308308");
        let mut sw = crate::block::aes::BlockExpanded::default();
        sw.expand(&k3);
        let mut e_k_j0 = decode_hex_16("cafebabefacedbaddecaf88800000001");
        crate::block::aes::generic::encrypt_block_generic(&sw, &mut e_k_j0);
        let h3 = decode_hex_16("b83b533708bf535d0aa6e52980d53b78");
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
        let mut got4 = [0u8; 16];
        ghash_absorb(&mut got4, &h3, &[&a4, &c4, &len4]);
        assert_eq!(got4, expect4);

        // Large 1024-byte non-repeating buffer
        let large: Vec<u8> = (0..1024)
            .map(|i| (i as u8).wrapping_mul(73).wrapping_add(19))
            .collect();
        let mut expect_large = [0u8; 16];
        generic_ghash(&mut expect_large, &h3, &[&large]);
        let mut got_large = [0u8; 16];
        ghash_absorb(&mut got_large, &h3, &[&large]);
        assert_eq!(got_large, expect_large);
    }
}
