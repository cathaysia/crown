//! Cross-OS `core::arch` SIMD-accelerated ChaCha20 keystream generation
//! (4-block NEON on `aarch64`, 8-block AVX2 + 4-block SSE2 on `x86_64`).

use super::super::{Chacha20, J0, J1, J2, J3};

/// Returns `true` when SIMD ChaCha20 intrinsics are available on this CPU.
#[inline]
pub(super) fn supported() -> bool {
    #[cfg(target_arch = "aarch64")]
    {
        #[cfg(feature = "std")]
        {
            cfg!(target_endian = "little") && std::arch::is_aarch64_feature_detected!("neon")
        }
        #[cfg(not(feature = "std"))]
        {
            cfg!(all(target_endian = "little", target_feature = "neon"))
        }
    }
    #[cfg(target_arch = "x86_64")]
    {
        avx2_supported() || sse2_supported()
    }
}

#[cfg(target_arch = "x86_64")]
#[inline]
fn avx2_supported() -> bool {
    #[cfg(feature = "std")]
    {
        std::arch::is_x86_feature_detected!("avx2")
    }
    #[cfg(not(feature = "std"))]
    {
        cfg!(target_feature = "avx2")
    }
}

#[cfg(target_arch = "x86_64")]
#[inline]
fn sse2_supported() -> bool {
    #[cfg(feature = "std")]
    {
        std::arch::is_x86_feature_detected!("sse2")
    }
    #[cfg(not(feature = "std"))]
    {
        cfg!(target_feature = "sse2")
    }
}

impl Chacha20 {
    pub(crate) fn xor_key_stream_blocks(&mut self, inout: &mut [u8]) {
        assert!(
            inout.len().is_multiple_of(Self::block_size()),
            "chacha20: internal error: wrong dst and/or src length"
        );
        if inout.is_empty() {
            return;
        }

        #[cfg(target_arch = "aarch64")]
        if supported() {
            // SAFETY: `supported()` verified little-endian layout and NEON.
            unsafe {
                aarch64_neon::xor_key_stream_blocks(
                    &self.key,
                    &self.nonce,
                    &mut self.counter,
                    inout,
                );
            }
            return;
        }

        #[cfg(target_arch = "x86_64")]
        if supported() {
            if avx2_supported() {
                // SAFETY: `avx2_supported()` verified AVX2 (and baseline SSE2).
                unsafe {
                    x86_64_simd::xor_key_stream_blocks_avx2(
                        &self.key,
                        &self.nonce,
                        &mut self.counter,
                        inout,
                    );
                }
            } else {
                // SAFETY: `supported()` verified SSE2 whenever AVX2 is unavailable.
                unsafe {
                    x86_64_simd::xor_key_stream_blocks_sse2(
                        &self.key,
                        &self.nonce,
                        &mut self.counter,
                        inout,
                    );
                }
            }
            return;
        }

        self.xor_key_stream_blocks_generic(inout);
    }
}

#[cfg(target_arch = "aarch64")]
mod aarch64_neon {
    use core::arch::aarch64::{
        uint32x4_t, vaddq_u32, vdupq_n_u32, veorq_u32, veorq_u8, vextq_u32, vld1q_u32, vld1q_u8,
        vreinterpretq_u16_u32, vreinterpretq_u32_u16, vreinterpretq_u32_u64, vreinterpretq_u64_u32,
        vreinterpretq_u8_u32, vrev32q_u16, vshlq_n_u32, vsriq_n_u32, vst1q_u8, vtrn1q_u32,
        vtrn1q_u64, vtrn2q_u32, vtrn2q_u64,
    };
    use zeroize::Zeroize;

    use super::{J0, J1, J2, J3};

    #[target_feature(enable = "neon")]
    #[inline]
    fn load_u32x4(words: &[u32]) -> uint32x4_t {
        debug_assert!(words.len() >= 4);
        // SAFETY: callers always pass slices with at least 4 `u32` words.
        unsafe { vld1q_u32(words.as_ptr()) }
    }

    #[target_feature(enable = "neon")]
    #[inline]
    fn rol16(v: uint32x4_t) -> uint32x4_t {
        vreinterpretq_u32_u16(vrev32q_u16(vreinterpretq_u16_u32(v)))
    }

    #[target_feature(enable = "neon")]
    #[inline]
    fn rol12(v: uint32x4_t) -> uint32x4_t {
        vsriq_n_u32::<20>(vshlq_n_u32::<12>(v), v)
    }

    #[target_feature(enable = "neon")]
    #[inline]
    fn rol8(v: uint32x4_t) -> uint32x4_t {
        vsriq_n_u32::<24>(vshlq_n_u32::<8>(v), v)
    }

    #[target_feature(enable = "neon")]
    #[inline]
    fn rol7(v: uint32x4_t) -> uint32x4_t {
        vsriq_n_u32::<25>(vshlq_n_u32::<7>(v), v)
    }

    #[target_feature(enable = "neon")]
    #[inline]
    fn quarter_round(
        a: &mut uint32x4_t,
        b: &mut uint32x4_t,
        c: &mut uint32x4_t,
        d: &mut uint32x4_t,
    ) {
        *a = vaddq_u32(*a, *b);
        *d = rol16(veorq_u32(*d, *a));

        *c = vaddq_u32(*c, *d);
        *b = rol12(veorq_u32(*b, *c));

        *a = vaddq_u32(*a, *b);
        *d = rol8(veorq_u32(*d, *a));

        *c = vaddq_u32(*c, *d);
        *b = rol7(veorq_u32(*b, *c));
    }

    #[target_feature(enable = "neon")]
    #[inline]
    fn xor_store_16(dst: &mut [u8], ks: uint32x4_t) {
        debug_assert!(dst.len() >= 16);
        // SAFETY: callers always pass slices of at least 16 bytes, and `vld1q_u8`/`vst1q_u8` support unaligned accesses.
        unsafe {
            let inp = vld1q_u8(dst.as_ptr());
            let out = veorq_u8(inp, vreinterpretq_u8_u32(ks));
            vst1q_u8(dst.as_mut_ptr(), out);
        }
    }

    /// Transposes four 4-block word vectors `(w0, w1, w2, w3)` into four
    /// 16-byte block rows and XORs them at `chunk[{0, 64, 128, 192} + off .. + 16]`.
    #[target_feature(enable = "neon")]
    #[inline]
    fn transpose_xor_4x4(
        chunk: &mut [u8; 256],
        off: usize,
        w0: uint32x4_t,
        w1: uint32x4_t,
        w2: uint32x4_t,
        w3: uint32x4_t,
    ) {
        let t0 = vreinterpretq_u64_u32(vtrn1q_u32(w0, w1));
        let t1 = vreinterpretq_u64_u32(vtrn2q_u32(w0, w1));
        let t2 = vreinterpretq_u64_u32(vtrn1q_u32(w2, w3));
        let t3 = vreinterpretq_u64_u32(vtrn2q_u32(w2, w3));

        let b0 = vreinterpretq_u32_u64(vtrn1q_u64(t0, t2));
        let b1 = vreinterpretq_u32_u64(vtrn1q_u64(t1, t3));
        let b2 = vreinterpretq_u32_u64(vtrn2q_u64(t0, t2));
        let b3 = vreinterpretq_u32_u64(vtrn2q_u64(t1, t3));

        xor_store_16(&mut chunk[off..off + 16], b0);
        xor_store_16(&mut chunk[64 + off..64 + off + 16], b1);
        xor_store_16(&mut chunk[128 + off..128 + off + 16], b2);
        xor_store_16(&mut chunk[192 + off..192 + off + 16], b3);
    }

    #[target_feature(enable = "neon")]
    pub(super) fn xor_key_stream_blocks(
        key: &[u32; 8],
        nonce: &[u32; 3],
        counter: &mut u32,
        inout: &mut [u8],
    ) {
        let mut key_state = *key;
        let mut nonce_state = *nonce;

        let (chunks4, rem) = inout.as_chunks_mut::<256>();
        if !chunks4.is_empty() {
            const CTR_OFFSETS: [u32; 4] = [0, 1, 2, 3];
            let c0 = vdupq_n_u32(J0);
            let c1 = vdupq_n_u32(J1);
            let c2 = vdupq_n_u32(J2);
            let c3 = vdupq_n_u32(J3);
            let c4 = vdupq_n_u32(key_state[0]);
            let c5 = vdupq_n_u32(key_state[1]);
            let c6 = vdupq_n_u32(key_state[2]);
            let c7 = vdupq_n_u32(key_state[3]);
            let c8 = vdupq_n_u32(key_state[4]);
            let c9 = vdupq_n_u32(key_state[5]);
            let c10 = vdupq_n_u32(key_state[6]);
            let c11 = vdupq_n_u32(key_state[7]);
            let c13 = vdupq_n_u32(nonce_state[0]);
            let c14 = vdupq_n_u32(nonce_state[1]);
            let c15 = vdupq_n_u32(nonce_state[2]);

            let ctr_step = vdupq_n_u32(4);
            let mut c12 = vaddq_u32(vdupq_n_u32(*counter), load_u32x4(&CTR_OFFSETS));

            for chunk in chunks4 {
                let (mut x0, mut x1, mut x2, mut x3) = (c0, c1, c2, c3);
                let (mut x4, mut x5, mut x6, mut x7) = (c4, c5, c6, c7);
                let (mut x8, mut x9, mut x10, mut x11) = (c8, c9, c10, c11);
                let (mut x12, mut x13, mut x14, mut x15) = (c12, c13, c14, c15);

                for _ in 0..10 {
                    quarter_round(&mut x0, &mut x4, &mut x8, &mut x12);
                    quarter_round(&mut x1, &mut x5, &mut x9, &mut x13);
                    quarter_round(&mut x2, &mut x6, &mut x10, &mut x14);
                    quarter_round(&mut x3, &mut x7, &mut x11, &mut x15);

                    quarter_round(&mut x0, &mut x5, &mut x10, &mut x15);
                    quarter_round(&mut x1, &mut x6, &mut x11, &mut x12);
                    quarter_round(&mut x2, &mut x7, &mut x8, &mut x13);
                    quarter_round(&mut x3, &mut x4, &mut x9, &mut x14);
                }

                x0 = vaddq_u32(x0, c0);
                x1 = vaddq_u32(x1, c1);
                x2 = vaddq_u32(x2, c2);
                x3 = vaddq_u32(x3, c3);
                x4 = vaddq_u32(x4, c4);
                x5 = vaddq_u32(x5, c5);
                x6 = vaddq_u32(x6, c6);
                x7 = vaddq_u32(x7, c7);
                x8 = vaddq_u32(x8, c8);
                x9 = vaddq_u32(x9, c9);
                x10 = vaddq_u32(x10, c10);
                x11 = vaddq_u32(x11, c11);
                x12 = vaddq_u32(x12, c12);
                x13 = vaddq_u32(x13, c13);
                x14 = vaddq_u32(x14, c14);
                x15 = vaddq_u32(x15, c15);

                transpose_xor_4x4(chunk, 0, x0, x1, x2, x3);
                transpose_xor_4x4(chunk, 16, x4, x5, x6, x7);
                transpose_xor_4x4(chunk, 32, x8, x9, x10, x11);
                transpose_xor_4x4(chunk, 48, x12, x13, x14, x15);

                c12 = vaddq_u32(c12, ctr_step);
                *counter = counter.wrapping_add(4);
            }
        }

        if !rem.is_empty() {
            const CONSTS: [u32; 4] = [J0, J1, J2, J3];
            let s0 = load_u32x4(&CONSTS);
            let s1 = load_u32x4(&key_state[0..4]);
            let s2 = load_u32x4(&key_state[4..8]);
            let mut row3 = [*counter, nonce_state[0], nonce_state[1], nonce_state[2]];

            for block in rem.as_chunks_mut::<64>().0 {
                row3[0] = *counter;
                let s3 = load_u32x4(&row3);

                let (mut r0, mut r1, mut r2, mut r3) = (s0, s1, s2, s3);
                for _ in 0..10 {
                    quarter_round(&mut r0, &mut r1, &mut r2, &mut r3);

                    r1 = vextq_u32::<1>(r1, r1);
                    r2 = vextq_u32::<2>(r2, r2);
                    r3 = vextq_u32::<3>(r3, r3);

                    quarter_round(&mut r0, &mut r1, &mut r2, &mut r3);

                    r1 = vextq_u32::<3>(r1, r1);
                    r2 = vextq_u32::<2>(r2, r2);
                    r3 = vextq_u32::<1>(r3, r3);
                }

                xor_store_16(&mut block[0..16], vaddq_u32(r0, s0));
                xor_store_16(&mut block[16..32], vaddq_u32(r1, s1));
                xor_store_16(&mut block[32..48], vaddq_u32(r2, s2));
                xor_store_16(&mut block[48..64], vaddq_u32(r3, s3));

                *counter = counter.wrapping_add(1);
            }
            row3.zeroize();
        }

        key_state.zeroize();
        nonce_state.zeroize();
    }
}

#[cfg(target_arch = "x86_64")]
mod x86_64_simd {
    use core::arch::x86_64::{
        __m128i, __m256i, _mm256_add_epi32, _mm256_castsi256_si128, _mm256_extracti128_si256,
        _mm256_set1_epi32, _mm256_setr_epi32, _mm256_setr_epi8, _mm256_shuffle_epi8,
        _mm256_slli_epi32, _mm256_srli_epi32, _mm256_unpackhi_epi32, _mm256_unpackhi_epi64,
        _mm256_unpacklo_epi32, _mm256_unpacklo_epi64, _mm256_xor_si256, _mm_add_epi32,
        _mm_loadu_si128, _mm_or_si128, _mm_set1_epi32, _mm_setr_epi32, _mm_shuffle_epi32,
        _mm_shufflehi_epi16, _mm_shufflelo_epi16, _mm_slli_epi32, _mm_srli_epi32, _mm_storeu_si128,
        _mm_unpackhi_epi32, _mm_unpackhi_epi64, _mm_unpacklo_epi32, _mm_unpacklo_epi64,
        _mm_xor_si128,
    };
    use zeroize::Zeroize;

    use super::{J0, J1, J2, J3};

    #[target_feature(enable = "sse2")]
    #[inline]
    fn load_u32x4(words: &[u32]) -> __m128i {
        debug_assert!(words.len() >= 4);
        // SAFETY: callers always pass slices with at least 4 `u32` words (16 bytes).
        unsafe { _mm_loadu_si128(words.as_ptr().cast::<__m128i>()) }
    }

    #[target_feature(enable = "sse2")]
    #[inline]
    fn xor_store_16(dst: &mut [u8], ks: __m128i) {
        debug_assert!(dst.len() >= 16);
        // SAFETY: callers always pass slices of at least 16 bytes, and `_mm_loadu_si128`/`_mm_storeu_si128` support unaligned accesses.
        unsafe {
            let p = dst.as_mut_ptr().cast::<__m128i>();
            let inp = _mm_loadu_si128(p);
            _mm_storeu_si128(p, _mm_xor_si128(inp, ks));
        }
    }

    #[target_feature(enable = "sse2")]
    #[inline]
    fn rol16_128(v: __m128i) -> __m128i {
        _mm_shufflehi_epi16::<0xB1>(_mm_shufflelo_epi16::<0xB1>(v))
    }

    #[target_feature(enable = "sse2")]
    #[inline]
    fn rol12_128(v: __m128i) -> __m128i {
        _mm_or_si128(_mm_slli_epi32::<12>(v), _mm_srli_epi32::<20>(v))
    }

    #[target_feature(enable = "sse2")]
    #[inline]
    fn rol8_128(v: __m128i) -> __m128i {
        _mm_or_si128(_mm_slli_epi32::<8>(v), _mm_srli_epi32::<24>(v))
    }

    #[target_feature(enable = "sse2")]
    #[inline]
    fn rol7_128(v: __m128i) -> __m128i {
        _mm_or_si128(_mm_slli_epi32::<7>(v), _mm_srli_epi32::<25>(v))
    }

    #[target_feature(enable = "sse2")]
    #[inline]
    fn quarter_round_128(a: &mut __m128i, b: &mut __m128i, c: &mut __m128i, d: &mut __m128i) {
        *a = _mm_add_epi32(*a, *b);
        *d = rol16_128(_mm_xor_si128(*d, *a));

        *c = _mm_add_epi32(*c, *d);
        *b = rol12_128(_mm_xor_si128(*b, *c));

        *a = _mm_add_epi32(*a, *b);
        *d = rol8_128(_mm_xor_si128(*d, *a));

        *c = _mm_add_epi32(*c, *d);
        *b = rol7_128(_mm_xor_si128(*b, *c));
    }

    #[target_feature(enable = "sse2")]
    #[inline]
    fn transpose_xor_4x4(
        chunk: &mut [u8; 256],
        off: usize,
        w0: __m128i,
        w1: __m128i,
        w2: __m128i,
        w3: __m128i,
    ) {
        let t0 = _mm_unpacklo_epi32(w0, w1);
        let t1 = _mm_unpackhi_epi32(w0, w1);
        let t2 = _mm_unpacklo_epi32(w2, w3);
        let t3 = _mm_unpackhi_epi32(w2, w3);

        xor_store_16(&mut chunk[off..off + 16], _mm_unpacklo_epi64(t0, t2));
        xor_store_16(
            &mut chunk[64 + off..64 + off + 16],
            _mm_unpackhi_epi64(t0, t2),
        );
        xor_store_16(
            &mut chunk[128 + off..128 + off + 16],
            _mm_unpacklo_epi64(t1, t3),
        );
        xor_store_16(
            &mut chunk[192 + off..192 + off + 16],
            _mm_unpackhi_epi64(t1, t3),
        );
    }

    #[target_feature(enable = "sse2")]
    pub(super) fn xor_key_stream_blocks_sse2(
        key: &[u32; 8],
        nonce: &[u32; 3],
        counter: &mut u32,
        inout: &mut [u8],
    ) {
        let mut key_state = *key;
        let mut nonce_state = *nonce;

        let (chunks4, rem) = inout.as_chunks_mut::<256>();
        if !chunks4.is_empty() {
            let c0 = _mm_set1_epi32(J0 as i32);
            let c1 = _mm_set1_epi32(J1 as i32);
            let c2 = _mm_set1_epi32(J2 as i32);
            let c3 = _mm_set1_epi32(J3 as i32);
            let c4 = _mm_set1_epi32(key_state[0] as i32);
            let c5 = _mm_set1_epi32(key_state[1] as i32);
            let c6 = _mm_set1_epi32(key_state[2] as i32);
            let c7 = _mm_set1_epi32(key_state[3] as i32);
            let c8 = _mm_set1_epi32(key_state[4] as i32);
            let c9 = _mm_set1_epi32(key_state[5] as i32);
            let c10 = _mm_set1_epi32(key_state[6] as i32);
            let c11 = _mm_set1_epi32(key_state[7] as i32);
            let c13 = _mm_set1_epi32(nonce_state[0] as i32);
            let c14 = _mm_set1_epi32(nonce_state[1] as i32);
            let c15 = _mm_set1_epi32(nonce_state[2] as i32);

            let ctr_step = _mm_set1_epi32(4);
            let mut c12 =
                _mm_add_epi32(_mm_set1_epi32(*counter as i32), _mm_setr_epi32(0, 1, 2, 3));

            for chunk in chunks4 {
                let (mut x0, mut x1, mut x2, mut x3) = (c0, c1, c2, c3);
                let (mut x4, mut x5, mut x6, mut x7) = (c4, c5, c6, c7);
                let (mut x8, mut x9, mut x10, mut x11) = (c8, c9, c10, c11);
                let (mut x12, mut x13, mut x14, mut x15) = (c12, c13, c14, c15);

                for _ in 0..10 {
                    quarter_round_128(&mut x0, &mut x4, &mut x8, &mut x12);
                    quarter_round_128(&mut x1, &mut x5, &mut x9, &mut x13);
                    quarter_round_128(&mut x2, &mut x6, &mut x10, &mut x14);
                    quarter_round_128(&mut x3, &mut x7, &mut x11, &mut x15);

                    quarter_round_128(&mut x0, &mut x5, &mut x10, &mut x15);
                    quarter_round_128(&mut x1, &mut x6, &mut x11, &mut x12);
                    quarter_round_128(&mut x2, &mut x7, &mut x8, &mut x13);
                    quarter_round_128(&mut x3, &mut x4, &mut x9, &mut x14);
                }

                x0 = _mm_add_epi32(x0, c0);
                x1 = _mm_add_epi32(x1, c1);
                x2 = _mm_add_epi32(x2, c2);
                x3 = _mm_add_epi32(x3, c3);
                x4 = _mm_add_epi32(x4, c4);
                x5 = _mm_add_epi32(x5, c5);
                x6 = _mm_add_epi32(x6, c6);
                x7 = _mm_add_epi32(x7, c7);
                x8 = _mm_add_epi32(x8, c8);
                x9 = _mm_add_epi32(x9, c9);
                x10 = _mm_add_epi32(x10, c10);
                x11 = _mm_add_epi32(x11, c11);
                x12 = _mm_add_epi32(x12, c12);
                x13 = _mm_add_epi32(x13, c13);
                x14 = _mm_add_epi32(x14, c14);
                x15 = _mm_add_epi32(x15, c15);

                transpose_xor_4x4(chunk, 0, x0, x1, x2, x3);
                transpose_xor_4x4(chunk, 16, x4, x5, x6, x7);
                transpose_xor_4x4(chunk, 32, x8, x9, x10, x11);
                transpose_xor_4x4(chunk, 48, x12, x13, x14, x15);

                c12 = _mm_add_epi32(c12, ctr_step);
                *counter = counter.wrapping_add(4);
            }
        }

        if !rem.is_empty() {
            let s0 = _mm_setr_epi32(J0 as i32, J1 as i32, J2 as i32, J3 as i32);
            let s1 = load_u32x4(&key_state[0..4]);
            let s2 = load_u32x4(&key_state[4..8]);

            for block in rem.as_chunks_mut::<64>().0 {
                let s3 = _mm_setr_epi32(
                    *counter as i32,
                    nonce_state[0] as i32,
                    nonce_state[1] as i32,
                    nonce_state[2] as i32,
                );
                let (mut r0, mut r1, mut r2, mut r3) = (s0, s1, s2, s3);
                for _ in 0..10 {
                    quarter_round_128(&mut r0, &mut r1, &mut r2, &mut r3);

                    r1 = _mm_shuffle_epi32::<0x39>(r1);
                    r2 = _mm_shuffle_epi32::<0x4E>(r2);
                    r3 = _mm_shuffle_epi32::<0x93>(r3);

                    quarter_round_128(&mut r0, &mut r1, &mut r2, &mut r3);

                    r1 = _mm_shuffle_epi32::<0x93>(r1);
                    r2 = _mm_shuffle_epi32::<0x4E>(r2);
                    r3 = _mm_shuffle_epi32::<0x39>(r3);
                }

                xor_store_16(&mut block[0..16], _mm_add_epi32(r0, s0));
                xor_store_16(&mut block[16..32], _mm_add_epi32(r1, s1));
                xor_store_16(&mut block[32..48], _mm_add_epi32(r2, s2));
                xor_store_16(&mut block[48..64], _mm_add_epi32(r3, s3));

                *counter = counter.wrapping_add(1);
            }
        }

        key_state.zeroize();
        nonce_state.zeroize();
    }

    #[target_feature(enable = "avx2")]
    #[inline]
    fn quarter_round_256(
        a: &mut __m256i,
        b: &mut __m256i,
        c: &mut __m256i,
        d: &mut __m256i,
        rot16: __m256i,
        rot8: __m256i,
    ) {
        *a = _mm256_add_epi32(*a, *b);
        *d = _mm256_shuffle_epi8(_mm256_xor_si256(*d, *a), rot16);

        *c = _mm256_add_epi32(*c, *d);
        let t = _mm256_xor_si256(*b, *c);
        *b = _mm256_xor_si256(_mm256_slli_epi32::<12>(t), _mm256_srli_epi32::<20>(t));

        *a = _mm256_add_epi32(*a, *b);
        *d = _mm256_shuffle_epi8(_mm256_xor_si256(*d, *a), rot8);

        *c = _mm256_add_epi32(*c, *d);
        let t = _mm256_xor_si256(*b, *c);
        *b = _mm256_xor_si256(_mm256_slli_epi32::<7>(t), _mm256_srli_epi32::<25>(t));
    }

    #[target_feature(enable = "avx2")]
    #[inline]
    fn transpose_xor_8x4(
        chunk: &mut [u8; 512],
        off: usize,
        w0: __m256i,
        w1: __m256i,
        w2: __m256i,
        w3: __m256i,
    ) {
        let t0 = _mm256_unpacklo_epi32(w0, w1);
        let t1 = _mm256_unpackhi_epi32(w0, w1);
        let t2 = _mm256_unpacklo_epi32(w2, w3);
        let t3 = _mm256_unpackhi_epi32(w2, w3);

        let u0 = _mm256_unpacklo_epi64(t0, t2);
        let u1 = _mm256_unpackhi_epi64(t0, t2);
        let u2 = _mm256_unpacklo_epi64(t1, t3);
        let u3 = _mm256_unpackhi_epi64(t1, t3);

        xor_store_16(&mut chunk[off..off + 16], _mm256_castsi256_si128(u0));
        xor_store_16(
            &mut chunk[64 + off..64 + off + 16],
            _mm256_castsi256_si128(u1),
        );
        xor_store_16(
            &mut chunk[128 + off..128 + off + 16],
            _mm256_castsi256_si128(u2),
        );
        xor_store_16(
            &mut chunk[192 + off..192 + off + 16],
            _mm256_castsi256_si128(u3),
        );
        xor_store_16(
            &mut chunk[256 + off..256 + off + 16],
            _mm256_extracti128_si256::<1>(u0),
        );
        xor_store_16(
            &mut chunk[320 + off..320 + off + 16],
            _mm256_extracti128_si256::<1>(u1),
        );
        xor_store_16(
            &mut chunk[384 + off..384 + off + 16],
            _mm256_extracti128_si256::<1>(u2),
        );
        xor_store_16(
            &mut chunk[448 + off..448 + off + 16],
            _mm256_extracti128_si256::<1>(u3),
        );
    }

    #[target_feature(enable = "avx2")]
    pub(super) fn xor_key_stream_blocks_avx2(
        key: &[u32; 8],
        nonce: &[u32; 3],
        counter: &mut u32,
        inout: &mut [u8],
    ) {
        let mut key_state = *key;
        let mut nonce_state = *nonce;

        let (chunks8, rem) = inout.as_chunks_mut::<512>();
        if !chunks8.is_empty() {
            let rot16 = _mm256_setr_epi8(
                2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13, 2, 3, 0, 1, 6, 7, 4, 5, 10,
                11, 8, 9, 14, 15, 12, 13,
            );
            let rot8 = _mm256_setr_epi8(
                3, 0, 1, 2, 7, 4, 5, 6, 11, 8, 9, 10, 15, 12, 13, 14, 3, 0, 1, 2, 7, 4, 5, 6, 11,
                8, 9, 10, 15, 12, 13, 14,
            );

            let c0 = _mm256_set1_epi32(J0 as i32);
            let c1 = _mm256_set1_epi32(J1 as i32);
            let c2 = _mm256_set1_epi32(J2 as i32);
            let c3 = _mm256_set1_epi32(J3 as i32);
            let c4 = _mm256_set1_epi32(key_state[0] as i32);
            let c5 = _mm256_set1_epi32(key_state[1] as i32);
            let c6 = _mm256_set1_epi32(key_state[2] as i32);
            let c7 = _mm256_set1_epi32(key_state[3] as i32);
            let c8 = _mm256_set1_epi32(key_state[4] as i32);
            let c9 = _mm256_set1_epi32(key_state[5] as i32);
            let c10 = _mm256_set1_epi32(key_state[6] as i32);
            let c11 = _mm256_set1_epi32(key_state[7] as i32);
            let c13 = _mm256_set1_epi32(nonce_state[0] as i32);
            let c14 = _mm256_set1_epi32(nonce_state[1] as i32);
            let c15 = _mm256_set1_epi32(nonce_state[2] as i32);

            let ctr_step = _mm256_set1_epi32(8);
            let mut c12 = _mm256_add_epi32(
                _mm256_set1_epi32(*counter as i32),
                _mm256_setr_epi32(0, 1, 2, 3, 4, 5, 6, 7),
            );

            for chunk in chunks8 {
                let (mut x0, mut x1, mut x2, mut x3) = (c0, c1, c2, c3);
                let (mut x4, mut x5, mut x6, mut x7) = (c4, c5, c6, c7);
                let (mut x8, mut x9, mut x10, mut x11) = (c8, c9, c10, c11);
                let (mut x12, mut x13, mut x14, mut x15) = (c12, c13, c14, c15);

                for _ in 0..10 {
                    quarter_round_256(&mut x0, &mut x4, &mut x8, &mut x12, rot16, rot8);
                    quarter_round_256(&mut x1, &mut x5, &mut x9, &mut x13, rot16, rot8);
                    quarter_round_256(&mut x2, &mut x6, &mut x10, &mut x14, rot16, rot8);
                    quarter_round_256(&mut x3, &mut x7, &mut x11, &mut x15, rot16, rot8);

                    quarter_round_256(&mut x0, &mut x5, &mut x10, &mut x15, rot16, rot8);
                    quarter_round_256(&mut x1, &mut x6, &mut x11, &mut x12, rot16, rot8);
                    quarter_round_256(&mut x2, &mut x7, &mut x8, &mut x13, rot16, rot8);
                    quarter_round_256(&mut x3, &mut x4, &mut x9, &mut x14, rot16, rot8);
                }

                x0 = _mm256_add_epi32(x0, c0);
                x1 = _mm256_add_epi32(x1, c1);
                x2 = _mm256_add_epi32(x2, c2);
                x3 = _mm256_add_epi32(x3, c3);
                x4 = _mm256_add_epi32(x4, c4);
                x5 = _mm256_add_epi32(x5, c5);
                x6 = _mm256_add_epi32(x6, c6);
                x7 = _mm256_add_epi32(x7, c7);
                x8 = _mm256_add_epi32(x8, c8);
                x9 = _mm256_add_epi32(x9, c9);
                x10 = _mm256_add_epi32(x10, c10);
                x11 = _mm256_add_epi32(x11, c11);
                x12 = _mm256_add_epi32(x12, c12);
                x13 = _mm256_add_epi32(x13, c13);
                x14 = _mm256_add_epi32(x14, c14);
                x15 = _mm256_add_epi32(x15, c15);

                transpose_xor_8x4(chunk, 0, x0, x1, x2, x3);
                transpose_xor_8x4(chunk, 16, x4, x5, x6, x7);
                transpose_xor_8x4(chunk, 32, x8, x9, x10, x11);
                transpose_xor_8x4(chunk, 48, x12, x13, x14, x15);

                c12 = _mm256_add_epi32(c12, ctr_step);
                *counter = counter.wrapping_add(8);
            }
        }

        if !rem.is_empty() {
            xor_key_stream_blocks_sse2(&key_state, &nonce_state, counter, rem);
        }

        key_state.zeroize();
        nonce_state.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stream::StreamCipher;
    use alloc::vec::Vec;

    fn require_supported() -> bool {
        #[cfg(all(target_arch = "aarch64", target_os = "macos"))]
        {
            assert!(supported(), "Apple Silicon must support NEON ChaCha20");
            true
        }
        #[cfg(not(all(target_arch = "aarch64", target_os = "macos")))]
        {
            supported()
        }
    }

    #[cfg(all(target_arch = "aarch64", target_os = "macos"))]
    #[test]
    fn apple_silicon_supports_neon_chacha20() {
        assert!(supported(), "Apple Silicon must support NEON ChaCha20");
    }

    #[test]
    fn intrinsics_blocks_match_generic_across_block_counts() {
        if !require_supported() {
            return;
        }
        let key: [u8; 32] = core::array::from_fn(|i| (i as u8).wrapping_mul(19).wrapping_add(7));
        let nonce: [u8; 12] = core::array::from_fn(|i| (i as u8).wrapping_mul(37).wrapping_add(11));

        for blocks in [0usize, 1, 2, 3, 4, 5, 7, 8, 9, 15, 16, 17, 33] {
            let len = blocks * 64;
            let input: Vec<u8> = (0..len)
                .map(|i| (i as u8).wrapping_mul(53).wrapping_add(29))
                .collect();

            let mut hw = Chacha20::new(&key, &nonce).unwrap();
            let mut sw = Chacha20::new(&key, &nonce).unwrap();
            let mut hw_out = input.clone();
            let mut sw_out = input;

            hw.xor_key_stream_blocks(&mut hw_out);
            sw.xor_key_stream_blocks_generic(&mut sw_out);

            assert_eq!(hw_out, sw_out, "block mismatch blocks={blocks}");
            assert_eq!(hw.counter, sw.counter, "counter mismatch blocks={blocks}");
        }
    }

    #[test]
    fn intrinsics_stream_matches_generic_across_lengths_and_unaligned_chunks() {
        if !require_supported() {
            return;
        }
        let key: [u8; 32] = core::array::from_fn(|i| (i as u8).wrapping_mul(43).wrapping_add(5));
        let nonce: [u8; 12] = core::array::from_fn(|i| (i as u8).wrapping_mul(61).wrapping_add(3));

        let lengths = [
            0usize, 1, 15, 63, 64, 65, 127, 128, 129, 255, 256, 257, 511, 512, 513, 1024, 1537,
            2049,
        ];
        for &len in &lengths {
            let input: Vec<u8> = (0..len)
                .map(|i| (i as u8).wrapping_mul(71).wrapping_add(13))
                .collect();

            let padded_len = len.div_ceil(64) * 64;
            let mut sw_buf = alloc::vec![0u8; padded_len];
            sw_buf[..len].copy_from_slice(&input);
            let mut sw = Chacha20::new(&key, &nonce).unwrap();
            if padded_len > 0 {
                sw.xor_key_stream_blocks_generic(&mut sw_buf);
            }

            let mut hw_one = input.clone();
            let mut hw = Chacha20::new(&key, &nonce).unwrap();
            hw.apply_keystream(&mut hw_one).unwrap();
            assert_eq!(hw_one, &sw_buf[..len], "one-shot len={len}");

            let mut hw_stream = input;
            let mut hw2 = Chacha20::new(&key, &nonce).unwrap();
            let chunk_sizes = [1usize, 3, 17, 63, 7, 129, 321, 577, 5];
            let mut off = 0usize;
            let mut ci = 0usize;
            while off < hw_stream.len() {
                let step = chunk_sizes[ci % chunk_sizes.len()].min(hw_stream.len() - off);
                hw2.apply_keystream(&mut hw_stream[off..off + step])
                    .unwrap();
                off += step;
                ci += 1;
            }
            assert_eq!(hw_stream, &sw_buf[..len], "streaming len={len}");
        }
    }

    #[test]
    fn intrinsics_counter_wraparound_matches_generic() {
        if !require_supported() {
            return;
        }
        let key: [u8; 32] = core::array::from_fn(|i| (i as u8).wrapping_mul(29).wrapping_add(1));
        let nonce: [u8; 12] = core::array::from_fn(|i| (i as u8).wrapping_mul(13).wrapping_add(9));

        for start_ctr in [u32::MAX - 2, u32::MAX - 1, u32::MAX] {
            for blocks in [1usize, 2, 3, 4, 5, 8, 9] {
                let input: Vec<u8> = (0..blocks * 64)
                    .map(|i| (i as u8).wrapping_mul(17).wrapping_add(41))
                    .collect();
                let mut hw = Chacha20::new(&key, &nonce).unwrap();
                let mut sw = Chacha20::new(&key, &nonce).unwrap();
                hw.set_counter(start_ctr);
                sw.set_counter(start_ctr);

                let mut hw_out = input.clone();
                let mut sw_out = input;
                hw.xor_key_stream_blocks(&mut hw_out);
                sw.xor_key_stream_blocks_generic(&mut sw_out);

                assert_eq!(
                    hw_out, sw_out,
                    "wraparound start_ctr={start_ctr:#x} blocks={blocks}"
                );
                assert_eq!(
                    hw.counter, sw.counter,
                    "wraparound counter start_ctr={start_ctr:#x} blocks={blocks}"
                );
            }
        }

        use crate::error::CryptoError;

        for blocks in [3usize, 4, 8] {
            let start_ctr = u32::MAX - (blocks as u32 - 1);
            let mut c = Chacha20::new(&key, &nonce).unwrap();
            c.set_counter(start_ctr);
            let mut sw_c = Chacha20::new(&key, &nonce).unwrap();
            sw_c.set_counter(start_ctr);

            let mut hw_last = alloc::vec![0xA5u8; blocks * 64];
            let mut sw_last = hw_last.clone();
            c.apply_keystream(&mut hw_last).unwrap();
            sw_c.xor_key_stream_blocks_generic(&mut sw_last);
            assert_eq!(hw_last, sw_last, "exact u32::MAX end blocks={blocks}");

            let mut extra = [0u8; 1];
            assert_eq!(
                c.apply_keystream(&mut extra),
                Err(CryptoError::CounterOverflow),
                "overflow error blocks={blocks}"
            );
        }
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn x86_64_sse2_multi_chunk_and_wraparound_match_generic() {
        if !sse2_supported() {
            return;
        }
        let key: [u8; 32] = core::array::from_fn(|i| (i as u8).wrapping_mul(19).wrapping_add(7));
        let nonce: [u8; 12] = core::array::from_fn(|i| (i as u8).wrapping_mul(37).wrapping_add(11));

        for start_ctr in [0u32, u32::MAX - 5, u32::MAX - 2, u32::MAX] {
            for blocks in [0usize, 1, 3, 4, 5, 8, 9, 12, 17] {
                let input: Vec<u8> = (0..blocks * 64)
                    .map(|i| (i as u8).wrapping_mul(53).wrapping_add(29))
                    .collect();
                let mut hw = Chacha20::new(&key, &nonce).unwrap();
                let mut sw = Chacha20::new(&key, &nonce).unwrap();
                hw.set_counter(start_ctr);
                sw.set_counter(start_ctr);

                let mut hw_out = input.clone();
                let mut sw_out = input;
                // SAFETY: `sse2_supported()` verified SSE2.
                unsafe {
                    x86_64_simd::xor_key_stream_blocks_sse2(
                        &hw.key,
                        &hw.nonce,
                        &mut hw.counter,
                        &mut hw_out,
                    );
                }
                sw.xor_key_stream_blocks_generic(&mut sw_out);

                assert_eq!(hw_out, sw_out, "sse2 ctr={start_ctr:#x} blocks={blocks}");
                assert_eq!(
                    hw.counter, sw.counter,
                    "sse2 counter ctr={start_ctr:#x} blocks={blocks}"
                );
            }
        }
    }
}
