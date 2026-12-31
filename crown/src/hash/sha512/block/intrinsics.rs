//! Cross-OS `core::arch` hardware-accelerated SHA-512 compression.
//!
//! ARMv8.2 SHA-512 on non-ELF `aarch64`. On non-ELF `x86_64` (Windows, Intel
//! macOS) there is no SHA-512 NI, so the message schedule is extended two
//! words at a time with SSE2 after an SSSE3 or AVX2 byte swap, and the
//! compression rounds stay scalar.

/// Returns `true` when this CPU can take the intrinsic SHA-512 path.
#[inline]
pub(super) fn supported() -> bool {
    #[cfg(target_arch = "aarch64")]
    {
        aarch64_sha512::supported()
    }
    #[cfg(target_arch = "x86_64")]
    {
        x86_64_sha512::supported()
    }
}

/// Compresses all complete 128-byte blocks in `blocks` into `state`.
///
/// # Panics
/// Panics if [`supported()`] is `false`.
pub(super) fn block(state: &mut [u64; 8], blocks: &[u8]) {
    assert!(supported(), "crypto/sha512: hardware SHA-512 not supported");
    if blocks.len() < 128 {
        return;
    }
    #[cfg(target_arch = "aarch64")]
    // SAFETY: `supported()` verified ARMv8.2 SHA-512 (`sha3`) and little-endian layout.
    unsafe {
        aarch64_sha512::compress(state, blocks);
    }
    #[cfg(target_arch = "x86_64")]
    {
        // `compress` is a safe dispatcher. The SSSE3 and AVX2 schedules are
        // entered only after `supported()` / `avx2_supported()` inside it.
        x86_64_sha512::compress(state, blocks);
    }
}

#[cfg(target_arch = "aarch64")]
mod aarch64_sha512 {
    use super::super::K;

    #[inline]
    pub(super) fn supported() -> bool {
        #[cfg(feature = "std")]
        {
            cfg!(target_endian = "little") && std::arch::is_aarch64_feature_detected!("sha3")
        }
        #[cfg(not(feature = "std"))]
        {
            cfg!(all(target_endian = "little", target_feature = "sha3"))
        }
    }

    use core::arch::aarch64::{
        uint64x2_t, vaddq_u64, vextq_u64, vld1q_u64, vld1q_u8, vreinterpretq_u64_u8, vrev64q_u8,
        vsha512h2q_u64, vsha512hq_u64, vsha512su0q_u64, vsha512su1q_u64, vst1q_u64,
    };

    #[target_feature(enable = "sha3")]
    #[inline]
    fn load_u64x2(words: &[u64]) -> uint64x2_t {
        debug_assert!(words.len() >= 2);
        // SAFETY: callers slice at least 2 `u64` words.
        unsafe { vld1q_u64(words.as_ptr()) }
    }

    #[target_feature(enable = "sha3")]
    #[inline]
    fn load_be_u64x2(bytes: &[u8]) -> uint64x2_t {
        debug_assert!(bytes.len() >= 16);
        // SAFETY: callers slice 16-byte windows within a 128-byte block.
        let raw = unsafe { vld1q_u8(bytes.as_ptr()) };
        vreinterpretq_u64_u8(vrev64q_u8(raw))
    }

    #[target_feature(enable = "sha3")]
    pub(super) fn compress(state: &mut [u64; 8], blocks: &[u8]) {
        let mut ab = load_u64x2(&state[0..2]);
        let mut cd = load_u64x2(&state[2..4]);
        let mut ef = load_u64x2(&state[4..6]);
        let mut gh = load_u64x2(&state[6..8]);

        for chunk in blocks.as_chunks::<128>().0 {
            let ab_save = ab;
            let cd_save = cd;
            let ef_save = ef;
            let gh_save = gh;

            let mut s0 = load_be_u64x2(&chunk[0..16]);
            let mut s1 = load_be_u64x2(&chunk[16..32]);
            let mut s2 = load_be_u64x2(&chunk[32..48]);
            let mut s3 = load_be_u64x2(&chunk[48..64]);
            let mut s4 = load_be_u64x2(&chunk[64..80]);
            let mut s5 = load_be_u64x2(&chunk[80..96]);
            let mut s6 = load_be_u64x2(&chunk[96..112]);
            let mut s7 = load_be_u64x2(&chunk[112..128]);

            macro_rules! rounds2 {
                ($m:expr, $k:expr) => {{
                    let wk = vaddq_u64($m, load_u64x2(&K[$k..$k + 2]));
                    let wk_swap = vextq_u64::<1>(wk, wk);
                    let t0 = vaddq_u64(gh, wk_swap);
                    let fg = vextq_u64::<1>(ef, gh);
                    let de = vextq_u64::<1>(cd, ef);
                    let t1 = vsha512hq_u64(t0, fg, de);
                    let new_ef = vaddq_u64(cd, t1);
                    let new_ab = vsha512h2q_u64(t1, cd, ab);
                    gh = ef;
                    ef = new_ef;
                    cd = ab;
                    ab = new_ab;
                }};
            }

            macro_rules! schedule_rounds2 {
                ($w0:ident, $w1:ident, $w4:ident, $w5:ident, $w7:ident, $k:expr) => {{
                    $w0 = vsha512su1q_u64(vsha512su0q_u64($w0, $w1), $w7, vextq_u64::<1>($w4, $w5));
                    rounds2!($w0, $k);
                }};
            }

            rounds2!(s0, 0);
            rounds2!(s1, 2);
            rounds2!(s2, 4);
            rounds2!(s3, 6);
            rounds2!(s4, 8);
            rounds2!(s5, 10);
            rounds2!(s6, 12);
            rounds2!(s7, 14);

            macro_rules! schedule_rounds16 {
                ($k:expr) => {{
                    schedule_rounds2!(s0, s1, s4, s5, s7, $k);
                    schedule_rounds2!(s1, s2, s5, s6, s0, $k + 2);
                    schedule_rounds2!(s2, s3, s6, s7, s1, $k + 4);
                    schedule_rounds2!(s3, s4, s7, s0, s2, $k + 6);
                    schedule_rounds2!(s4, s5, s0, s1, s3, $k + 8);
                    schedule_rounds2!(s5, s6, s1, s2, s4, $k + 10);
                    schedule_rounds2!(s6, s7, s2, s3, s5, $k + 12);
                    schedule_rounds2!(s7, s0, s3, s4, s6, $k + 14);
                }};
            }

            schedule_rounds16!(16);
            schedule_rounds16!(32);
            schedule_rounds16!(48);
            schedule_rounds16!(64);

            ab = vaddq_u64(ab, ab_save);
            cd = vaddq_u64(cd, cd_save);
            ef = vaddq_u64(ef, ef_save);
            gh = vaddq_u64(gh, gh_save);
        }

        // SAFETY: `state` has 8 mutable `u64` words partitioned into four 2-word slices.
        unsafe {
            vst1q_u64(state[0..2].as_mut_ptr(), ab);
            vst1q_u64(state[2..4].as_mut_ptr(), cd);
            vst1q_u64(state[4..6].as_mut_ptr(), ef);
            vst1q_u64(state[6..8].as_mut_ptr(), gh);
        }
    }
}

#[cfg(target_arch = "x86_64")]
mod x86_64_sha512 {
    use core::arch::x86_64::{
        __m128i, _mm256_loadu_si256, _mm256_set_epi8, _mm256_shuffle_epi8, _mm256_storeu_si256,
        _mm_add_epi64, _mm_loadu_si128, _mm_or_si128, _mm_set_epi8, _mm_shuffle_epi8,
        _mm_slli_epi64, _mm_srli_epi64, _mm_storeu_si128, _mm_xor_si128,
    };
    use zeroize::Zeroize;

    use super::super::K;

    #[inline]
    pub(super) fn supported() -> bool {
        #[cfg(feature = "std")]
        {
            std::arch::is_x86_feature_detected!("sse2")
                && std::arch::is_x86_feature_detected!("ssse3")
        }
        #[cfg(not(feature = "std"))]
        {
            cfg!(all(target_feature = "sse2", target_feature = "ssse3"))
        }
    }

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

    pub(super) fn compress(state: &mut [u64; 8], blocks: &[u8]) {
        if avx2_supported() {
            // SAFETY: `avx2_supported()` verified AVX2, which implies SSSE3 and SSE2.
            unsafe { compress_avx2(state, blocks) };
        } else {
            // SAFETY: `supported()` verified SSSE3 and SSE2.
            unsafe { compress_ssse3(state, blocks) };
        }
    }

    #[target_feature(enable = "ssse3,sse2")]
    fn compress_ssse3(state: &mut [u64; 8], blocks: &[u8]) {
        for chunk in blocks.as_chunks::<128>().0 {
            let mut w = [0u64; 80];
            load_be_ssse3(&mut w, chunk);
            extend(&mut w);
            compress_state(state, &w);
            w.zeroize();
        }
    }

    #[target_feature(enable = "avx2,ssse3,sse2")]
    fn compress_avx2(state: &mut [u64; 8], blocks: &[u8]) {
        for chunk in blocks.as_chunks::<128>().0 {
            let mut w = [0u64; 80];
            load_be_avx2(&mut w, chunk);
            extend(&mut w);
            compress_state(state, &w);
            w.zeroize();
        }
    }

    /// Byte-swap two big-endian `u64`s. Output byte 0 is input byte 7.
    #[target_feature(enable = "ssse3")]
    fn bswap2(bytes: *const u8) -> __m128i {
        // SAFETY: `bytes` points at 16 readable bytes inside a 128-byte block.
        let raw = unsafe { _mm_loadu_si128(bytes.cast()) };
        let mask = _mm_set_epi8(8, 9, 10, 11, 12, 13, 14, 15, 0, 1, 2, 3, 4, 5, 6, 7);
        _mm_shuffle_epi8(raw, mask)
    }

    #[target_feature(enable = "ssse3,sse2")]
    fn load_be_ssse3(w: &mut [u64; 80], chunk: &[u8; 128]) {
        for i in 0..8 {
            // SAFETY: `chunk` is 128 bytes and `i * 16` stays inside it.
            let v = unsafe { bswap2(chunk.as_ptr().add(i * 16)) };
            // SAFETY: `w` has 80 `u64`s; the store covers words `2i` and `2i+1` with `i < 8`.
            unsafe { _mm_storeu_si128(w.as_mut_ptr().add(i * 2).cast(), v) };
        }
    }

    #[target_feature(enable = "avx2")]
    fn load_be_avx2(w: &mut [u64; 80], chunk: &[u8; 128]) {
        // Same per-lane mask as `bswap2`, duplicated across the two 128-bit lanes.
        let mask = _mm256_set_epi8(
            8, 9, 10, 11, 12, 13, 14, 15, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 0,
            1, 2, 3, 4, 5, 6, 7,
        );
        for i in 0..4 {
            // SAFETY: `chunk` is 128 bytes and `i * 32` stays inside it. `w` holds the
            // 16 big-endian message words at indices `4i..4i+4`.
            unsafe {
                let raw = _mm256_loadu_si256(chunk.as_ptr().add(i * 32).cast());
                let v = _mm256_shuffle_epi8(raw, mask);
                _mm256_storeu_si256(w.as_mut_ptr().add(i * 4).cast(), v);
            }
        }
    }

    #[target_feature(enable = "sse2")]
    fn sigma0(x: __m128i) -> __m128i {
        // ROTR1 ^ ROTR8 ^ SHR7
        _mm_xor_si128(
            _mm_xor_si128(
                _mm_or_si128(_mm_srli_epi64::<1>(x), _mm_slli_epi64::<63>(x)),
                _mm_or_si128(_mm_srli_epi64::<8>(x), _mm_slli_epi64::<56>(x)),
            ),
            _mm_srli_epi64::<7>(x),
        )
    }

    #[target_feature(enable = "sse2")]
    fn sigma1(x: __m128i) -> __m128i {
        // ROTR19 ^ ROTR61 ^ SHR6
        _mm_xor_si128(
            _mm_xor_si128(
                _mm_or_si128(_mm_srli_epi64::<19>(x), _mm_slli_epi64::<45>(x)),
                _mm_or_si128(_mm_srli_epi64::<61>(x), _mm_slli_epi64::<3>(x)),
            ),
            _mm_srli_epi64::<6>(x),
        )
    }

    /// Extend `W[16..80]` two words at a time. `σ1(W[i-2])` limits one stream
    /// to this width.
    #[target_feature(enable = "sse2")]
    fn extend(w: &mut [u64; 80]) {
        let mut i = 16;
        while i < 80 {
            // SAFETY: `i` is even and in `16..80`, so each load of two `u64`s
            // starts at an index in `0..78` and the store lands in `16..78`.
            unsafe {
                let w_im2 = _mm_loadu_si128(w.as_ptr().add(i - 2).cast());
                let w_im15 = _mm_loadu_si128(w.as_ptr().add(i - 15).cast());
                let w_im7 = _mm_loadu_si128(w.as_ptr().add(i - 7).cast());
                let w_im16 = _mm_loadu_si128(w.as_ptr().add(i - 16).cast());
                let sum = _mm_add_epi64(
                    _mm_add_epi64(sigma1(w_im2), w_im7),
                    _mm_add_epi64(sigma0(w_im15), w_im16),
                );
                _mm_storeu_si128(w.as_mut_ptr().add(i).cast(), sum);
            }
            i += 2;
        }
    }

    #[target_feature(enable = "sse2")]
    fn compress_state(state: &mut [u64; 8], w: &[u64; 80]) {
        let mut a = state[0];
        let mut b = state[1];
        let mut c = state[2];
        let mut d = state[3];
        let mut e = state[4];
        let mut f = state[5];
        let mut g = state[6];
        let mut h = state[7];

        for i in 0..80 {
            let t1 = h
                .wrapping_add(e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41))
                .wrapping_add((e & f) ^ (!e & g))
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let t2 = (a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39))
                .wrapping_add((a & b) ^ (a & c) ^ (b & c));
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }

        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
        state[5] = state[5].wrapping_add(f);
        state[6] = state[6].wrapping_add(g);
        state[7] = state[7].wrapping_add(h);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::Update;
    use crate::hash::sha512::block::block_portable;
    use crate::hash::sha512::{
        new384, new512, new512_224, new512_256, sum384, sum512, sum512_224, sum512_256,
    };
    use crate::hash::Hash;
    use alloc::vec::Vec;
    use sha2::Digest;

    fn require_supported() -> bool {
        #[cfg(all(target_arch = "aarch64", target_os = "macos"))]
        {
            assert!(supported(), "Apple Silicon must support ARMv8.2 SHA-512");
            true
        }
        #[cfg(not(all(target_arch = "aarch64", target_os = "macos")))]
        {
            supported()
        }
    }

    #[cfg(all(target_arch = "aarch64", target_os = "macos"))]
    #[test]
    fn apple_silicon_supports_sha512_intrinsics() {
        assert!(supported(), "Apple Silicon must support ARMv8.2 SHA-512");
    }

    #[test]
    fn intrinsics_block_matches_portable() {
        if !require_supported() {
            return;
        }
        let backing: Vec<u8> = (0..17 * 128 + 129)
            .map(|i| (i as u8).wrapping_mul(31).wrapping_add(17))
            .collect();
        for len in [0usize, 1, 127, 128, 129, 255, 256, 383, 7 * 128, 17 * 128] {
            for offset in [0usize, 1] {
                let data = &backing[offset..offset + len];

                let mut sw512 = new512().0;
                block_portable(&mut sw512, data).unwrap();
                let mut hw512 = new512().0.h;
                block(&mut hw512, data);
                assert_eq!(hw512, sw512.h, "SHA-512 len={len} off={offset}");

                let mut sw384 = new384().0;
                block_portable(&mut sw384, data).unwrap();
                let mut hw384 = new384().0.h;
                block(&mut hw384, data);
                assert_eq!(hw384, sw384.h, "SHA-384 len={len} off={offset}");

                let mut sw224 = new512_224().0;
                block_portable(&mut sw224, data).unwrap();
                let mut hw224 = new512_224().0.h;
                block(&mut hw224, data);
                assert_eq!(hw224, sw224.h, "SHA-512/224 len={len} off={offset}");

                let mut sw256 = new512_256().0;
                block_portable(&mut sw256, data).unwrap();
                let mut hw256 = new512_256().0.h;
                block(&mut hw256, data);
                assert_eq!(hw256, sw256.h, "SHA-512/256 len={len} off={offset}");
            }
        }
    }

    #[test]
    fn intrinsics_sha512_family_boundary_lengths() {
        if !require_supported() {
            return;
        }
        let lengths = [0usize, 1, 111, 112, 127, 128, 129, 256, 4096];
        for &len in &lengths {
            let msg: Vec<u8> = (0..len)
                .map(|i| (i as u8).wrapping_mul(97).wrapping_add(3))
                .collect();

            let got512 = sum512(&msg);
            let ref512 = sha2::Sha512::digest(&msg);
            assert_eq!(&got512[..], &ref512[..], "SHA-512 len={len}");
            let mut h512 = new512();
            for chunk in msg.chunks(37) {
                h512.update(chunk);
            }
            assert_eq!(h512.sum(), got512, "SHA-512 streaming len={len}");

            let got384 = sum384(&msg);
            let ref384 = sha2::Sha384::digest(&msg);
            assert_eq!(&got384[..], &ref384[..], "SHA-384 len={len}");
            let mut h384 = new384();
            for chunk in msg.chunks(41) {
                h384.update(chunk);
            }
            assert_eq!(h384.sum(), got384, "SHA-384 streaming len={len}");

            let got224 = sum512_224(&msg);
            let ref224 = sha2::Sha512_224::digest(&msg);
            assert_eq!(&got224[..], &ref224[..], "SHA-512/224 len={len}");
            let mut h224 = new512_224();
            for chunk in msg.chunks(29) {
                h224.update(chunk);
            }
            assert_eq!(h224.sum(), got224, "SHA-512/224 streaming len={len}");

            let got256 = sum512_256(&msg);
            let ref256 = sha2::Sha512_256::digest(&msg);
            assert_eq!(&got256[..], &ref256[..], "SHA-512/256 len={len}");
            let mut h256 = new512_256();
            for chunk in msg.chunks(53) {
                h256.update(chunk);
            }
            assert_eq!(h256.sum(), got256, "SHA-512/256 streaming len={len}");
        }
    }
}
