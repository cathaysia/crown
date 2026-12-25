//! Cross-OS `core::arch` hardware-accelerated SHA-256 compression (ARMv8 SHA2
//! on `aarch64`, SHA-NI on `x86_64`).

/// FIPS 180-4 SHA-256 round constants `K_0..K_63`.
const K32: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

/// Returns `true` when hardware SHA-256 instructions are available on this CPU.
#[inline]
pub(super) fn supported() -> bool {
    #[cfg(target_arch = "aarch64")]
    {
        #[cfg(feature = "std")]
        {
            cfg!(target_endian = "little") && std::arch::is_aarch64_feature_detected!("sha2")
        }
        #[cfg(not(feature = "std"))]
        {
            cfg!(all(target_endian = "little", target_feature = "sha2"))
        }
    }
    #[cfg(target_arch = "x86_64")]
    {
        #[cfg(feature = "std")]
        {
            std::arch::is_x86_feature_detected!("sha")
                && std::arch::is_x86_feature_detected!("sse4.1")
                && std::arch::is_x86_feature_detected!("ssse3")
                && std::arch::is_x86_feature_detected!("sse2")
        }
        #[cfg(not(feature = "std"))]
        {
            cfg!(all(
                target_feature = "sha",
                target_feature = "sse4.1",
                target_feature = "ssse3",
                target_feature = "sse2"
            ))
        }
    }
}

/// Compresses all complete 64-byte blocks in `blocks` into `state`.
///
/// # Panics
/// Panics if [`supported()`] is `false`.
pub(super) fn block(state: &mut [u32; 8], blocks: &[u8]) {
    assert!(supported(), "crypto/sha256: hardware SHA-256 not supported");
    if blocks.len() < 64 {
        return;
    }
    #[cfg(target_arch = "aarch64")]
    // SAFETY: `supported()` verified ARMv8 SHA2 and little-endian layout.
    unsafe {
        aarch64_sha2::compress(state, blocks);
    }
    #[cfg(target_arch = "x86_64")]
    // SAFETY: `supported()` verified SHA-NI, SSE4.1, SSSE3, and SSE2.
    unsafe {
        x86_64_shani::compress(state, blocks);
    }
}

#[cfg(target_arch = "aarch64")]
mod aarch64_sha2 {
    use core::arch::aarch64::{
        vaddq_u32, vld1q_u32, vld1q_u8, vreinterpretq_u32_u8, vrev32q_u8, vsha256h2q_u32,
        vsha256hq_u32, vsha256su0q_u32, vsha256su1q_u32, vst1q_u32,
    };

    use super::K32;

    #[target_feature(enable = "sha2")]
    pub(super) unsafe fn compress(state: &mut [u32; 8], blocks: &[u8]) {
        let mut abcd = vld1q_u32(state.as_ptr());
        let mut efgh = vld1q_u32(state.as_ptr().add(4));

        for chunk in blocks.as_chunks::<64>().0 {
            let abcd_save = abcd;
            let efgh_save = efgh;

            let p = chunk.as_ptr();
            let mut m0 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(p)));
            let mut m1 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(p.add(16))));
            let mut m2 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(p.add(32))));
            let mut m3 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(p.add(48))));

            macro_rules! rounds4 {
                ($m:expr, $k:expr) => {{
                    let wk = vaddq_u32($m, vld1q_u32(K32.as_ptr().add($k)));
                    let abcd_prev = abcd;
                    abcd = vsha256hq_u32(abcd, efgh, wk);
                    efgh = vsha256h2q_u32(efgh, abcd_prev, wk);
                }};
            }

            macro_rules! schedule_rounds4 {
                ($m0:expr, $m1:expr, $m2:expr, $m3:expr, $k:expr) => {{
                    $m0 = vsha256su1q_u32(vsha256su0q_u32($m0, $m1), $m2, $m3);
                    rounds4!($m0, $k);
                }};
            }

            rounds4!(m0, 0);
            rounds4!(m1, 4);
            rounds4!(m2, 8);
            rounds4!(m3, 12);

            schedule_rounds4!(m0, m1, m2, m3, 16);
            schedule_rounds4!(m1, m2, m3, m0, 20);
            schedule_rounds4!(m2, m3, m0, m1, 24);
            schedule_rounds4!(m3, m0, m1, m2, 28);
            schedule_rounds4!(m0, m1, m2, m3, 32);
            schedule_rounds4!(m1, m2, m3, m0, 36);
            schedule_rounds4!(m2, m3, m0, m1, 40);
            schedule_rounds4!(m3, m0, m1, m2, 44);
            schedule_rounds4!(m0, m1, m2, m3, 48);
            schedule_rounds4!(m1, m2, m3, m0, 52);
            schedule_rounds4!(m2, m3, m0, m1, 56);
            schedule_rounds4!(m3, m0, m1, m2, 60);

            abcd = vaddq_u32(abcd, abcd_save);
            efgh = vaddq_u32(efgh, efgh_save);
        }

        vst1q_u32(state.as_mut_ptr(), abcd);
        vst1q_u32(state.as_mut_ptr().add(4), efgh);
    }
}

#[cfg(target_arch = "x86_64")]
mod x86_64_shani {
    use core::arch::x86_64::{
        __m128i, _mm_add_epi32, _mm_alignr_epi8, _mm_loadu_si128, _mm_set_epi64x,
        _mm_sha256msg1_epu32, _mm_sha256msg2_epu32, _mm_sha256rnds2_epu32, _mm_shuffle_epi32,
        _mm_shuffle_epi8, _mm_storeu_si128, _mm_unpackhi_epi64, _mm_unpacklo_epi64,
    };

    use super::K32;

    #[target_feature(enable = "sha,sse4.1,ssse3,sse2")]
    pub(super) unsafe fn compress(state: &mut [u32; 8], blocks: &[u8]) {
        // Reverses bytes within each 32-bit word (big-endian -> little-endian).
        let shuf_mask = _mm_set_epi64x(
            0x0c0d_0e0f_0809_0a0b_u64 as i64,
            0x0405_0607_0001_0203_u64 as i64,
        );

        // Pack state [a, b, c, d] and [e, f, g, h] into SHA-NI lane order:
        // state0 = [f, e, b, a] (lane 0..3), state1 = [h, g, d, c] (lane 0..3).
        let abcd = _mm_loadu_si128(state.as_ptr().cast::<__m128i>());
        let efgh = _mm_loadu_si128(state.as_ptr().add(4).cast::<__m128i>());
        let mut state0 = _mm_shuffle_epi32::<0x1B>(_mm_unpacklo_epi64(abcd, efgh));
        let mut state1 = _mm_shuffle_epi32::<0x1B>(_mm_unpackhi_epi64(abcd, efgh));

        for chunk in blocks.as_chunks::<64>().0 {
            let abef_save = state0;
            let cdgh_save = state1;

            let p = chunk.as_ptr();
            let mut msg0 = _mm_shuffle_epi8(_mm_loadu_si128(p.cast::<__m128i>()), shuf_mask);
            let mut msg1 =
                _mm_shuffle_epi8(_mm_loadu_si128(p.add(16).cast::<__m128i>()), shuf_mask);
            let mut msg2 =
                _mm_shuffle_epi8(_mm_loadu_si128(p.add(32).cast::<__m128i>()), shuf_mask);
            let mut msg3 =
                _mm_shuffle_epi8(_mm_loadu_si128(p.add(48).cast::<__m128i>()), shuf_mask);

            macro_rules! rounds4 {
                ($m:expr, $k:expr) => {{
                    let kvec = _mm_loadu_si128(K32.as_ptr().add($k).cast::<__m128i>());
                    let wk = _mm_add_epi32($m, kvec);
                    state1 = _mm_sha256rnds2_epu32(state1, state0, wk);
                    let wk = _mm_shuffle_epi32::<0x0E>(wk);
                    state0 = _mm_sha256rnds2_epu32(state0, state1, wk);
                }};
            }

            macro_rules! schedule_rounds4 {
                ($m0:expr, $m1:expr, $m2:expr, $m3:expr, $k:expr) => {{
                    $m0 = _mm_sha256msg1_epu32($m0, $m1);
                    $m0 = _mm_add_epi32($m0, _mm_alignr_epi8::<4>($m3, $m2));
                    $m0 = _mm_sha256msg2_epu32($m0, $m3);
                    rounds4!($m0, $k);
                }};
            }

            rounds4!(msg0, 0);
            rounds4!(msg1, 4);
            rounds4!(msg2, 8);
            rounds4!(msg3, 12);

            schedule_rounds4!(msg0, msg1, msg2, msg3, 16);
            schedule_rounds4!(msg1, msg2, msg3, msg0, 20);
            schedule_rounds4!(msg2, msg3, msg0, msg1, 24);
            schedule_rounds4!(msg3, msg0, msg1, msg2, 28);
            schedule_rounds4!(msg0, msg1, msg2, msg3, 32);
            schedule_rounds4!(msg1, msg2, msg3, msg0, 36);
            schedule_rounds4!(msg2, msg3, msg0, msg1, 40);
            schedule_rounds4!(msg3, msg0, msg1, msg2, 44);
            schedule_rounds4!(msg0, msg1, msg2, msg3, 48);
            schedule_rounds4!(msg1, msg2, msg3, msg0, 52);
            schedule_rounds4!(msg2, msg3, msg0, msg1, 56);
            schedule_rounds4!(msg3, msg0, msg1, msg2, 60);

            state0 = _mm_add_epi32(state0, abef_save);
            state1 = _mm_add_epi32(state1, cdgh_save);
        }

        // Unpack [f, e, b, a] and [h, g, d, c] back to [a, b, c, d] and [e, f, g, h].
        let t0 = _mm_shuffle_epi32::<0x1B>(state0);
        let t1 = _mm_shuffle_epi32::<0x1B>(state1);
        _mm_storeu_si128(
            state.as_mut_ptr().cast::<__m128i>(),
            _mm_unpacklo_epi64(t0, t1),
        );
        _mm_storeu_si128(
            state.as_mut_ptr().add(4).cast::<__m128i>(),
            _mm_unpackhi_epi64(t0, t1),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::CoreWrite;
    use crate::hash::sha256::{generic, new224, new256, sum224, sum256};
    use crate::hash::Hash;
    use alloc::vec::Vec;
    use sha2::Digest;

    fn require_supported() -> bool {
        #[cfg(all(target_arch = "aarch64", target_os = "macos"))]
        {
            assert!(supported(), "Apple Silicon must support ARMv8 SHA2");
            true
        }
        #[cfg(not(all(target_arch = "aarch64", target_os = "macos")))]
        {
            supported()
        }
    }

    #[cfg(all(target_arch = "aarch64", target_os = "macos"))]
    #[test]
    fn apple_silicon_supports_sha2_intrinsics() {
        assert!(supported(), "Apple Silicon must support ARMv8 SHA2");
    }

    #[test]
    fn intrinsics_block_matches_generic() {
        if !require_supported() {
            return;
        }
        for num_blocks in [0usize, 1, 2, 3, 7, 16, 17] {
            let data: Vec<u8> = (0..num_blocks * 64)
                .map(|i| (i as u8).wrapping_mul(31).wrapping_add(17))
                .collect();

            let mut sw256 = new256();
            generic::block_generic(&mut sw256, &data);
            let mut hw_state = new256().h;
            block(&mut hw_state, &data);
            assert_eq!(hw_state, sw256.h, "SHA-256 block count={num_blocks}");

            let mut sw224 = new224();
            generic::block_generic(&mut sw224, &data);
            let mut hw224_state = new224().h;
            block(&mut hw224_state, &data);
            assert_eq!(hw224_state, sw224.h, "SHA-224 block count={num_blocks}");
        }
    }

    #[test]
    fn intrinsics_sha256_and_sha224_boundary_lengths() {
        if !require_supported() {
            return;
        }
        let lengths = [
            0usize, 1, 2, 55, 56, 57, 63, 64, 65, 119, 120, 127, 128, 129, 256, 1000, 4096,
        ];
        for &len in &lengths {
            let msg: Vec<u8> = (0..len)
                .map(|i| (i as u8).wrapping_mul(97).wrapping_add(3))
                .collect();

            // One-shot SHA-256 vs RustCrypto sha2
            let got256 = sum256(&msg);
            let ref256 = sha2::Sha256::digest(&msg);
            assert_eq!(&got256[..], &ref256[..], "SHA-256 len={len}");

            // Streaming SHA-256 in irregular chunks
            let mut h256 = new256();
            for chunk in msg.chunks(19) {
                h256.write_all(chunk).unwrap();
            }
            assert_eq!(h256.sum(), got256, "SHA-256 streaming len={len}");

            // One-shot SHA-224 vs RustCrypto sha2
            let got224 = sum224(&msg);
            let ref224 = sha2::Sha224::digest(&msg);
            assert_eq!(&got224[..], &ref224[..], "SHA-224 len={len}");

            // Streaming SHA-224 in irregular chunks
            let mut h224 = new224();
            for chunk in msg.chunks(23) {
                h224.write_all(chunk).unwrap();
            }
            assert_eq!(h224.sum(), got224, "SHA-224 streaming len={len}");
        }
    }
}
