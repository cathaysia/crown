//! Cross-OS `core::arch` hardware-accelerated SHA-512 compression
//! (ARMv8.2 SHA-512 on `aarch64`).

use super::K;

/// Returns `true` when ARMv8.2 SHA-512 instructions are available on this CPU.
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

/// Compresses all complete 128-byte blocks in `blocks` into `state`.
///
/// # Panics
/// Panics if [`supported()`] is `false`.
pub(super) fn block(state: &mut [u64; 8], blocks: &[u8]) {
    assert!(supported(), "crypto/sha512: hardware SHA-512 not supported");
    if blocks.len() < 128 {
        return;
    }
    // SAFETY: `supported()` verified ARMv8.2 SHA-512 (`sha3`) and little-endian layout.
    unsafe {
        aarch64_sha512::compress(state, blocks);
    }
}

mod aarch64_sha512 {
    use core::arch::aarch64::{
        uint64x2_t, vaddq_u64, vextq_u64, vld1q_u64, vld1q_u8, vreinterpretq_u64_u8, vrev64q_u8,
        vsha512h2q_u64, vsha512hq_u64, vsha512su0q_u64, vsha512su1q_u64, vst1q_u64,
    };

    use super::K;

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
