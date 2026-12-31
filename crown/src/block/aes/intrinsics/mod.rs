//! Cross-OS `core::arch` hardware-accelerated AES-128/192/256 backend.
//!
//! Used on `aarch64` targets without ELF OpenSSL assembly (macOS Apple Silicon,
//! Windows ARM64, iOS, FreeBSD) and `x86_64` targets without ELF/SysV assembly
//! (Windows x64, macOS x64) when the `asm` feature is enabled.

#[cfg(target_arch = "aarch64")]
mod aarch64;
#[cfg(target_arch = "x86_64")]
mod x86_64;

use zeroize::Zeroize;

/// Expanded AES round keys for `core::arch` intrinsics.
///
/// Stores both the forward encryption round keys and the Equivalent Inverse
/// Cipher decryption round keys (FIPS 197 §5.3.5). `rounds == 0` marks an
/// uninitialized schedule (CPU lacks AES instructions, so the software
/// schedule in `BlockExpanded` is used instead).
#[derive(Clone, Default)]
#[repr(align(16))]
pub(crate) struct AesIntrinsicsKey {
    pub(crate) enc: [[u8; 16]; 15],
    pub(crate) dec: [[u8; 16]; 15],
    pub(crate) rounds: u8,
}

impl AesIntrinsicsKey {
    #[inline]
    pub(crate) fn is_active(&self) -> bool {
        self.rounds != 0
    }

    #[cfg(test)]
    pub(crate) fn is_zeroized(&self) -> bool {
        self.rounds == 0 && self.enc == [[0u8; 16]; 15] && self.dec == [[0u8; 16]; 15]
    }
}

impl Zeroize for AesIntrinsicsKey {
    fn zeroize(&mut self) {
        for rk in &mut self.enc {
            rk.zeroize();
        }
        for rk in &mut self.dec {
            rk.zeroize();
        }
        self.rounds.zeroize();
    }
}

impl Drop for AesIntrinsicsKey {
    fn drop(&mut self) {
        self.zeroize();
    }
}

/// Returns `true` when hardware AES instructions are available on this CPU.
#[inline]
pub(crate) fn supported() -> bool {
    #[cfg(target_arch = "aarch64")]
    {
        aarch64::supported()
    }
    #[cfg(target_arch = "x86_64")]
    {
        x86_64::supported()
    }
}

/// Expands a 16-, 24-, or 32-byte AES key into encryption and decryption round
/// keys using hardware AES instructions.
///
/// # Panics
/// Panics if `key.len()` is not 16, 24, or 32, or if hardware AES is not
/// supported on the current CPU.
pub(crate) fn expand_key(key: &[u8]) -> AesIntrinsicsKey {
    assert!(
        matches!(key.len(), 16 | 24 | 32),
        "crypto/aes: invalid key size"
    );
    assert!(supported(), "crypto/aes: hardware AES not supported");
    #[cfg(target_arch = "aarch64")]
    // SAFETY: `supported()` verified ARMv8 AES availability and little-endian layout.
    unsafe {
        aarch64::expand_key(key)
    }
    #[cfg(target_arch = "x86_64")]
    // SAFETY: `supported()` verified AES-NI and SSE2 availability.
    unsafe {
        x86_64::expand_key(key)
    }
}

/// Encrypts the first 16 bytes of `inout` in place without touching trailing
/// bytes.
pub(crate) fn encrypt_block(key: &AesIntrinsicsKey, inout: &mut [u8]) {
    assert!(inout.len() >= 16, "crypto/aes: inout not full block");
    assert!(
        matches!(key.rounds, 10 | 12 | 14),
        "crypto/aes: invalid rounds"
    );
    #[cfg(target_arch = "aarch64")]
    // SAFETY: `key` is only constructed when `supported()` returned true.
    unsafe {
        aarch64::encrypt_block(key, inout);
    }
    #[cfg(target_arch = "x86_64")]
    // SAFETY: `key` is only constructed when `supported()` returned true.
    unsafe {
        x86_64::encrypt_block(key, inout);
    }
}

/// Decrypts the first 16 bytes of `inout` in place without touching trailing
/// bytes.
pub(crate) fn decrypt_block(key: &AesIntrinsicsKey, inout: &mut [u8]) {
    assert!(inout.len() >= 16, "crypto/aes: output not full block");
    assert!(
        matches!(key.rounds, 10 | 12 | 14),
        "crypto/aes: invalid rounds"
    );
    #[cfg(target_arch = "aarch64")]
    // SAFETY: `key` is only constructed when `supported()` returned true.
    unsafe {
        aarch64::decrypt_block(key, inout);
    }
    #[cfg(target_arch = "x86_64")]
    // SAFETY: `key` is only constructed when `supported()` returned true.
    unsafe {
        x86_64::decrypt_block(key, inout);
    }
}

/// Encrypts or decrypts whole 16-byte blocks in ECB mode in place using
/// 4-block pipelining.
pub(crate) fn ecb_crypt(key: &AesIntrinsicsKey, inout: &mut [u8], enc: bool) {
    assert!(
        inout.len().is_multiple_of(16),
        "crypto/aes: ecb inout not full blocks"
    );
    assert!(
        matches!(key.rounds, 10 | 12 | 14),
        "crypto/aes: invalid rounds"
    );
    if inout.is_empty() {
        return;
    }
    #[cfg(target_arch = "aarch64")]
    // SAFETY: `key` is only constructed when `supported()` returned true.
    unsafe {
        aarch64::ecb_crypt(key, inout, enc);
    }
    #[cfg(target_arch = "x86_64")]
    // SAFETY: `key` is only constructed when `supported()` returned true.
    unsafe {
        x86_64::ecb_crypt(key, inout, enc);
    }
}

/// Encrypts or decrypts whole 16-byte blocks in CBC mode in place, updating
/// `iv` to the last ciphertext block. Decryption uses 4-block pipelining.
pub(crate) fn cbc_crypt(key: &AesIntrinsicsKey, inout: &mut [u8], iv: &mut [u8; 16], enc: bool) {
    assert!(
        matches!(key.rounds, 10 | 12 | 14),
        "crypto/aes: invalid rounds"
    );
    let full_len = (inout.len() / 16) * 16;
    if full_len == 0 {
        return;
    }
    let full = &mut inout[..full_len];
    #[cfg(target_arch = "aarch64")]
    // SAFETY: `key` is only constructed when `supported()` returned true.
    unsafe {
        aarch64::cbc_crypt(key, full, iv, enc);
    }
    #[cfg(target_arch = "x86_64")]
    // SAFETY: `key` is only constructed when `supported()` returned true.
    unsafe {
        x86_64::cbc_crypt(key, full, iv, enc);
    }
}

/// XORs `inout` with AES-CTR keystream starting from 128-bit big-endian
/// counter `(ivhi, ivlo)`, using 4-block pipelining and zero heap allocation.
pub(crate) fn ctr_xor_blocks(key: &AesIntrinsicsKey, inout: &mut [u8], ivlo: u64, ivhi: u64) {
    assert!(
        matches!(key.rounds, 10 | 12 | 14),
        "crypto/aes: invalid rounds"
    );
    if inout.is_empty() {
        return;
    }
    #[cfg(target_arch = "aarch64")]
    // SAFETY: `key` is only constructed when `supported()` returned true.
    unsafe {
        aarch64::ctr_xor_blocks(key, inout, ivlo, ivhi);
    }
    #[cfg(target_arch = "x86_64")]
    // SAFETY: `key` is only constructed when `supported()` returned true.
    unsafe {
        x86_64::ctr_xor_blocks(key, inout, ivlo, ivhi);
    }
}

/// XORs full 16-byte blocks of `inout` with AES-GCM CTR-32 keystream.
///
/// Only the last four bytes of `counter` increment, as a big-endian `u32`.
/// `inout.len()` must be a multiple of 16. Round keys stay in vector registers
/// across 8- and 4-block chunks.
pub(crate) fn gcm_ctr32_xor(key: &AesIntrinsicsKey, inout: &mut [u8], counter: &mut [u8; 16]) {
    assert!(
        matches!(key.rounds, 10 | 12 | 14),
        "crypto/aes: invalid rounds"
    );
    assert!(
        inout.len().is_multiple_of(16),
        "crypto/aes: gcm ctr32 inout not full blocks"
    );
    if inout.is_empty() {
        return;
    }
    #[cfg(target_arch = "aarch64")]
    // SAFETY: `key` is only constructed when `supported()` returned true.
    unsafe {
        aarch64::gcm_ctr32_xor(key, inout, counter);
    }
    #[cfg(target_arch = "x86_64")]
    // SAFETY: `key` is only constructed when `supported()` returned true.
    unsafe {
        x86_64::gcm_ctr32_xor(key, inout, counter);
    }
}

#[inline(always)]
pub(super) fn add128(lo: u64, hi: u64, x: u64) -> (u64, u64) {
    let (new_lo, carry) = lo.overflowing_add(x);
    let new_hi = hi.wrapping_add(u64::from(carry));
    (new_lo, new_hi)
}

#[inline(always)]
pub(super) fn counter_block(ivlo: u64, ivhi: u64) -> [u8; 16] {
    let mut blk = [0u8; 16];
    blk[..8].copy_from_slice(&ivhi.to_be_bytes());
    blk[8..].copy_from_slice(&ivlo.to_be_bytes());
    blk
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block::aes::{generic, Aes, BlockExpanded};
    use crate::block::BlockCipher;
    use alloc::vec;
    use alloc::vec::Vec;

    const FIPS197_VECTORS: &[(&[u8], [u8; 16], [u8; 16])] = &[
        // Appendix B
        (
            &[
                0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf,
                0x4f, 0x3c,
            ],
            [
                0x32, 0x43, 0xf6, 0xa8, 0x88, 0x5a, 0x30, 0x8d, 0x31, 0x31, 0x98, 0xa2, 0xe0, 0x37,
                0x07, 0x34,
            ],
            [
                0x39, 0x25, 0x84, 0x1d, 0x02, 0xdc, 0x09, 0xfb, 0xdc, 0x11, 0x85, 0x97, 0x19, 0x6a,
                0x0b, 0x32,
            ],
        ),
        // Appendix C.1 AES-128
        (
            &[
                0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
                0x0e, 0x0f,
            ],
            [
                0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
                0xee, 0xff,
            ],
            [
                0x69, 0xc4, 0xe0, 0xd8, 0x6a, 0x7b, 0x04, 0x30, 0xd8, 0xcd, 0xb7, 0x80, 0x70, 0xb4,
                0xc5, 0x5a,
            ],
        ),
        // Appendix C.2 AES-192
        (
            &[
                0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
                0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
            ],
            [
                0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
                0xee, 0xff,
            ],
            [
                0xdd, 0xa9, 0x7c, 0xa4, 0x86, 0x4c, 0xdf, 0xe0, 0x6e, 0xaf, 0x70, 0xa0, 0xec, 0x0d,
                0x71, 0x91,
            ],
        ),
        // Appendix C.3 AES-256
        (
            &[
                0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
                0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b,
                0x1c, 0x1d, 0x1e, 0x1f,
            ],
            [
                0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
                0xee, 0xff,
            ],
            [
                0x8e, 0xa2, 0xb7, 0xca, 0x51, 0x67, 0x45, 0xbf, 0xea, 0xfc, 0x49, 0x90, 0x4b, 0x49,
                0x60, 0x89,
            ],
        ),
    ];

    fn next_bytes(state: &mut u64, dst: &mut [u8]) {
        for b in dst.iter_mut() {
            *state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            *b = (*state >> 32) as u8;
        }
    }

    fn require_supported() -> bool {
        #[cfg(all(target_arch = "aarch64", target_os = "macos"))]
        {
            assert!(supported(), "Apple Silicon must support ARMv8 AES");
            true
        }
        #[cfg(not(all(target_arch = "aarch64", target_os = "macos")))]
        {
            supported()
        }
    }

    #[cfg(all(target_arch = "aarch64", target_os = "macos"))]
    #[test]
    fn apple_silicon_supports_aes_intrinsics() {
        assert!(supported(), "Apple Silicon must support ARMv8 AES");
    }

    #[test]
    fn intrinsics_fips197_kat_and_trailing_bytes() {
        if !require_supported() {
            return;
        }
        for &(key, pt, ct) in FIPS197_VECTORS {
            let hw = expand_key(key);
            let sentinel = [0xde, 0xad, 0xbe, 0xef, 0x11, 0x22, 0x33, 0x44];
            let mut buf = [0u8; 24];
            buf[..16].copy_from_slice(&pt);
            buf[16..].copy_from_slice(&sentinel);

            encrypt_block(&hw, &mut buf);
            assert_eq!(&buf[..16], &ct, "FIPS-197 encrypt key_len={}", key.len());
            assert_eq!(&buf[16..], &sentinel, "encrypt corrupted trailing bytes");

            decrypt_block(&hw, &mut buf);
            assert_eq!(&buf[..16], &pt, "FIPS-197 decrypt key_len={}", key.len());
            assert_eq!(&buf[16..], &sentinel, "decrypt corrupted trailing bytes");
        }
    }

    #[test]
    fn intrinsics_single_block_matches_generic() {
        if !require_supported() {
            return;
        }
        let mut seed = 0xae51_2345_6789_abcd_u64;
        for key_len in [16usize, 24, 32] {
            for _ in 0..32 {
                let mut key = vec![0u8; key_len];
                next_bytes(&mut seed, &mut key);
                let hw = expand_key(&key);
                let mut sw = BlockExpanded::default();
                sw.expand(&key);

                let mut pt = [0u8; 16];
                next_bytes(&mut seed, &mut pt);

                let mut hw_ct = pt;
                let mut sw_ct = pt;
                encrypt_block(&hw, &mut hw_ct);
                generic::encrypt_block_generic(&sw, &mut sw_ct);
                assert_eq!(hw_ct, sw_ct, "encrypt mismatch key_len={key_len}");

                let mut hw_pt = hw_ct;
                let mut sw_pt = sw_ct;
                decrypt_block(&hw, &mut hw_pt);
                generic::decrypt_block_generic(&sw, &mut sw_pt);
                assert_eq!(hw_pt, sw_pt, "decrypt mismatch key_len={key_len}");
                assert_eq!(hw_pt, pt, "roundtrip mismatch key_len={key_len}");
            }
        }
    }

    #[test]
    fn intrinsics_ecb_cbc_ctr_match_generic() {
        if !require_supported() {
            return;
        }
        let mut seed = 0x55aa_0102_0304_0506_u64;
        for key_len in [16usize, 24, 32] {
            let mut key = vec![0u8; key_len];
            next_bytes(&mut seed, &mut key);
            let hw = expand_key(&key);
            let mut sw = BlockExpanded::default();
            sw.expand(&key);

            for blocks in [0usize, 1, 2, 3, 4, 5, 7, 8, 17] {
                let mut data = vec![0u8; blocks * 16];
                next_bytes(&mut seed, &mut data);
                let mut iv = [0u8; 16];
                next_bytes(&mut seed, &mut iv);

                // ECB encrypt + decrypt
                let mut sw_ecb = data.clone();
                for chunk in sw_ecb.as_chunks_mut::<16>().0 {
                    generic::encrypt_block_generic(&sw, chunk);
                }
                let mut hw_ecb = data.clone();
                ecb_crypt(&hw, &mut hw_ecb, true);
                assert_eq!(hw_ecb, sw_ecb, "ecb enc key_len={key_len} blocks={blocks}");

                let mut hw_ecb_dec = hw_ecb.clone();
                ecb_crypt(&hw, &mut hw_ecb_dec, false);
                assert_eq!(
                    hw_ecb_dec, data,
                    "ecb dec key_len={key_len} blocks={blocks}"
                );

                // CBC encrypt + decrypt (including IV update)
                let mut sw_cbc = data.clone();
                let mut sw_iv = iv;
                for chunk in sw_cbc.as_chunks_mut::<16>().0 {
                    for j in 0..16 {
                        chunk[j] ^= sw_iv[j];
                    }
                    generic::encrypt_block_generic(&sw, chunk);
                    sw_iv.copy_from_slice(chunk);
                }
                let mut hw_cbc = data.clone();
                let mut hw_iv = iv;
                cbc_crypt(&hw, &mut hw_cbc, &mut hw_iv, true);
                assert_eq!(hw_cbc, sw_cbc, "cbc enc key_len={key_len} blocks={blocks}");
                assert_eq!(hw_iv, sw_iv, "cbc enc iv key_len={key_len} blocks={blocks}");

                let mut hw_cbc_dec = hw_cbc.clone();
                let mut hw_dec_iv = iv;
                cbc_crypt(&hw, &mut hw_cbc_dec, &mut hw_dec_iv, false);
                assert_eq!(
                    hw_cbc_dec, data,
                    "cbc dec key_len={key_len} blocks={blocks}"
                );
                assert_eq!(
                    hw_dec_iv, sw_iv,
                    "cbc dec iv key_len={key_len} blocks={blocks}"
                );
            }

            // CTR including partial tails and 32-bit / 64-bit counter wraparound
            let counter_starts = [
                (0u64, 0u64),
                (u32::MAX as u64 - 1, 0x0123_4567_89ab_cdef),
                (u64::MAX - 2, 0xffff_ffff_ffff_fffe),
            ];
            for &(ivlo, ivhi) in &counter_starts {
                for len in [0usize, 1, 15, 16, 17, 32, 63, 64, 65, 100, 128, 275] {
                    let mut data = vec![0u8; len];
                    next_bytes(&mut seed, &mut data);

                    let mut sw_ctr = data.clone();
                    let (mut clo, mut chi) = (ivlo, ivhi);
                    for chunk in sw_ctr.chunks_mut(16) {
                        let mut mask = counter_block(clo, chi);
                        generic::encrypt_block_generic(&sw, &mut mask);
                        for (b, m) in chunk.iter_mut().zip(mask.iter()) {
                            *b ^= *m;
                        }
                        (clo, chi) = add128(clo, chi, 1);
                    }

                    let mut hw_ctr = data.clone();
                    ctr_xor_blocks(&hw, &mut hw_ctr, ivlo, ivhi);
                    assert_eq!(
                        hw_ctr, sw_ctr,
                        "ctr mismatch key_len={key_len} len={len} ivlo={ivlo:#x}"
                    );
                }
            }
        }
    }

    #[test]
    fn aes_high_level_modes_match_generic() {
        if !require_supported() {
            return;
        }
        for key_len in [16usize, 24, 32] {
            let key: Vec<u8> = (0..key_len).map(|i| (i as u8).wrapping_mul(13)).collect();
            let aes = Aes::new(&key).unwrap();
            assert!(aes.hw_key.is_active());

            let mut sw = BlockExpanded::default();
            sw.expand(&key);

            let pt = [0x42u8; 16];
            let mut hw_ct = pt;
            aes.encrypt_block(&mut hw_ct).unwrap();
            let mut sw_ct = pt;
            generic::encrypt_block_generic(&sw, &mut sw_ct);
            assert_eq!(hw_ct, sw_ct);

            let mut hw_pt = hw_ct;
            aes.decrypt_block(&mut hw_pt).unwrap();
            assert_eq!(hw_pt, pt);
        }

        // End-to-end CBC, CTR, and AES-GCM mode checks exercising the live
        // intrinsics path (AES + PMULL/PCLMULQDQ GHASH) against software/reference.
        {
            use crate::aead::Aead;
            use crate::block::aes::cbc::{AesCbcDecryptor, AesCbcEncryptor};
            use crate::block::aes::ctr::Ctr;
            use crate::block::aes::gcm::Gcm;
            use crate::modes::{BlockDecryptor, BlockEncryptor};
            use crate::stream::StreamCipher;

            let mut seed = 0x1122_3344_5566_7788_u64;
            for key_len in [16usize, 24, 32] {
                let mut key = vec![0u8; key_len];
                next_bytes(&mut seed, &mut key);
                let mut iv = [0u8; 16];
                next_bytes(&mut seed, &mut iv);

                let mut sw = BlockExpanded::default();
                sw.expand(&key);

                // CBC multi-call streaming encrypt + decrypt across 1..=9 blocks
                let mut plain = vec![0u8; 9 * 16];
                next_bytes(&mut seed, &mut plain);
                let mut ct = plain.clone();
                let mut enc = AesCbcEncryptor::from_cipher(Aes::new(&key).unwrap(), &iv).unwrap();
                enc.encrypt(&mut ct[..16]).unwrap();
                enc.encrypt(&mut ct[16..5 * 16]).unwrap();
                enc.encrypt(&mut ct[5 * 16..]).unwrap();

                // Verify against software CBC reference
                let mut sw_ct = plain.clone();
                let mut prev = iv;
                for blk in sw_ct.as_chunks_mut::<16>().0 {
                    for j in 0..16 {
                        blk[j] ^= prev[j];
                    }
                    generic::encrypt_block_generic(&sw, blk);
                    prev.copy_from_slice(blk);
                }
                assert_eq!(ct, sw_ct, "CBC encrypt key_len={key_len}");

                let mut dec = AesCbcDecryptor::from_cipher(Aes::new(&key).unwrap(), &iv).unwrap();
                let mut recovered = ct.clone();
                dec.decrypt(&mut recovered[..5 * 16]).unwrap();
                dec.decrypt(&mut recovered[5 * 16..]).unwrap();
                assert_eq!(recovered, plain, "CBC decrypt key_len={key_len}");

                // ECB bulk_crypt dispatch vs software reference
                let mut ecb_plain = vec![0u8; 9 * 16];
                next_bytes(&mut seed, &mut ecb_plain);
                let mut sw_ecb = ecb_plain.clone();
                for blk in sw_ecb.as_chunks_mut::<16>().0 {
                    generic::encrypt_block_generic(&sw, blk);
                }
                let aes_ecb = Aes::new(&key).unwrap();
                let mut hw_ecb = ecb_plain.clone();
                assert!(aes_ecb.bulk_crypt(&mut hw_ecb, true));
                assert_eq!(hw_ecb, sw_ecb, "ECB bulk_crypt enc key_len={key_len}");
                assert!(aes_ecb.bulk_crypt(&mut hw_ecb, false));
                assert_eq!(hw_ecb, ecb_plain, "ECB bulk_crypt dec key_len={key_len}");

                // CTR streaming with unaligned chunk splits cross-checked against software CTR
                let mut ctr_msg = vec![0u8; 203];
                next_bytes(&mut seed, &mut ctr_msg);
                let mut sw_ctr = ctr_msg.clone();
                let mut chi = u64::from_be_bytes(iv[..8].try_into().unwrap());
                let mut clo = u64::from_be_bytes(iv[8..].try_into().unwrap());
                for chunk in sw_ctr.chunks_mut(16) {
                    let mut mask = counter_block(clo, chi);
                    generic::encrypt_block_generic(&sw, &mut mask);
                    for (b, m) in chunk.iter_mut().zip(mask.iter()) {
                        *b ^= *m;
                    }
                    (clo, chi) = add128(clo, chi, 1);
                }

                let mut ctr_ct = ctr_msg.clone();
                let mut ctr_enc = Ctr::new(Aes::new(&key).unwrap(), &iv).unwrap();
                ctr_enc.apply_keystream(&mut ctr_ct[..7]).unwrap();
                ctr_enc.apply_keystream(&mut ctr_ct[7..140]).unwrap();
                ctr_enc.apply_keystream(&mut ctr_ct[140..]).unwrap();
                assert_eq!(
                    ctr_ct, sw_ctr,
                    "CTR streaming vs software key_len={key_len}"
                );

                let mut ctr_oneshot = ctr_msg.clone();
                let mut ctr_dec = Ctr::new(Aes::new(&key).unwrap(), &iv).unwrap();
                ctr_dec.apply_keystream(&mut ctr_oneshot).unwrap();
                assert_eq!(
                    ctr_oneshot, sw_ctr,
                    "CTR oneshot vs software key_len={key_len}"
                );

                ctr_dec = Ctr::new(Aes::new(&key).unwrap(), &iv).unwrap();
                ctr_dec.apply_keystream(&mut ctr_ct).unwrap();
                assert_eq!(ctr_ct, ctr_msg, "CTR roundtrip key_len={key_len}");

                // AES-GCM seal + open across multiple payload sizes (cross-checked for all 3 key sizes)
                let gcm = Gcm::<12, 16>::new(Aes::new(&key).unwrap()).unwrap();
                let mut nonce = [0u8; 12];
                next_bytes(&mut seed, &mut nonce);
                let aad = b"associated-data-for-intrinsics-check";
                for len in [0usize, 1, 15, 16, 17, 64, 257, 1024] {
                    let mut msg = vec![0u8; len];
                    next_bytes(&mut seed, &mut msg);
                    let mut buf = msg.clone();
                    let tag = gcm
                        .seal_in_place_separate_tag(&mut buf, &nonce, aad)
                        .unwrap();

                    if key_len == 16 {
                        use aes_gcm::{AeadInPlace, KeyInit};
                        let rc = aes_gcm::Aes128Gcm::new_from_slice(&key).unwrap();
                        let mut rc_buf = msg.clone();
                        let rc_tag = rc
                            .encrypt_in_place_detached((&nonce).into(), aad, &mut rc_buf)
                            .unwrap();
                        assert_eq!(buf, rc_buf, "GCM-128 ct len={len}");
                        assert_eq!(&tag[..], &rc_tag[..], "GCM-128 tag len={len}");
                    } else if key_len == 24 {
                        let mut h = [0u8; 16];
                        generic::encrypt_block_generic(&sw, &mut h);
                        let mut j0 = [0u8; 16];
                        j0[..12].copy_from_slice(&nonce);
                        j0[15] = 1;
                        let mut tag_mask = j0;
                        generic::encrypt_block_generic(&sw, &mut tag_mask);

                        let mut sw_ct = msg.clone();
                        let mut ctr32 = 2u32;
                        for chunk in sw_ct.chunks_mut(16) {
                            let mut blk = j0;
                            blk[12..].copy_from_slice(&ctr32.to_be_bytes());
                            ctr32 = ctr32.wrapping_add(1);
                            generic::encrypt_block_generic(&sw, &mut blk);
                            for (b, m) in chunk.iter_mut().zip(blk.iter()) {
                                *b ^= *m;
                            }
                        }
                        let mut len_blk = [0u8; 16];
                        len_blk[..8].copy_from_slice(&((aad.len() as u64) * 8).to_be_bytes());
                        len_blk[8..].copy_from_slice(&((sw_ct.len() as u64) * 8).to_be_bytes());
                        let mut sw_tag = [0u8; 16];
                        crate::block::aes::ghash::generic_ghash(
                            &mut sw_tag,
                            &h,
                            &[aad, &sw_ct, &len_blk],
                        );
                        for i in 0..16 {
                            sw_tag[i] ^= tag_mask[i];
                        }
                        assert_eq!(buf, sw_ct, "GCM-192 ct len={len}");
                        assert_eq!(tag, sw_tag, "GCM-192 tag len={len}");
                    } else if key_len == 32 {
                        use aes_gcm::{AeadInPlace, KeyInit};
                        let rc = aes_gcm::Aes256Gcm::new_from_slice(&key).unwrap();
                        let mut rc_buf = msg.clone();
                        let rc_tag = rc
                            .encrypt_in_place_detached((&nonce).into(), aad, &mut rc_buf)
                            .unwrap();
                        assert_eq!(buf, rc_buf, "GCM-256 ct len={len}");
                        assert_eq!(&tag[..], &rc_tag[..], "GCM-256 tag len={len}");
                    }

                    // Tampered tag must be rejected and zeroize output buffer.
                    let mut bad_tag = tag;
                    bad_tag[0] ^= 0x01;
                    let mut tampered = buf.clone();
                    assert_eq!(
                        gcm.open_in_place_separate_tag(&mut tampered, &bad_tag, &nonce, aad),
                        Err(crate::error::CryptoError::AuthenticationFailed)
                    );
                    assert!(tampered.iter().all(|&b| b == 0));

                    gcm.open_in_place_separate_tag(&mut buf, &tag, &nonce, aad)
                        .unwrap();
                    assert_eq!(buf, msg, "GCM roundtrip key_len={key_len} len={len}");
                }
            }
        }
    }

    #[test]
    fn intrinsics_key_zeroize_clears_all_rounds() {
        if !require_supported() {
            return;
        }
        let mut hw = expand_key(&[0x5au8; 32]);
        assert!(hw.is_active());
        assert!(!hw.is_zeroized());
        hw.zeroize();
        assert!(!hw.is_active());
        assert!(hw.is_zeroized());
    }
}
