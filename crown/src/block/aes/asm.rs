#![allow(dead_code, unused_imports)]
//! Constant-time vector-permute AES (vpaes-x86_64.pl, SSSE3) for x86_64.
//!
//! Its key schedule lives in a transformed tower-field domain produced by
//! `vpaes_set_encrypt_key`/`vpaes_set_decrypt_key`, serving as the constant-time
//! SIMD fallback on x86_64 CPUs that have SSSE3 without AES-NI.

#[cfg(crown_x86_64_asm)]
core::arch::global_asm!(
    include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/asm/block/aes/vpaes/x86_64.s"
    )),
    options(att_syntax)
);

use super::key::AesKey;
use crate::utils::cpuid::ia32cap;

extern "C" {
    fn vpaes_set_encrypt_key_ffi(user_key: *const u8, bits: i32, key: *mut AesKey) -> i32;
    fn vpaes_set_decrypt_key_ffi(user_key: *const u8, bits: i32, key: *mut AesKey) -> i32;
    fn vpaes_encrypt_ffi(inp: *const u8, out: *mut u8, key: *const AesKey);
    fn vpaes_decrypt_ffi(inp: *const u8, out: *mut u8, key: *const AesKey);
}

// Aliases to the C symbols (global_asm names).
#[cfg(crown_x86_64_asm)]
core::arch::global_asm!(".set vpaes_set_encrypt_key_ffi, vpaes_set_encrypt_key");
#[cfg(crown_x86_64_asm)]
core::arch::global_asm!(".set vpaes_set_decrypt_key_ffi, vpaes_set_decrypt_key");
#[cfg(crown_x86_64_asm)]
core::arch::global_asm!(".set vpaes_encrypt_ffi, vpaes_encrypt");
#[cfg(crown_x86_64_asm)]
core::arch::global_asm!(".set vpaes_decrypt_ffi, vpaes_decrypt");

/// VPAES requires SSSE3 (ECX bit 9 of CPUID leaf 1, i.e. ia32cap[1] bit 9).
pub fn vpaes_supported() -> bool {
    ia32cap(1) & (1 << 9) != 0
}

/// AES-NI requires ECX bit 25 of CPUID leaf 1.
pub fn aesni_supported() -> bool {
    ia32cap(1) & (1 << 25) != 0
}

/// Expand into the vpaes transformed-domain schedule.
pub fn vpaes_set_encrypt_key(user_key: &[u8]) -> AesKey {
    let mut key = AesKey::default();
    let rc = unsafe {
        vpaes_set_encrypt_key_ffi(user_key.as_ptr(), (user_key.len() * 8) as i32, &mut key)
    };
    debug_assert_eq!(rc, 0);
    key
}

pub fn vpaes_set_decrypt_key(user_key: &[u8]) -> AesKey {
    let mut key = AesKey::default();
    let rc = unsafe {
        vpaes_set_decrypt_key_ffi(user_key.as_ptr(), (user_key.len() * 8) as i32, &mut key)
    };
    debug_assert_eq!(rc, 0);
    key
}

pub fn vpaes_encrypt_block(inout: &mut [u8], key: &AesKey) {
    unsafe { vpaes_encrypt_ffi(inout.as_ptr(), inout.as_mut_ptr(), key) }
}

pub fn vpaes_decrypt_block(inout: &mut [u8], key: &AesKey) {
    unsafe { vpaes_decrypt_ffi(inout.as_ptr(), inout.as_mut_ptr(), key) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block::aes::{generic, BlockExpanded};

    #[test]
    fn vpaes_matches_generic() {
        if !vpaes_supported() {
            return;
        }
        for key_len in [16usize, 24, 32] {
            let mut key = [0u8; 32];
            for (i, b) in key[..key_len].iter_mut().enumerate() {
                *b = (i as u8).wrapping_mul(37).wrapping_add(0xa5);
            }
            let enc_key = vpaes_set_encrypt_key(&key[..key_len]);
            let dec_key = vpaes_set_decrypt_key(&key[..key_len]);

            let mut block = BlockExpanded::default();
            block.expand(&key[..key_len]);

            for n in 0..16u8 {
                let mut pt = [0u8; 16];
                for (i, b) in pt.iter_mut().enumerate() {
                    *b = n.wrapping_mul(17).wrapping_add(i as u8);
                }

                let mut soft = pt;
                generic::encrypt_block_generic(&block, &mut soft);
                let mut vp = pt;
                vpaes_encrypt_block(&mut vp, &enc_key);
                assert_eq!(soft, vp, "vpaes encrypt mismatch key_len={key_len}");

                let mut vp_dec = vp;
                vpaes_decrypt_block(&mut vp_dec, &dec_key);
                assert_eq!(pt, vp_dec, "vpaes decrypt mismatch key_len={key_len}");
            }
        }
    }
}
