#![allow(dead_code)]

use super::{generic, BlockExpanded};
use crate::simd::u32x4::u32x4;

#[inline]
fn has_aesni() -> bool {
    #[cfg(target_feature = "aes")]
    {
        true
    }
    #[cfg(all(not(target_feature = "aes"), feature = "std"))]
    {
        std::arch::is_x86_feature_detected!("aes")
    }
    #[cfg(all(not(target_feature = "aes"), not(feature = "std"), crown_x86_64_asm))]
    {
        crate::utils::cpuid::ia32cap(1) & (1 << 25) != 0
    }
    #[cfg(all(
        not(target_feature = "aes"),
        not(feature = "std"),
        not(crown_x86_64_asm)
    ))]
    {
        false
    }
}

pub fn encrypt_block_generic(c: &BlockExpanded, inout: &mut [u8]) {
    assert_eq!(inout.len(), 16, "AES block must be exactly 16 bytes");
    if !has_aesni() {
        generic::encrypt_block_generic(c, inout);
        return;
    }
    assert!(c.rounds <= 14, "invalid AES round count: {}", c.rounds);
    let xk = &c.enc;

    let mut keys = [u32x4::new([0u8; 16]); 15];
    for (i, slot) in keys.iter_mut().enumerate() {
        let v = u32x4::from_slice(&xk[i * 4..]);
        *slot = v.swap_bytes();
    }

    let mut round = u32x4::from_bytes(inout);
    round = round ^ keys[0];

    for (i, &k) in keys.iter().enumerate().take(c.rounds + 1).skip(1) {
        // SAFETY: `has_aesni()` confirmed AES-NI support on this CPU.
        round = unsafe {
            if i == c.rounds {
                round.aes_enc_last(k)
            } else {
                round.aes_enc(k)
            }
        };
    }

    let v = round.as_bytes();
    inout.copy_from_slice(v.as_slice());
}

pub fn decrypt_block_generic(c: &BlockExpanded, inout: &mut [u8]) {
    assert_eq!(inout.len(), 16, "AES block must be exactly 16 bytes");
    if !has_aesni() {
        generic::decrypt_block_generic(c, inout);
        return;
    }
    assert!(c.rounds <= 14, "invalid AES round count: {}", c.rounds);
    let xk = &c.dec;

    let mut keys = [u32x4::new([0u8; 16]); 15];
    for (i, slot) in keys.iter_mut().enumerate() {
        let v = u32x4::from_slice(&xk[i * 4..]);
        *slot = v.swap_bytes();
    }

    let mut round = u32x4::from_bytes(inout);
    round = round ^ keys[0];

    for (i, &k) in keys.iter().enumerate().take(c.rounds + 1).skip(1) {
        // SAFETY: `has_aesni()` confirmed AES-NI support on this CPU.
        round = unsafe {
            if i == c.rounds {
                round.aes_dec_last(k)
            } else {
                round.aes_dec(k)
            }
        };
    }

    let v = round.as_bytes();
    inout.copy_from_slice(v.as_slice());
}
