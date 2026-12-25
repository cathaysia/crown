use crate::block::aes::{generic, Aes};

// The OpenSSL vpaes/aesni block routines compiled through asm.rs are wired
// here once a suitable key-schedule format is chosen; vpaes keeps its keys in
// a transformed domain produced by vpaes_set_*_key, while aesni consumes the
// standard FIPS-197 schedule (crown's enc limb) directly.

pub(crate) fn encrypt_block(c: &Aes, inout: &mut [u8]) {
    #[cfg(any(
        all(feature = "asm", target_arch = "aarch64", not(crown_aarch64_asm)),
        all(feature = "asm", target_arch = "x86_64", not(crown_x86_64_asm))
    ))]
    if c.hw_key.is_active() {
        crate::block::aes::intrinsics::encrypt_block(&c.hw_key, inout);
        return;
    }
    generic::encrypt_block_generic(&c.block, inout);
}

pub(crate) fn decrypt_block(c: &Aes, inout: &mut [u8]) {
    #[cfg(any(
        all(feature = "asm", target_arch = "aarch64", not(crown_aarch64_asm)),
        all(feature = "asm", target_arch = "x86_64", not(crown_x86_64_asm))
    ))]
    if c.hw_key.is_active() {
        crate::block::aes::intrinsics::decrypt_block(&c.hw_key, inout);
        return;
    }
    generic::decrypt_block_generic(&c.block, inout);
}
