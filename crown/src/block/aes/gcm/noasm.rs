#![allow(dead_code, unused_imports, unused_macros)]
use super::generic::{derive_counter_generic, gcm_counter_crypt_generic, gcm_inc32};
use super::*;
use crate::block::aes::ghash::ghash_absorb;
use crate::error::CryptoResult;
use crate::utils::subtle::constant_time_eq;
use crate::utils::subtle::xor::xor_bytes;
use zeroize::Zeroize;

/// Stack secret wiped on every return, including early `None` / auth failure.
struct Secret<T: Zeroize>(T);

impl<T: Zeroize> Drop for Secret<T> {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl<T: Zeroize> core::ops::Deref for Secret<T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.0
    }
}

impl<T: Zeroize> core::ops::DerefMut for Secret<T> {
    fn deref_mut(&mut self) -> &mut T {
        &mut self.0
    }
}

macro_rules! scrub_fields {
    ($name:ident, $ty:ty, $($field:ident),+ $(,)?) => {
        struct $name($ty);
        impl Drop for $name {
            fn drop(&mut self) {
                $(self.0.$field.zeroize();)+
            }
        }
        impl core::ops::Deref for $name {
            type Target = $ty;
            fn deref(&self) -> &Self::Target {
                &self.0
            }
        }
        impl core::ops::DerefMut for $name {
            fn deref_mut(&mut self) -> &mut Self::Target {
                &mut self.0
            }
        }
    };
}

#[cfg(crown_aarch64_asm)]
scrub_fields!(
    ScrubAarch64Ctx,
    crate::aead::gcm::aarch64::GcmStitchCtx,
    xi,
    h,
    htable
);
#[cfg(crown_riscv64_asm)]
scrub_fields!(
    ScrubRiscvCtx,
    crate::aead::gcm::riscv64::GcmStitchCtx,
    xi,
    h,
    htable
);
#[cfg(crown_x86_64_asm)]
scrub_fields!(
    ScrubAesniCtx,
    crate::aead::gcm::aesni::GcmStitchCtx,
    xi,
    h,
    htable
);
#[cfg(crown_x86_64_asm)]
scrub_fields!(
    ScrubAesniKey,
    crate::aead::gcm::aesni::AesKey,
    rd_key,
    rounds
);

pub fn seal<const N: usize, const T: usize>(
    inout: &mut [u8],
    g: &Gcm<N, T>,
    nonce: &[u8],
    additional_data: &[u8],
) -> [u8; GCM_TAG_SIZE] {
    #[cfg(crown_x86_64_asm)]
    {
        if let Some(tag) = seal_stitch(inout, g, nonce, additional_data) {
            return tag;
        }
    }
    #[cfg(crown_aarch64_asm)]
    {
        if let Some(tag) = seal_stitch_armv8(inout, g, nonce, additional_data) {
            return tag;
        }
    }
    #[cfg(crown_riscv64_asm)]
    {
        if let Some(tag) = seal_stitch_riscv64(inout, g, nonce, additional_data) {
            return tag;
        }
    }
    super::generic::seal_generic::<N, T>(inout, g, nonce, additional_data)
}

pub fn open<const N: usize, const T: usize>(
    inout: &mut [u8],
    g: &Gcm<N, T>,
    nonce: &[u8],
    additional_data: &[u8],
    tag: &[u8],
) -> CryptoResult<()> {
    #[cfg(crown_x86_64_asm)]
    {
        if let Some(r) = open_stitch(inout, g, nonce, additional_data, tag) {
            return r;
        }
    }
    #[cfg(crown_aarch64_asm)]
    {
        if let Some(r) = open_stitch_armv8(inout, g, nonce, additional_data, tag) {
            return r;
        }
    }
    #[cfg(crown_riscv64_asm)]
    {
        if let Some(r) = open_stitch_riscv64(inout, g, nonce, additional_data, tag) {
            return r;
        }
    }
    super::generic::open_generic::<N, T>(inout, g, nonce, additional_data, tag)
}

/// Length block for GHASH: ad_bits || ct_bits (big-endian u64s).
#[allow(dead_code)]
fn length_block(additional_data: &[u8], ct_len: usize) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[..8].copy_from_slice(&((additional_data.len() as u64) * 8).to_be_bytes());
    b[8..].copy_from_slice(&((ct_len as u64) * 8).to_be_bytes());
    b
}

/// Encrypt `inout` with the fused ARMv8 AES+PMULL stitch over the bulk of the
/// message, mirroring `cipher_aes_gcm_hw_armv8.inc`. Returns `None` when the
/// CPU or the message size leaves the portable path in charge.
///
/// The kernel handles `len & !15` bytes and advances `ctx.xi` (raw GHASH
/// representation, like the portable GHASH) and the counter block; the tail
/// is finished in software.
#[cfg(crown_aarch64_asm)]
fn seal_stitch_armv8<const N: usize, const T: usize>(
    inout: &mut [u8],
    g: &Gcm<N, T>,
    nonce: &[u8],
    additional_data: &[u8],
) -> Option<[u8; GCM_TAG_SIZE]> {
    use crate::aead::gcm::aarch64;
    if !aarch64::stitch_supported() {
        return None;
    }
    // Like AES_GCM_ENC_BYTES in aes_platform.h: the kernel is only engaged
    // from 512 bytes of message on.
    if inout.len() < aarch64::GCM_STITCH_MIN {
        return None;
    }

    let mut h = Secret([0u8; 16]);
    g.cipher.encrypt_block_internal(&mut h[..]);
    let mut counter = Secret([0u8; 16]);
    derive_counter_generic(&h, &mut counter, nonce);

    // tag_mask = E(K, J0); counter advances to J0+1 for the message.
    let mut tag_mask = Secret([0u8; 16]);
    gcm_counter_crypt_generic(&g.cipher, &mut tag_mask[..], &mut counter);

    let mut ctx = ScrubAarch64Ctx(aarch64::init_ctx(&h));
    ghash_absorb(&mut ctx.xi, &h, &[additional_data]);

    let sched = Secret(g.cipher.enc_schedule().0);

    let n = aarch64::encrypt_inplace(&sched, inout, &mut counter, &mut ctx);
    if n == 0 {
        return None;
    }

    // Software tail: remaining bytes of CTR and GHASH.
    let tail = &mut inout[n..];
    if !tail.is_empty() {
        let mut mask = Secret([0u8; 16]);
        let mut t = tail;
        while !t.is_empty() {
            mask.copy_from_slice(&counter[..]);
            g.cipher.encrypt_block_internal(&mut mask[..]);
            gcm_inc32(&mut counter);
            let k = t.len().min(16);
            xor_bytes(&mut t[..k], &mask[..k]);
            t = &mut t[k..];
        }
        ghash_absorb(&mut ctx.xi, &h, &[&inout[n..]]);
    }

    let lb = length_block(additional_data, inout.len());
    ghash_absorb(&mut ctx.xi, &h, &[&lb]);

    let mut tag = [0u8; GCM_TAG_SIZE];
    for i in 0..GCM_TAG_SIZE {
        tag[i] = ctx.xi[i] ^ tag_mask[i];
    }
    let _ = T;
    Some(tag)
}

/// Decrypt + verify with the ARMv8 stitch. `None` falls back to the portable
/// path.
#[cfg(crown_aarch64_asm)]
fn open_stitch_armv8<const N: usize, const T: usize>(
    inout: &mut [u8],
    g: &Gcm<N, T>,
    nonce: &[u8],
    additional_data: &[u8],
    tag: &[u8],
) -> Option<CryptoResult<()>> {
    use crate::aead::gcm::aarch64;
    if !aarch64::stitch_supported() {
        return None;
    }
    if inout.len() < aarch64::GCM_STITCH_MIN {
        return None;
    }

    let mut h = Secret([0u8; 16]);
    g.cipher.encrypt_block_internal(&mut h[..]);
    let mut counter = Secret([0u8; 16]);
    derive_counter_generic(&h, &mut counter, nonce);

    let mut tag_mask = Secret([0u8; 16]);
    gcm_counter_crypt_generic(&g.cipher, &mut tag_mask[..], &mut counter);

    let mut ctx = ScrubAarch64Ctx(aarch64::init_ctx(&h));
    ghash_absorb(&mut ctx.xi, &h, &[additional_data]);

    let sched = Secret(g.cipher.enc_schedule().0);

    let n = aarch64::decrypt_inplace(&sched, inout, &mut counter, &mut ctx);
    if n == 0 {
        return None;
    }

    let tail = &mut inout[n..];
    if !tail.is_empty() {
        // GHASH is over ciphertext, so absorb the ciphertext tail before
        // decrypting it in place.
        ghash_absorb(&mut ctx.xi, &h, &[tail]);
        let mut mask = Secret([0u8; 16]);
        let mut t = tail;
        while !t.is_empty() {
            mask.copy_from_slice(&counter[..]);
            g.cipher.encrypt_block_internal(&mut mask[..]);
            gcm_inc32(&mut counter);
            let k = t.len().min(16);
            xor_bytes(&mut t[..k], &mask[..k]);
            t = &mut t[k..];
        }
    }

    let lb = length_block(additional_data, inout.len());
    ghash_absorb(&mut ctx.xi, &h, &[&lb]);

    let mut expected = Secret([0u8; GCM_TAG_SIZE]);
    for i in 0..GCM_TAG_SIZE {
        expected[i] = ctx.xi[i] ^ tag_mask[i];
    }
    if !constant_time_eq(&expected[..T], &tag[..T.min(tag.len())]) {
        return Some(Err(crate::error::CryptoError::AuthenticationFailed));
    }
    Some(Ok(()))
}

/// Encrypt `inout` with the fused Zvkb+Zvkg+Zvkned stitch over the bulk of
/// the message, mirroring the `AES_GCM_ASM(gctx)` branch of `e_aes.c`.
/// Returns `None` when the CPU or the message size leaves the portable path
/// in charge.
///
/// The kernel handles `len & !15` bytes and advances both `ctx.xi` (raw GHASH
/// representation, like the portable GHASH) and the counter block; the tail
/// is finished in software.
#[cfg(crown_riscv64_asm)]
fn seal_stitch_riscv64<const N: usize, const T: usize>(
    inout: &mut [u8],
    g: &Gcm<N, T>,
    nonce: &[u8],
    additional_data: &[u8],
) -> Option<[u8; GCM_TAG_SIZE]> {
    use crate::aead::gcm::riscv64;
    if !riscv64::stitch_supported() {
        return None;
    }
    // e_aes.c guards the call with `len >= 32` for encryption.
    if inout.len() < riscv64::GCM_STITCH_MIN_ENC {
        return None;
    }

    let mut h = Secret([0u8; 16]);
    g.cipher.encrypt_block_internal(&mut h[..]);
    let mut counter = Secret([0u8; 16]);
    derive_counter_generic(&h, &mut counter, nonce);

    // tag_mask = E(K, J0); counter advances to J0+1 for the message.
    let mut tag_mask = Secret([0u8; 16]);
    gcm_counter_crypt_generic(&g.cipher, &mut tag_mask[..], &mut counter);

    let mut ctx = ScrubRiscvCtx(riscv64::init_ctx(&h));
    ghash_absorb(&mut ctx.xi, &h, &[additional_data]);

    let sched = Secret(g.cipher.enc_schedule().0);

    let n = riscv64::encrypt_inplace(&sched, inout, &mut counter, &mut ctx);
    if n == 0 {
        return None;
    }

    // Software tail: remaining bytes of CTR and GHASH.
    let tail = &mut inout[n..];
    if !tail.is_empty() {
        let mut mask = Secret([0u8; 16]);
        let mut t = tail;
        while !t.is_empty() {
            mask.copy_from_slice(&counter[..]);
            g.cipher.encrypt_block_internal(&mut mask[..]);
            gcm_inc32(&mut counter);
            let k = t.len().min(16);
            xor_bytes(&mut t[..k], &mask[..k]);
            t = &mut t[k..];
        }
        ghash_absorb(&mut ctx.xi, &h, &[&inout[n..]]);
    }

    let lb = length_block(additional_data, inout.len());
    ghash_absorb(&mut ctx.xi, &h, &[&lb]);

    let mut tag = [0u8; GCM_TAG_SIZE];
    for i in 0..GCM_TAG_SIZE {
        tag[i] = ctx.xi[i] ^ tag_mask[i];
    }
    let _ = T;
    Some(tag)
}

/// Decrypt + verify with the riscv64 stitch. `None` falls back to the
/// portable path.
#[cfg(crown_riscv64_asm)]
fn open_stitch_riscv64<const N: usize, const T: usize>(
    inout: &mut [u8],
    g: &Gcm<N, T>,
    nonce: &[u8],
    additional_data: &[u8],
    tag: &[u8],
) -> Option<CryptoResult<()>> {
    use crate::aead::gcm::riscv64;
    if !riscv64::stitch_supported() {
        return None;
    }
    // e_aes.c guards the call with `len >= 16` for decryption.
    if inout.len() < riscv64::GCM_STITCH_MIN_DEC {
        return None;
    }

    let mut h = Secret([0u8; 16]);
    g.cipher.encrypt_block_internal(&mut h[..]);
    let mut counter = Secret([0u8; 16]);
    derive_counter_generic(&h, &mut counter, nonce);

    let mut tag_mask = Secret([0u8; 16]);
    gcm_counter_crypt_generic(&g.cipher, &mut tag_mask[..], &mut counter);

    let mut ctx = ScrubRiscvCtx(riscv64::init_ctx(&h));
    ghash_absorb(&mut ctx.xi, &h, &[additional_data]);

    let sched = Secret(g.cipher.enc_schedule().0);

    let n = riscv64::decrypt_inplace(&sched, inout, &mut counter, &mut ctx);
    if n == 0 {
        return None;
    }

    let tail = &mut inout[n..];
    if !tail.is_empty() {
        // GHASH is over ciphertext, so absorb the ciphertext tail before
        // decrypting it in place.
        ghash_absorb(&mut ctx.xi, &h, &[tail]);
        let mut mask = Secret([0u8; 16]);
        let mut t = tail;
        while !t.is_empty() {
            mask.copy_from_slice(&counter[..]);
            g.cipher.encrypt_block_internal(&mut mask[..]);
            gcm_inc32(&mut counter);
            let k = t.len().min(16);
            xor_bytes(&mut t[..k], &mask[..k]);
            t = &mut t[k..];
        }
    }

    let lb = length_block(additional_data, inout.len());
    ghash_absorb(&mut ctx.xi, &h, &[&lb]);

    let mut expected = Secret([0u8; GCM_TAG_SIZE]);
    for i in 0..GCM_TAG_SIZE {
        expected[i] = ctx.xi[i] ^ tag_mask[i];
    }
    if !constant_time_eq(&expected[..T], &tag[..T.min(tag.len())]) {
        return Some(Err(crate::error::CryptoError::AuthenticationFailed));
    }
    Some(Ok(()))
}

/// Encrypt `inout` with the fused AES-NI+GHASH stitch over the bulk of the
/// message. Returns `None` when the CPU or the message is too small, in
/// which case the caller uses the portable path.
///
/// The stitch processes `len & !95` bytes (a multiple of 96) and returns
/// that count; the tail is finished in software. `ctx.xi` is the running
/// GHASH over ciphertext, in the same representation as software GHASH.
#[cfg(crown_x86_64_asm)]
fn seal_stitch<const N: usize, const T: usize>(
    inout: &mut [u8],
    g: &Gcm<N, T>,
    nonce: &[u8],
    additional_data: &[u8],
) -> Option<[u8; GCM_TAG_SIZE]> {
    use crate::aead::gcm::aesni;
    if !(aesni::aesni_supported() && aesni::avx_supported()) {
        return None;
    }
    // The fused encrypt body needs at least 0x60*3 bytes to engage.
    if inout.len() < 288 {
        return None;
    }

    let mut h = Secret([0u8; 16]);
    g.cipher.encrypt_block_internal(&mut h[..]);
    let mut counter = Secret([0u8; 16]);
    derive_counter_generic(&h, &mut counter, nonce);

    // tag_mask = E(K, J0); counter advances to J0+1 for the message.
    let mut tag_mask = Secret([0u8; 16]);
    gcm_counter_crypt_generic(&g.cipher, &mut tag_mask[..], &mut counter);

    let mut ctx = ScrubAesniCtx(aesni::init_ctx(&h));
    ghash_absorb(&mut ctx.xi, &h, &[additional_data]);

    let sched = Secret(g.cipher.enc_schedule().0);
    let key = ScrubAesniKey(aesni::AesKey {
        rd_key: sched.rd_key,
        rounds: sched.rounds,
    });

    let n = aesni::encrypt_inplace(&key, inout, &mut counter[..], &mut ctx);
    if n == 0 {
        return None;
    }

    // Software tail: remaining bytes of CTR and GHASH.
    let tail = &mut inout[n..];
    if !tail.is_empty() {
        let mut mask = Secret([0u8; 16]);
        let mut t = tail;
        while !t.is_empty() {
            mask.copy_from_slice(&counter[..]);
            g.cipher.encrypt_block_internal(&mut mask[..]);
            gcm_inc32(&mut counter);
            let k = t.len().min(16);
            xor_bytes(&mut t[..k], &mask[..k]);
            t = &mut t[k..];
        }
        ghash_absorb(&mut ctx.xi, &h, &[&inout[n..]]);
    }

    let lb = length_block(additional_data, inout.len());
    ghash_absorb(&mut ctx.xi, &h, &[&lb]);

    let mut tag = [0u8; GCM_TAG_SIZE];
    for i in 0..GCM_TAG_SIZE {
        tag[i] = ctx.xi[i] ^ tag_mask[i];
    }
    let _ = T;
    Some(tag)
}

/// Decrypt + verify with the stitch. `None` falls back to the portable path.
#[cfg(crown_x86_64_asm)]
fn open_stitch<const N: usize, const T: usize>(
    inout: &mut [u8],
    g: &Gcm<N, T>,
    nonce: &[u8],
    additional_data: &[u8],
    tag: &[u8],
) -> Option<CryptoResult<()>> {
    use crate::aead::gcm::aesni;
    if !(aesni::aesni_supported() && aesni::avx_supported()) {
        return None;
    }
    if inout.len() < 96 {
        return None;
    }

    let mut h = Secret([0u8; 16]);
    g.cipher.encrypt_block_internal(&mut h[..]);
    let mut counter = Secret([0u8; 16]);
    derive_counter_generic(&h, &mut counter, nonce);

    let mut tag_mask = Secret([0u8; 16]);
    gcm_counter_crypt_generic(&g.cipher, &mut tag_mask[..], &mut counter);

    let mut ctx = ScrubAesniCtx(aesni::init_ctx(&h));
    ghash_absorb(&mut ctx.xi, &h, &[additional_data]);

    let sched = Secret(g.cipher.enc_schedule().0);
    let key = ScrubAesniKey(aesni::AesKey {
        rd_key: sched.rd_key,
        rounds: sched.rounds,
    });

    let n = aesni::decrypt_inplace(&key, inout, &mut counter[..], &mut ctx);
    if n == 0 {
        return None;
    }

    let tail = &mut inout[n..];
    if !tail.is_empty() {
        // GHASH is over ciphertext, so absorb the ciphertext tail before
        // decrypting it in place.
        ghash_absorb(&mut ctx.xi, &h, &[tail]);
        let mut mask = Secret([0u8; 16]);
        let mut t = tail;
        while !t.is_empty() {
            mask.copy_from_slice(&counter[..]);
            g.cipher.encrypt_block_internal(&mut mask[..]);
            gcm_inc32(&mut counter);
            let k = t.len().min(16);
            xor_bytes(&mut t[..k], &mask[..k]);
            t = &mut t[k..];
        }
    }

    let lb = length_block(additional_data, inout.len());
    ghash_absorb(&mut ctx.xi, &h, &[&lb]);

    let mut expected = Secret([0u8; GCM_TAG_SIZE]);
    for i in 0..GCM_TAG_SIZE {
        expected[i] = ctx.xi[i] ^ tag_mask[i];
    }
    if !constant_time_eq(&expected[..T], &tag[..T.min(tag.len())]) {
        return Some(Err(crate::error::CryptoError::AuthenticationFailed));
    }
    Some(Ok(()))
}
