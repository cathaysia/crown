use super::*;
use crate::block::aes::ghash::ghash;
use crate::block::aes::Aes;
use crate::error::{CryptoError, CryptoResult};
use crate::utils::subtle::xor::xor_bytes;
use crate::utils::{copy, subtle::constant_time_eq};
use zeroize::Zeroize;

const GCM_BLOCK_SIZE: usize = 16;
const GCM_TAG_SIZE: usize = 16;
const GCM_STANDARD_NONCE_SIZE: usize = 12;

/// Owns a stack secret and volatile-zeroizes it on every return path.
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

pub fn seal_generic<const N: usize, const T: usize>(
    inout: &mut [u8],
    g: &Gcm<N, T>,
    nonce: &[u8],
    additional_data: &[u8],
) -> [u8; GCM_TAG_SIZE] {
    let mut h = Secret([0u8; GCM_BLOCK_SIZE]);
    let mut counter = Secret([0u8; GCM_BLOCK_SIZE]);
    let mut tag_mask = Secret([0u8; GCM_BLOCK_SIZE]);

    g.cipher.encrypt_block_internal(&mut *h);
    derive_counter_generic(&h, &mut counter, nonce);
    gcm_counter_crypt_generic(&g.cipher, &mut *tag_mask, &mut counter);

    gcm_counter_crypt_generic(&g.cipher, inout, &mut counter);

    let mut tag = [0u8; GCM_TAG_SIZE];
    gcm_auth_generic(&mut tag, &h, &tag_mask, inout, additional_data);

    tag
}

pub fn open_generic<const N: usize, const T: usize>(
    inout: &mut [u8],
    g: &Gcm<N, T>,
    nonce: &[u8],
    additional_data: &[u8],
    tag: &[u8],
) -> CryptoResult<()> {
    let mut h = Secret([0u8; GCM_BLOCK_SIZE]);
    let mut counter = Secret([0u8; GCM_BLOCK_SIZE]);
    let mut tag_mask = Secret([0u8; GCM_BLOCK_SIZE]);

    g.cipher.encrypt_block_internal(&mut *h);
    derive_counter_generic(&h, &mut counter, nonce);
    gcm_counter_crypt_generic(&g.cipher, &mut *tag_mask, &mut counter);

    let mut expected = Secret([0u8; GCM_TAG_SIZE]);
    gcm_auth_generic(&mut *expected, &h, &tag_mask, inout, additional_data);

    if !constant_time_eq(&expected[..T], tag) {
        return Err(CryptoError::AuthenticationFailed);
    }

    gcm_counter_crypt_generic(&g.cipher, inout, &mut counter);

    Ok(())
}

// deriveCounterGeneric computes the initial GCM counter state from the given nonce.
// See NIST SP 800-38D, section 7.1. This assumes that counter is filled with
// zeros on entry.
pub(crate) fn derive_counter_generic(
    h: &[u8; GCM_BLOCK_SIZE],
    counter: &mut [u8; GCM_BLOCK_SIZE],
    nonce: &[u8],
) {
    // GCM has two modes of operation with respect to the initial counter
    // state: a "fast path" for 96-bit (12-byte) nonces, and a "slow path"
    // for nonces of other lengths. For a 96-bit nonce, the nonce, along
    // with a four-byte big-endian counter starting at one, is used
    // directly as the starting counter. For other nonce sizes, the counter
    // is computed by passing it through the GHASH function.
    if nonce.len() == GCM_STANDARD_NONCE_SIZE {
        counter[..nonce.len()].copy_from_slice(nonce);
        counter[GCM_BLOCK_SIZE - 1] = 1;
    } else {
        let mut len_block = [0u8; 16];
        let nonce_len_bits = (nonce.len() as u64) * 8;
        len_block[8..].copy_from_slice(&nonce_len_bits.to_be_bytes());
        ghash(counter, h, &[nonce, &len_block]);
        len_block.zeroize();
    }
}

// gcmCounterCryptGeneric encrypts src using AES in counter mode with 32-bit
// wrapping (which is different from AES-CTR) and places the result into out.
// counter is the initial value and will be updated with the next value.
pub(crate) fn gcm_counter_crypt_generic(
    b: &Aes,
    inout: &mut [u8],
    counter: &mut [u8; GCM_BLOCK_SIZE],
) {
    #[cfg(any(
        all(feature = "asm", target_arch = "aarch64", not(crown_aarch64_asm)),
        all(feature = "asm", target_arch = "x86_64", not(crown_x86_64_asm))
    ))]
    if b.hw_key.is_active() {
        let full = inout.len() & !15;
        if full != 0 {
            // 4- and 8-block CTR-32 keeps the round keys in NEON/XMM registers
            // across the bulk, instead of reloading all 11-15 keys every block.
            crate::block::aes::intrinsics::gcm_ctr32_xor(&b.hw_key, &mut inout[..full], counter);
        }
        let rest = &mut inout[full..];
        if !rest.is_empty() {
            let mut mask = Secret([0u8; GCM_BLOCK_SIZE]);
            mask.copy_from_slice(counter);
            b.encrypt_block_internal(&mut *mask);
            gcm_inc32(counter);
            xor_bytes(rest, &mask[..rest.len()]);
        }
        return;
    }

    let mut mask = Secret([0u8; GCM_BLOCK_SIZE]);
    let mut out = inout;

    while out.len() >= GCM_BLOCK_SIZE {
        mask.copy_from_slice(counter);
        b.encrypt_block_internal(&mut *mask);
        gcm_inc32(counter);

        xor_bytes(&mut out[..GCM_BLOCK_SIZE], &mask[..]);
        out = &mut out[GCM_BLOCK_SIZE..];
    }

    if !out.is_empty() {
        mask.copy_from_slice(counter);
        b.encrypt_block_internal(&mut *mask);
        gcm_inc32(counter);

        let len = out.len();
        xor_bytes(out, &mask[..len]);
    }
}

// gcmInc32 treats the final four bytes of counterBlock as a big-endian value
// and increments it.
pub(crate) fn gcm_inc32(counter_block: &mut [u8; GCM_BLOCK_SIZE]) {
    let len = counter_block.len();
    let ctr = &mut counter_block[len - 4..];
    let current = u32::from_be_bytes([ctr[0], ctr[1], ctr[2], ctr[3]]);
    let incremented = current.wrapping_add(1);
    ctr.copy_from_slice(&incremented.to_be_bytes());
}

// gcmAuthGeneric calculates GHASH(additionalData, ciphertext), masks the result
// with tagMask and writes the result to out.
fn gcm_auth_generic(
    out: &mut [u8],
    h: &[u8; GCM_BLOCK_SIZE],
    tag_mask: &[u8; GCM_BLOCK_SIZE],
    ciphertext: &[u8],
    additional_data: &[u8],
) {
    let mut len_block = Secret([0u8; 16]);
    let ad_len_bits = (additional_data.len() as u64) * 8;
    let ct_len_bits = (ciphertext.len() as u64) * 8;
    len_block[..8].copy_from_slice(&ad_len_bits.to_be_bytes());
    len_block[8..].copy_from_slice(&ct_len_bits.to_be_bytes());

    let mut s = Secret([0u8; GCM_BLOCK_SIZE]);
    ghash(&mut s, h, &[additional_data, ciphertext, &*len_block]);
    copy(out, &*s);
    xor_bytes(out, tag_mask);
}
