//! GCM (Galois/Counter Mode) authenticated-encryption mode (NIST SP 800-38D).

#[cfg(crown_x86_64_asm)]
pub(crate) mod aesni;

#[cfg(crown_aarch64_asm)]
pub(crate) mod aarch64;

#[cfg(crown_riscv64_asm)]
pub(crate) mod riscv64;

#[cfg(test)]
mod tests;

use crate::aead::{Aead, AeadUser};
use crate::block::aes;
use crate::block::aes::gcm as aes_gcm;
use crate::block::BlockCipher;
use crate::block::BlockCipherMarker;
use crate::error::{CryptoError, CryptoResult};
use crate::utils::subtle::xor::xor_bytes;
use crate::utils::{copy, subtle::constant_time_eq};
use zeroize::{Zeroize, Zeroizing};

// Constants
const GCM_BLOCK_SIZE: usize = 16;
/// Standard 96-bit (12-byte) GCM nonce size in bytes.
pub const GCM_STANDARD_NONCE_SIZE: usize = 12;
/// Standard 128-bit (16-byte) GCM authentication tag size in bytes.
pub const GCM_TAG_SIZE: usize = 16;
const GCM_MINIMUM_TAG_SIZE: usize = 12; // NIST SP 800-38D recommends tags with 12 or more bytes.
/// NIST SP 800-38D §5.2.1.1 maximum plaintext/ciphertext length: (2^32 - 2) * 16 bytes.
const GCM_MAX_PLAINTEXT_LEN: u64 = ((1u64 << 32) - 2) * GCM_BLOCK_SIZE as u64;

/// AES-GCM authenticated encryption cipher.
///
/// Defaults to the standard 12-byte nonce and 16-byte authentication tag
/// (`AesGcm<12, 16>`), allowing zero-turbofish construction via [`AesGcm::new`].
pub struct AesGcm<const NONCE_SIZE: usize = 12, const TAG_SIZE: usize = 16>(
    aes_gcm::Gcm<NONCE_SIZE, TAG_SIZE>,
);

impl<const NONCE_SIZE: usize, const TAG_SIZE: usize> core::fmt::Debug
    for AesGcm<NONCE_SIZE, TAG_SIZE>
{
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AesGcm").finish_non_exhaustive()
    }
}

impl AesGcm<GCM_STANDARD_NONCE_SIZE, GCM_TAG_SIZE> {
    /// Creates a new AES-GCM cipher with standard 12-byte nonces and 16-byte tags.
    pub fn new(key: &[u8]) -> CryptoResult<Self> {
        Self::from_key(key)
    }
}

impl<const NONCE_SIZE: usize, const TAG_SIZE: usize> AesGcm<NONCE_SIZE, TAG_SIZE> {
    /// Creates a new AES-GCM cipher from a 16-, 24-, or 32-byte AES key.
    pub fn from_key(key: &[u8]) -> CryptoResult<Self> {
        Ok(Self(aes_gcm::Gcm::<NONCE_SIZE, TAG_SIZE>::from_key(key)?))
    }

    /// Creates a new AES-GCM cipher from an existing [`aes::Aes`] instance.
    pub fn from_cipher(cipher: aes::Aes) -> CryptoResult<Self> {
        Ok(Self(aes_gcm::Gcm::<NONCE_SIZE, TAG_SIZE>::new(cipher)?))
    }
}

impl<const NONCE_SIZE: usize, const TAG_SIZE: usize> AeadUser for AesGcm<NONCE_SIZE, TAG_SIZE> {
    fn nonce_size(&self) -> usize {
        self.0.nonce_size()
    }

    fn tag_size(&self) -> usize {
        self.0.tag_size()
    }
}

impl<const NONCE_SIZE: usize, const TAG_SIZE: usize> Aead<TAG_SIZE>
    for AesGcm<NONCE_SIZE, TAG_SIZE>
{
    fn seal_in_place_separate_tag(
        &self,
        inout: &mut [u8],
        nonce: &[u8],
        additional_data: &[u8],
    ) -> CryptoResult<[u8; TAG_SIZE]> {
        self.0
            .seal_in_place_separate_tag(inout, nonce, additional_data)
    }

    fn open_in_place_separate_tag(
        &self,
        inout: &mut [u8],
        tag: &[u8],
        nonce: &[u8],
        additional_data: &[u8],
    ) -> CryptoResult<()> {
        self.0
            .open_in_place_separate_tag(inout, tag, nonce, additional_data)
    }
}

/// Trait for block ciphers that can be converted into GCM mode.
pub trait Gcm: Sized {
    /// Concrete GCM AEAD type parameterized by nonce and tag sizes.
    type Cipher<const NONCE_SIZE: usize, const TAG_SIZE: usize>: Aead<TAG_SIZE>
        + Send
        + Sync
        + 'static;

    /// Converts this block cipher into GCM mode with the standard 12-byte nonce and 16-byte tag.
    fn to_gcm(self) -> CryptoResult<Self::Cipher<GCM_STANDARD_NONCE_SIZE, GCM_TAG_SIZE>>;

    /// Converts this block cipher into GCM mode with custom `NONCE_SIZE` and `TAG_SIZE`.
    fn to_gcm_with_params<const NONCE_SIZE: usize, const TAG_SIZE: usize>(
        self,
    ) -> CryptoResult<Self::Cipher<NONCE_SIZE, TAG_SIZE>>;
}

/// Marker trait selecting the portable [`GcmCipher`] driver for non-AES block ciphers.
pub trait GcmMarker {}
impl<T: BlockCipherMarker> GcmMarker for T {}

// AES-specific GCM implementation
impl Gcm for aes::Aes {
    type Cipher<const NONCE_SIZE: usize, const TAG_SIZE: usize> = AesGcm<NONCE_SIZE, TAG_SIZE>;

    fn to_gcm(self) -> CryptoResult<Self::Cipher<GCM_STANDARD_NONCE_SIZE, GCM_TAG_SIZE>> {
        AesGcm::from_cipher(self)
    }

    fn to_gcm_with_params<const NONCE_SIZE: usize, const TAG_SIZE: usize>(
        self,
    ) -> CryptoResult<Self::Cipher<NONCE_SIZE, TAG_SIZE>> {
        AesGcm::from_cipher(self)
    }
}

// Generic GCM implementation for any block cipher
impl<T> Gcm for T
where
    T: BlockCipher + GcmMarker + Send + Sync + 'static,
{
    type Cipher<const NONCE_SIZE: usize, const TAG_SIZE: usize> =
        GcmCipher<T, NONCE_SIZE, TAG_SIZE>;

    fn to_gcm(self) -> CryptoResult<Self::Cipher<GCM_STANDARD_NONCE_SIZE, GCM_TAG_SIZE>> {
        self.to_gcm_with_params::<GCM_STANDARD_NONCE_SIZE, GCM_TAG_SIZE>()
    }

    fn to_gcm_with_params<const NONCE_SIZE: usize, const TAG_SIZE: usize>(
        self,
    ) -> CryptoResult<Self::Cipher<NONCE_SIZE, TAG_SIZE>> {
        GcmCipher::new(self)
    }
}

/// Generic GCM AEAD implementation over any 128-bit [`BlockCipher`].
pub struct GcmCipher<B: BlockCipher, const NONCE_SIZE: usize = 12, const TAG_SIZE: usize = 16> {
    cipher: B,
}

impl<B: BlockCipher, const NONCE_SIZE: usize, const TAG_SIZE: usize> core::fmt::Debug
    for GcmCipher<B, NONCE_SIZE, TAG_SIZE>
{
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("GcmCipher").finish_non_exhaustive()
    }
}

impl<B: BlockCipher, const NONCE_SIZE: usize, const TAG_SIZE: usize>
    GcmCipher<B, NONCE_SIZE, TAG_SIZE>
{
    const _NONCE_ASSERT: () = assert!(NONCE_SIZE != 0);
    const _TAG_ASSERT_LOW: () = assert!(TAG_SIZE >= GCM_MINIMUM_TAG_SIZE);
    const _TAG_ASSERT_HIGH: () = assert!(TAG_SIZE <= GCM_BLOCK_SIZE);

    /// Creates a new GCM AEAD cipher wrapping `cipher`.
    pub fn new(cipher: B) -> CryptoResult<Self> {
        if NONCE_SIZE == 0 {
            return Err(CryptoError::InvalidNonceSize {
                expected: ">= 1",
                actual: 0,
            });
        }

        if !(GCM_MINIMUM_TAG_SIZE..=GCM_BLOCK_SIZE).contains(&TAG_SIZE) {
            return Err(CryptoError::InvalidTagSize {
                expected: "12..=16",
                actual: TAG_SIZE,
            });
        }

        if cipher.block_size() != GCM_BLOCK_SIZE {
            return Err(CryptoError::UnsupportedBlockSize(cipher.block_size()));
        }

        Ok(Self { cipher })
    }
}

impl<B: BlockCipher, const NONCE_SIZE: usize, const TAG_SIZE: usize> AeadUser
    for GcmCipher<B, NONCE_SIZE, TAG_SIZE>
{
    fn nonce_size(&self) -> usize {
        NONCE_SIZE
    }

    fn tag_size(&self) -> usize {
        TAG_SIZE
    }
}

impl<B: BlockCipher, const NONCE_SIZE: usize, const TAG_SIZE: usize> Aead<TAG_SIZE>
    for GcmCipher<B, NONCE_SIZE, TAG_SIZE>
{
    fn seal_in_place_separate_tag(
        &self,
        inout: &mut [u8],
        nonce: &[u8],
        additional_data: &[u8],
    ) -> CryptoResult<[u8; TAG_SIZE]> {
        if nonce.len() != self.nonce_size() {
            return Err(CryptoError::InvalidNonceSize {
                expected: "configured nonce size",
                actual: nonce.len(),
            });
        }

        let Ok(len) = u64::try_from(inout.len()) else {
            return Err(CryptoError::MessageTooLarge);
        };
        if len > GCM_MAX_PLAINTEXT_LEN {
            return Err(CryptoError::MessageTooLarge);
        }

        let mut h = Zeroizing::new([0u8; GCM_BLOCK_SIZE]);
        let mut counter = Zeroizing::new([0u8; GCM_BLOCK_SIZE]);
        let mut tag_mask = Zeroizing::new([0u8; GCM_BLOCK_SIZE]);

        // Initialize H
        self.cipher.encrypt_block(&mut *h)?;

        // Derive counter
        Self::derive_counter(&h, &mut counter, nonce);

        // Generate tag mask
        let tag_mask_copy = *tag_mask;
        self.gcm_counter_crypt_generic(&mut *tag_mask, &tag_mask_copy, &mut counter)?;

        // Encrypt data
        self.gcm_counter_crypt_inplace(inout, &mut counter)?;

        // Compute authentication tag
        let mut tag = Zeroizing::new([0u8; GCM_TAG_SIZE]);
        Self::gcm_auth(&mut *tag, &mut h, &tag_mask, inout, additional_data);

        // Return the tag
        let mut result = [0u8; TAG_SIZE];
        result.copy_from_slice(&tag[..TAG_SIZE]);

        Ok(result)
    }

    fn open_in_place_separate_tag(
        &self,
        inout: &mut [u8],
        tag: &[u8],
        nonce: &[u8],
        additional_data: &[u8],
    ) -> CryptoResult<()> {
        if nonce.len() != self.nonce_size() {
            return Err(CryptoError::InvalidNonceSize {
                expected: "configured nonce size",
                actual: nonce.len(),
            });
        }

        if tag.len() != TAG_SIZE {
            return Err(CryptoError::InvalidTagSize {
                expected: "configured tag size",
                actual: tag.len(),
            });
        }

        let Ok(len) = u64::try_from(inout.len()) else {
            return Err(CryptoError::MessageTooLarge);
        };
        if len > GCM_MAX_PLAINTEXT_LEN {
            return Err(CryptoError::MessageTooLarge);
        }

        let mut h = Zeroizing::new([0u8; GCM_BLOCK_SIZE]);
        let mut counter = Zeroizing::new([0u8; GCM_BLOCK_SIZE]);
        let mut tag_mask = Zeroizing::new([0u8; GCM_BLOCK_SIZE]);

        // Initialize H
        self.cipher.encrypt_block(&mut *h)?;

        // Derive counter
        Self::derive_counter(&h, &mut counter, nonce);

        // Generate tag mask
        let tag_mask_copy = *tag_mask;
        self.gcm_counter_crypt_generic(&mut *tag_mask, &tag_mask_copy, &mut counter)?;

        // Compute expected tag
        let mut expected_tag = Zeroizing::new([0u8; GCM_TAG_SIZE]);
        Self::gcm_auth(
            &mut *expected_tag,
            &mut h,
            &tag_mask,
            inout,
            additional_data,
        );

        // Verify tag
        if !constant_time_eq(&expected_tag[..TAG_SIZE], tag) {
            // Scrub output buffer in case of tag mismatch
            inout.zeroize();
            return Err(CryptoError::AuthenticationFailed);
        }

        // Decrypt data
        self.gcm_counter_crypt_inplace(inout, &mut counter)?;

        Ok(())
    }
}

impl<B: BlockCipher, const NONCE_SIZE: usize, const TAG_SIZE: usize>
    GcmCipher<B, NONCE_SIZE, TAG_SIZE>
{
    // Helper functions for GCM operations
    fn derive_counter(h: &[u8; GCM_BLOCK_SIZE], counter: &mut [u8; GCM_BLOCK_SIZE], nonce: &[u8]) {
        if nonce.len() == GCM_STANDARD_NONCE_SIZE {
            copy(counter, nonce);
            counter[GCM_BLOCK_SIZE - 1] = 1;
        } else {
            let mut len_block = [0u8; 16];
            let nonce_bits = (nonce.len() as u64) * 8;
            len_block[8..].copy_from_slice(&nonce_bits.to_be_bytes());

            crate::block::aes::ghash::ghash(counter, h, &[nonce, &len_block]);
        }
    }

    fn gcm_counter_crypt_generic(
        &self,
        out: &mut [u8],
        src: &[u8],
        counter: &mut [u8; GCM_BLOCK_SIZE],
    ) -> CryptoResult<()> {
        let mut mask = Zeroizing::new([0u8; GCM_BLOCK_SIZE]);
        let mut src_idx = 0;
        let mut out_idx = 0;

        while src_idx + GCM_BLOCK_SIZE <= src.len() {
            mask.copy_from_slice(&counter[..]);
            self.cipher.encrypt_block(&mut *mask)?;
            Self::gcm_inc32(counter);

            for i in 0..GCM_BLOCK_SIZE {
                out[out_idx + i] = src[src_idx + i] ^ mask[i];
            }

            src_idx += GCM_BLOCK_SIZE;
            out_idx += GCM_BLOCK_SIZE;
        }

        if src_idx < src.len() {
            mask.copy_from_slice(&counter[..]);
            self.cipher.encrypt_block(&mut *mask)?;
            Self::gcm_inc32(counter);

            for i in 0..(src.len() - src_idx) {
                out[out_idx + i] = src[src_idx + i] ^ mask[i];
            }
        }

        Ok(())
    }

    /// CTR-mode encryption/decryption with `inout` as both source and
    /// destination (out and src indices always coincide, so the XOR can run
    /// in place without a separate source buffer).
    fn gcm_counter_crypt_inplace(
        &self,
        inout: &mut [u8],
        counter: &mut [u8; GCM_BLOCK_SIZE],
    ) -> CryptoResult<()> {
        let mut mask = Zeroizing::new([0u8; GCM_BLOCK_SIZE]);
        for chunk in inout.as_chunks_mut::<GCM_BLOCK_SIZE>().0 {
            mask.copy_from_slice(&counter[..]);
            self.cipher.encrypt_block(&mut *mask)?;
            Self::gcm_inc32(counter);

            for (o, m) in chunk.iter_mut().zip(mask.iter()) {
                *o ^= *m;
            }
        }

        let tail = inout.len() % GCM_BLOCK_SIZE;
        if tail != 0 {
            let off = inout.len() - tail;
            mask.copy_from_slice(&counter[..]);
            self.cipher.encrypt_block(&mut *mask)?;
            Self::gcm_inc32(counter);

            for (o, m) in inout[off..].iter_mut().zip(mask.iter()) {
                *o ^= *m;
            }
        }

        Ok(())
    }

    fn gcm_inc32(counter_block: &mut [u8; GCM_BLOCK_SIZE]) {
        let mut ctr = u32::from_be_bytes([
            counter_block[GCM_BLOCK_SIZE - 4],
            counter_block[GCM_BLOCK_SIZE - 3],
            counter_block[GCM_BLOCK_SIZE - 2],
            counter_block[GCM_BLOCK_SIZE - 1],
        ]);

        ctr = ctr.wrapping_add(1);

        let ctr_bytes = ctr.to_be_bytes();
        counter_block[GCM_BLOCK_SIZE - 4] = ctr_bytes[0];
        counter_block[GCM_BLOCK_SIZE - 3] = ctr_bytes[1];
        counter_block[GCM_BLOCK_SIZE - 2] = ctr_bytes[2];
        counter_block[GCM_BLOCK_SIZE - 1] = ctr_bytes[3];
    }

    fn gcm_auth(
        out: &mut [u8],
        h: &mut [u8; GCM_BLOCK_SIZE],
        tag_mask: &[u8; GCM_BLOCK_SIZE],
        ciphertext: &[u8],
        additional_data: &[u8],
    ) {
        let mut len_block = [0u8; 16];
        let ad_bits = (additional_data.len() as u64) * 8;
        let ct_bits = (ciphertext.len() as u64) * 8;

        len_block[..8].copy_from_slice(&ad_bits.to_be_bytes());
        len_block[8..].copy_from_slice(&ct_bits.to_be_bytes());

        // Compute GHASH(H, additional_data, ciphertext, len_block)
        let mut h_key = *h;
        crate::block::aes::ghash::ghash(h, &h_key, &[additional_data, ciphertext, &len_block]);
        h_key.zeroize();

        copy(out, h);
        xor_bytes(out, tag_mask);
    }
}
