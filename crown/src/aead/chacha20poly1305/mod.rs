//! Module chacha20poly1305 implements the ChaCha20-Poly1305 AEAD and its
//! extended nonce variant XChaCha20-Poly1305, as specified in RFC 8439 and
//! draft-irtf-cfrg-xchacha-01.

mod generic;

mod xchacha20poly1305;

#[cfg(crown_x86_64_asm)]
mod asm;
#[cfg(all(test, crown_x86_64_asm))]
mod asm_tests;
pub use xchacha20poly1305::*;

#[cfg(test)]
mod tests;

use crate::aead::{Aead, AeadUser};
use crate::error::{CryptoError, CryptoResult};
use zeroize::Zeroize;

/// RFC 8439 maximum plaintext/ciphertext length per nonce: `(2^32 - 1) * 64` bytes.
const MAX_MESSAGE_LEN: u64 = (1u64 << 38) - 64;

/// ChaCha20-Poly1305 authenticated encryption cipher (RFC 8439).
pub struct ChaCha20Poly1305 {
    key: [u8; Self::KEY_SIZE],
}

impl core::fmt::Debug for ChaCha20Poly1305 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ChaCha20Poly1305").finish_non_exhaustive()
    }
}

impl ChaCha20Poly1305 {
    /// Key length in bytes (256 bits).
    pub const KEY_SIZE: usize = 32;
    /// Standard nonce length in bytes (96 bits).
    pub const NONCE_SIZE: usize = 12;
    /// Authentication tag length in bytes (128 bits).
    pub const OVERHEAD: usize = 16;

    fn zeroize_secrets(&mut self) {
        self.key.zeroize();
    }

    /// Creates a new ChaCha20-Poly1305 AEAD cipher from a 32-byte key.
    ///
    /// # Errors
    /// Returns [`CryptoError::InvalidKeySize`] if `key.len() != 32`.
    pub fn new(key: &[u8]) -> CryptoResult<Self> {
        if key.len() != Self::KEY_SIZE {
            return Err(CryptoError::InvalidKeySize {
                expected: "32",
                actual: key.len(),
            });
        }

        let mut cipher_key = [0u8; Self::KEY_SIZE];
        cipher_key.copy_from_slice(key);

        Ok(Self { key: cipher_key })
    }

    fn seal_impl(
        &self,
        inout: &mut [u8],
        nonce: &[u8],
        additional_data: &[u8],
    ) -> CryptoResult<[u8; 16]> {
        #[cfg(crown_x86_64_asm)]
        {
            if asm::sse41_capable() {
                let n: [u8; 12] = nonce
                    .try_into()
                    .map_err(|_| CryptoError::InvalidNonceSize {
                        expected: "12",
                        actual: nonce.len(),
                    })?;
                return asm::seal_inplace(inout, additional_data, &self.key, &n);
            }
        }
        self.seal_generic(inout, nonce, additional_data)
    }

    fn open_impl(
        &self,
        inout: &mut [u8],
        tag: &[u8],
        nonce: &[u8],
        additional_data: &[u8],
    ) -> CryptoResult<()> {
        if tag.len() != Self::OVERHEAD {
            return Err(CryptoError::InvalidTagSize {
                expected: "16",
                actual: tag.len(),
            });
        }
        #[cfg(crown_x86_64_asm)]
        {
            if asm::sse41_capable() {
                let n: [u8; 12] = nonce
                    .try_into()
                    .map_err(|_| CryptoError::InvalidNonceSize {
                        expected: "12",
                        actual: nonce.len(),
                    })?;
                let mut computed = asm::open_inplace(inout, additional_data, &self.key, &n)?;
                let ok = crate::utils::subtle::constant_time_eq(&computed, tag);
                computed.zeroize();
                if !ok {
                    // Scrub unauthenticated plaintext decrypted in place by the stitched kernel.
                    inout.zeroize();
                    return Err(CryptoError::AuthenticationFailed);
                }
                return Ok(());
            }
        }
        self.open_generic(inout, tag, nonce, additional_data)
    }
}

impl Drop for ChaCha20Poly1305 {
    fn drop(&mut self) {
        self.zeroize_secrets();
    }
}

impl zeroize::ZeroizeOnDrop for ChaCha20Poly1305 {}

impl AeadUser for ChaCha20Poly1305 {
    fn nonce_size(&self) -> usize {
        Self::NONCE_SIZE
    }

    fn tag_size(&self) -> usize {
        Self::OVERHEAD
    }
}

impl Aead<16> for ChaCha20Poly1305 {
    fn seal_in_place_separate_tag(
        &self,
        inout: &mut [u8],
        nonce: &[u8],
        additional_data: &[u8],
    ) -> CryptoResult<[u8; 16]> {
        if nonce.len() != Self::NONCE_SIZE {
            return Err(CryptoError::InvalidNonceSize {
                expected: "12",
                actual: nonce.len(),
            });
        }

        if (inout.len() as u64) > MAX_MESSAGE_LEN {
            return Err(CryptoError::MessageTooLarge);
        }

        self.seal_impl(inout, nonce, additional_data)
    }

    fn open_in_place_separate_tag(
        &self,
        inout: &mut [u8],
        tag: &[u8],
        nonce: &[u8],
        additional_data: &[u8],
    ) -> CryptoResult<()> {
        if nonce.len() != Self::NONCE_SIZE {
            return Err(CryptoError::InvalidNonceSize {
                expected: "12",
                actual: nonce.len(),
            });
        }

        if (inout.len() as u64) > MAX_MESSAGE_LEN {
            return Err(CryptoError::MessageTooLarge);
        }

        self.open_impl(inout, tag, nonce, additional_data)
    }
}

#[cfg(test)]
mod zeroize_tests {
    use super::*;

    #[test]
    fn chacha20poly1305_zeroize_clears_key_and_rejects_bad_nonce_without_panicking() {
        let mut aead = ChaCha20Poly1305::new(&[0x88u8; 32]).unwrap();
        assert_ne!(aead.key, [0u8; 32]);

        let mut buf = [0xAAu8; 16];
        let tag = [0u8; 16];
        assert_eq!(
            aead.open_in_place_separate_tag(&mut buf, &tag, &[0u8; 8], &[]),
            Err(CryptoError::InvalidNonceSize {
                expected: "12",
                actual: 8,
            })
        );
        assert_eq!(
            aead.open_in_place_separate_tag(&mut buf, &[0u8; 12], &[0u8; 12], &[]),
            Err(CryptoError::InvalidTagSize {
                expected: "16",
                actual: 12,
            })
        );

        aead.zeroize_secrets();
        assert_eq!(aead.key, [0u8; 32]);
    }
}
