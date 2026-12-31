use super::{ChaCha20Poly1305, MAX_MESSAGE_LEN};
use crate::stream::chacha20::h_chacha20;
use crate::{
    aead::{Aead, AeadUser},
    error::{CryptoError, CryptoResult},
};
use zeroize::Zeroize;

/// XChaCha20-Poly1305 extended-nonce authenticated encryption cipher
/// (`draft-irtf-cfrg-xchacha-01`).
///
/// Uses a 24-byte (192-bit) nonce suitable for random generation without
/// practical collision risk.
pub struct XChaCha20Poly1305 {
    key: [u8; Self::KEY_SIZE],
}

impl core::fmt::Debug for XChaCha20Poly1305 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("XChaCha20Poly1305").finish_non_exhaustive()
    }
}

impl XChaCha20Poly1305 {
    /// Key length in bytes (256 bits).
    pub const KEY_SIZE: usize = ChaCha20Poly1305::KEY_SIZE;
    /// Extended nonce length in bytes (192 bits).
    pub const NONCE_SIZE: usize = 24;
    /// Authentication tag length in bytes (128 bits).
    pub const OVERHEAD: usize = 16;

    fn zeroize_secrets(&mut self) {
        self.key.zeroize();
    }

    /// Creates a new XChaCha20-Poly1305 AEAD cipher from a 32-byte key.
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

        Ok(Self {
            key: key.try_into().unwrap(),
        })
    }
}

impl Drop for XChaCha20Poly1305 {
    fn drop(&mut self) {
        self.zeroize_secrets();
    }
}

impl zeroize::ZeroizeOnDrop for XChaCha20Poly1305 {}

impl AeadUser for XChaCha20Poly1305 {
    fn nonce_size(&self) -> usize {
        Self::NONCE_SIZE
    }

    fn tag_size(&self) -> usize {
        Self::OVERHEAD
    }
}

impl Aead<16> for XChaCha20Poly1305 {
    fn seal_in_place_separate_tag(
        &self,
        inout: &mut [u8],
        nonce: &[u8],
        additional_data: &[u8],
    ) -> CryptoResult<[u8; 16]> {
        if nonce.len() != Self::NONCE_SIZE {
            return Err(CryptoError::InvalidNonceSize {
                expected: "24",
                actual: nonce.len(),
            });
        }

        if (inout.len() as u64) > MAX_MESSAGE_LEN {
            return Err(CryptoError::MessageTooLarge);
        }

        // Use HChaCha20 to derive a subkey from the first 16 bytes of the nonce.
        let mut h_key = h_chacha20(&self.key, &nonce[0..16])?;
        let c = ChaCha20Poly1305::new(&h_key)?;
        h_key.zeroize();

        // The first 4 bytes of the final nonce are unused counter space.
        let mut c_nonce = [0u8; ChaCha20Poly1305::NONCE_SIZE];
        c_nonce[4..12].copy_from_slice(&nonce[16..24]);

        c.seal_in_place_separate_tag(inout, &c_nonce, additional_data)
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
                expected: "24",
                actual: nonce.len(),
            });
        }
        if tag.len() != Self::OVERHEAD {
            return Err(CryptoError::InvalidTagSize {
                expected: "16",
                actual: tag.len(),
            });
        }
        if (inout.len() as u64) > MAX_MESSAGE_LEN {
            return Err(CryptoError::MessageTooLarge);
        }

        // Use HChaCha20 to derive a subkey from the first 16 bytes of the nonce.
        let mut h_key = h_chacha20(&self.key, &nonce[0..16])?;
        let c = ChaCha20Poly1305::new(&h_key)?;
        h_key.zeroize();

        // The first 4 bytes of the final nonce are unused counter space.
        let mut c_nonce = [0u8; ChaCha20Poly1305::NONCE_SIZE];
        c_nonce[4..12].copy_from_slice(&nonce[16..24]);

        c.open_in_place_separate_tag(inout, tag, &c_nonce, additional_data)
    }
}

#[cfg(test)]
mod zeroize_tests {
    use super::*;

    #[test]
    fn xchacha20poly1305_zeroize_clears_key_and_rejects_bad_nonce_without_panicking() {
        let mut aead = XChaCha20Poly1305::new(&[0x99u8; 32]).unwrap();
        assert_ne!(aead.key, [0u8; 32]);

        let mut buf = [0xAAu8; 16];
        let tag = [0u8; 16];
        assert_eq!(
            aead.open_in_place_separate_tag(&mut buf, &tag, &[0u8; 12], &[]),
            Err(CryptoError::InvalidNonceSize {
                expected: "24",
                actual: 12,
            })
        );
        assert_eq!(
            aead.open_in_place_separate_tag(&mut buf, &[0u8; 15], &[0u8; 24], &[]),
            Err(CryptoError::InvalidTagSize {
                expected: "16",
                actual: 15,
            })
        );

        aead.zeroize_secrets();
        assert_eq!(aead.key, [0u8; 32]);
    }
}
