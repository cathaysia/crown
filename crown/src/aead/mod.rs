//! # Authenticated Encryption with Associated Data (AEAD)
//!
//! This module provides AEAD cipher implementations that combine encryption and authentication
//! in a single operation. AEAD ciphers ensure both confidentiality and authenticity of data.
//!
//! The module includes native AEAD algorithms like ChaCha20-Poly1305, as well as modes like
//! GCM and OCB3 that can transform block ciphers and stream ciphers into AEAD constructions.

pub mod ccm;

#[cfg(all(feature = "alloc", feature = "legacy"))]
pub mod cbc_hmac;
pub mod chacha20poly1305;
pub mod eax;
#[cfg(feature = "alloc")]
pub mod gcm;

#[cfg(feature = "alloc")]
pub mod gcm_siv;

pub mod ascon;
pub mod ocb3;
#[cfg(feature = "alloc")]
pub mod siv;

use crate::error::{CryptoError, CryptoResult};

pub trait AeadUser {
    /// nonce_size returns the size of the nonce that must be passed to Seal
    /// and Open.
    fn nonce_size(&self) -> usize;

    /// tag_size returns the size of the tag.
    fn tag_size(&self) -> usize;
}

/// AEAD is a cipher mode providing authenticated encryption with associated
/// data. For a description of the methodology, see
/// <https://en.wikipedia.org/wiki/Authenticated_encryption>.
pub trait Aead<const N: usize>: AeadUser {
    /// Seal encrypts and authenticates plaintext, authenticates the
    /// additional data and appends the result to dst, returning the updated
    /// slice. The nonce must be NonceSize() bytes long and unique for all
    /// time, for a given key.
    ///
    /// To reuse plaintext's storage for the encrypted output, use `plaintext[:0]`
    /// as dst. Otherwise, the remaining capacity of dst must not overlap plaintext.
    /// dst and additionalData may not overlap.
    fn seal_in_place_separate_tag(
        &self,
        inout: &mut [u8],
        nonce: &[u8],
        additional_data: &[u8],
    ) -> CryptoResult<[u8; N]>;

    fn seal_in_place_append_tag<T>(
        &self,
        inout: &mut T,
        nonce: &[u8],
        additional_data: &[u8],
    ) -> CryptoResult<()>
    where
        T: Extend<u8> + AsMut<[u8]> + ?Sized,
    {
        let tag = self.seal_in_place_separate_tag(inout.as_mut(), nonce, additional_data)?;
        inout.extend(tag);
        Ok(())
    }
    /// Open decrypts and authenticates ciphertext, authenticates the
    /// additional data and, if successful, appends the resulting plaintext
    /// to dst, returning the updated slice. The nonce must be NonceSize()
    /// bytes long and both it and the additional data must match the
    /// value passed to Seal.
    ///
    /// To reuse ciphertext's storage for the decrypted output, use `ciphertext[:0]`
    /// as dst. Otherwise, the remaining capacity of dst must not overlap ciphertext.
    /// dst and additionalData may not overlap.
    ///
    /// Even if the function fails, the contents of dst, up to its capacity,
    /// may be overwritten.
    fn open_in_place_separate_tag(
        &self,
        inout: &mut [u8],
        tag: &[u8],
        nonce: &[u8],
        additional_data: &[u8],
    ) -> CryptoResult<()>;

    fn open_in_place<'a>(
        &self,
        inout: &'a mut [u8],
        nonce: &[u8],
        additional_data: &[u8],
    ) -> CryptoResult<&'a mut [u8]> {
        if inout.len() < N {
            return Err(CryptoError::AuthenticationFailed);
        }
        let pos = inout.len() - N;
        let (inout, tag) = inout.split_at_mut(pos);
        self.open_in_place_separate_tag(inout, tag, nonce, additional_data)?;
        Ok(inout)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct DummyAead;

    impl AeadUser for DummyAead {
        fn nonce_size(&self) -> usize {
            12
        }

        fn tag_size(&self) -> usize {
            16
        }
    }

    impl Aead<16> for DummyAead {
        fn seal_in_place_separate_tag(
            &self,
            _inout: &mut [u8],
            _nonce: &[u8],
            _additional_data: &[u8],
        ) -> CryptoResult<[u8; 16]> {
            Ok([0xAAu8; 16])
        }

        fn open_in_place_separate_tag(
            &self,
            _inout: &mut [u8],
            tag: &[u8],
            _nonce: &[u8],
            _additional_data: &[u8],
        ) -> CryptoResult<()> {
            if tag == [0xAAu8; 16] {
                Ok(())
            } else {
                Err(CryptoError::AuthenticationFailed)
            }
        }
    }

    #[test]
    fn open_in_place_rejects_buffer_shorter_than_tag_size() {
        let aead = DummyAead;
        let nonce = [0u8; 12];
        for len in 0..16 {
            let mut buf = alloc::vec![0xAAu8; len];
            assert_eq!(
                aead.open_in_place(&mut buf, &nonce, &[]),
                Err(CryptoError::AuthenticationFailed)
            );
        }

        // Exact tag-size buffer (empty ciphertext + valid 16-byte tag) succeeds.
        let mut exact = [0xAAu8; 16];
        let pt = aead.open_in_place(&mut exact, &nonce, &[]).unwrap();
        assert!(pt.is_empty());

        // Non-empty payload + valid trailing tag returns only the plaintext prefix.
        let mut with_pt = alloc::vec![0x11, 0x22, 0x33, 0x44];
        with_pt.extend_from_slice(&[0xAAu8; 16]);
        let pt = aead.open_in_place(&mut with_pt, &nonce, &[]).unwrap();
        assert_eq!(pt, &[0x11, 0x22, 0x33, 0x44]);

        // Non-empty payload + tampered trailing tag propagates AuthenticationFailed.
        let mut bad_tag = alloc::vec![0x11, 0x22, 0x33, 0x44];
        bad_tag.extend_from_slice(&[0xAAu8; 15]);
        bad_tag.push(0xAB);
        assert_eq!(
            aead.open_in_place(&mut bad_tag, &nonce, &[]),
            Err(CryptoError::AuthenticationFailed)
        );
    }
}
