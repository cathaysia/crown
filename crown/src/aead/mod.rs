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

/// Authenticated encryption with associated data (AEAD) with compile-time
/// tag length `N`.
pub trait Aead<const N: usize>: AeadUser {
    /// Encrypt `inout` in place and authenticate both `inout` and
    /// `additional_data`, returning the detached `N`-byte authentication tag.
    ///
    /// `nonce` must be `self.nonce_size()` bytes and unique per key.
    fn seal_in_place_separate_tag(
        &self,
        inout: &mut [u8],
        nonce: &[u8],
        additional_data: &[u8],
    ) -> CryptoResult<[u8; N]>;

    /// Encrypt `inout` in place and append the `N`-byte authentication tag.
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

    /// Decrypt and authenticate `inout` in place against a detached `tag`.
    ///
    /// On authentication failure, returns [`CryptoError::AuthenticationFailed`]
    /// without releasing unauthenticated plaintext.
    fn open_in_place_separate_tag(
        &self,
        inout: &mut [u8],
        tag: &[u8],
        nonce: &[u8],
        additional_data: &[u8],
    ) -> CryptoResult<()>;

    /// Decrypt and authenticate `inout` in place where the trailing `N` bytes
    /// hold the tag, returning the plaintext prefix slice on success.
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
