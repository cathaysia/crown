//! # Authenticated Encryption with Associated Data (AEAD)
//!
//! Modern, recommended authenticated encryption ciphers providing both
//! confidentiality and integrity in a single operation.
//!
//! Recommended entry points are re-exported directly at this module root:
//! [`AesGcm`], [`ChaCha20Poly1305`], [`XChaCha20Poly1305`], [`AesGcmSiv`],
//! [`AesSiv`], and [`AsconAead128`].
//!
//! Specialized AEAD modes (`ccm`, `eax`, `ocb3`) live under
//! [`crate::hazmat::aead`], and legacy TLS CBC-HMAC constructions live under
//! `crown::legacy::aead` *(feature `legacy`)*.

pub mod ascon;
pub mod chacha20poly1305;
/// Galois/Counter Mode (GCM, NIST SP 800-38D).
pub mod gcm;
pub mod gcm_siv;
pub mod siv;

#[path = "."]
pub(crate) mod hidden {
    #[cfg(all(feature = "alloc", feature = "legacy"))]
    pub mod cbc_hmac;
    /// Counter with CBC-MAC (CCM, NIST SP 800-38C / RFC 3610).
    pub mod ccm;
    pub mod eax;
    /// Offset Codebook Mode v3 (OCB3, RFC 7253).
    pub mod ocb3;
}

#[cfg(all(feature = "alloc", feature = "legacy"))]
#[allow(unused_imports)]
pub(crate) use hidden::cbc_hmac;
#[allow(unused_imports)]
pub(crate) use hidden::{ccm, eax, ocb3};

pub use ascon::AsconAead128;
pub use chacha20poly1305::{ChaCha20Poly1305, XChaCha20Poly1305};
pub use gcm::AesGcm;
pub use gcm_siv::AesGcmSiv;
pub use siv::AesSiv;

use crate::error::{CryptoError, CryptoResult};

/// Nonce and authentication tag length metadata for an AEAD cipher instance.
pub trait AeadUser {
    /// Returns the required nonce length in bytes for sealing and opening operations.
    fn nonce_size(&self) -> usize;

    /// Returns the authentication tag length in bytes.
    fn tag_size(&self) -> usize;
}

/// Authenticated encryption with associated data (AEAD) with compile-time
/// tag length `N`.
pub trait Aead<const N: usize>: AeadUser {
    /// Encrypt `inout` in place and authenticate both `inout` and
    /// `additional_data`, returning the detached `N`-byte authentication tag.
    ///
    /// `nonce` must be `self.nonce_size()` bytes and unique per key.
    ///
    /// # Errors
    ///
    /// Returns an error if `nonce` has the wrong length or the plaintext exceeds
    /// the construction's length limit.
    fn seal_in_place_separate_tag(
        &self,
        inout: &mut [u8],
        nonce: &[u8],
        additional_data: &[u8],
    ) -> CryptoResult<[u8; N]>;

    /// Encrypt `inout` in place and append the `N`-byte authentication tag.
    ///
    /// # Errors
    ///
    /// Returns an error if `nonce` has the wrong length or the plaintext exceeds
    /// the construction's length limit.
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
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::AuthenticationFailed`] on a bad tag, nonce, or
    /// associated data, and a parameter error if `nonce` has the wrong length.
    fn open_in_place_separate_tag(
        &self,
        inout: &mut [u8],
        tag: &[u8],
        nonce: &[u8],
        additional_data: &[u8],
    ) -> CryptoResult<()>;

    /// Decrypt and authenticate `inout` in place where the trailing `N` bytes
    /// hold the tag, returning the plaintext prefix slice on success.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::AuthenticationFailed`] when the buffer is shorter
    /// than the tag or authentication fails.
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
            let mut buf = [0xAAu8; 16];
            assert_eq!(
                aead.open_in_place(&mut buf[..len], &nonce, &[]),
                Err(CryptoError::AuthenticationFailed)
            );
        }

        // Exact tag-size buffer (empty ciphertext + valid 16-byte tag) succeeds.
        let mut exact = [0xAAu8; 16];
        let pt = aead.open_in_place(&mut exact, &nonce, &[]).unwrap();
        assert!(pt.is_empty());

        // Non-empty payload + valid trailing tag returns only the plaintext prefix.
        let mut with_pt = [0xAAu8; 20];
        with_pt[..4].copy_from_slice(&[0x11, 0x22, 0x33, 0x44]);
        let pt = aead.open_in_place(&mut with_pt, &nonce, &[]).unwrap();
        assert_eq!(pt, &[0x11, 0x22, 0x33, 0x44]);

        // Non-empty payload + tampered trailing tag propagates AuthenticationFailed.
        let mut bad_tag = [0xAAu8; 20];
        bad_tag[..4].copy_from_slice(&[0x11, 0x22, 0x33, 0x44]);
        bad_tag[19] = 0xAB;
        assert_eq!(
            aead.open_in_place(&mut bad_tag, &nonce, &[]),
            Err(CryptoError::AuthenticationFailed)
        );
    }
}
