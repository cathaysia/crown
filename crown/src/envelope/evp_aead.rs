use crate::aead::ascon::AsconAead128;
use crate::aead::gcm::Gcm;
use crate::aead::gcm_siv::AesGcmSiv;
use crate::aead::siv::AesSiv;
use crate::block::aes::Aes;
use crate::block::aria::Aria;
use crate::block::camellia::Camellia;
use crate::block::serpent::Serpent;
use crate::block::sm4::Sm4;
use crate::block::twofish::Twofish;
use crate::{
    aead::{Aead, AeadUser},
    error::{CryptoError, CryptoResult},
};
use alloc::boxed::Box;
use alloc::vec::Vec;
use zeroize::Zeroizing;

trait ErasedAeadInner: Send + Sync {
    fn tag_size(&self) -> usize;
    fn nonce_size(&self) -> usize;

    fn open_in_place_separate_tag(
        &self,
        inout: &mut [u8],
        tag: &[u8],
        nonce: &[u8],
        additional_data: &[u8],
    ) -> CryptoResult<()>;

    fn seal_in_place_separate_tag(
        &self,
        inout: &mut [u8],
        nonce: &[u8],
        additional_data: &[u8],
    ) -> CryptoResult<Vec<u8>>;
}

/// Type-erased AEAD cipher supporting runtime algorithm selection.
pub struct EvpAeadCipher(Box<dyn ErasedAeadInner>);

impl core::fmt::Debug for EvpAeadCipher {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("EvpAeadCipher")
            .field("nonce_size", &self.nonce_size())
            .field("tag_size", &self.tag_size())
            .finish_non_exhaustive()
    }
}

macro_rules! impl_gcm_aead_cipher {
    (
        basic: [$(($gcm_fn:ident, $basic:ident)),* $(,)?],
        rounds: [$(($rc_gcm_fn:ident, $rc:ident)),* $(,)?],
        special: [$($special:ident),* $(,)?] $(,)?
    ) => {
        $(
            /// Create a GCM AEAD cipher instance with `key`.
            pub fn $gcm_fn(key: &[u8]) -> CryptoResult<Self> {
                Ok(Self::new_impl($basic::new(key)?.to_gcm()?))
            }
        )*
        $(
            /// Create a GCM AEAD cipher instance with `key` and optional round count.
            pub fn $rc_gcm_fn(key: &[u8], rounds: Option<usize>) -> CryptoResult<Self> {
                Ok(Self::new_impl($rc::new(key, rounds)?.to_gcm()?))
            }
        )*
        $(
            impl_gcm_aead_cipher!(@special $special);
        )*
    };
    (@special chacha20_poly1305) => {
        /// Create a ChaCha20-Poly1305 AEAD cipher instance (RFC 8439).
        pub fn new_chacha20_poly1305(key: &[u8]) -> CryptoResult<Self> {
            Ok(Self::new_impl(crate::aead::chacha20poly1305::ChaCha20Poly1305::new(key)?))
        }
    };
    (@special xchacha20_poly1305) => {
        /// Create an XChaCha20-Poly1305 AEAD cipher instance.
        pub fn new_xchacha20_poly1305(key: &[u8]) -> CryptoResult<Self> {
            Ok(Self::new_impl(crate::aead::chacha20poly1305::XChaCha20Poly1305::new(key)?))
        }
    };
    (@special aes_gcm_siv) => {
        /// Create an AES-GCM-SIV AEAD cipher instance (RFC 8452).
        pub fn new_aes_gcm_siv(key: &[u8]) -> CryptoResult<Self> {
            Ok(Self::new_impl(AesGcmSiv::new(key)?))
        }
    };
    (@special ascon_aead128) => {
        /// Create an Ascon-AEAD128 cipher instance (NIST SP 800-232).
        pub fn new_ascon_aead128(key: &[u8]) -> CryptoResult<Self> {
            if key.len() != 16 {
                return Err(crate::error::CryptoError::InvalidKeySize {
                    expected: "16",
                    actual: key.len(),
                });
            }
            let mut k = Zeroizing::new([0u8; 16]);
            k.copy_from_slice(key);
            Ok(Self::new_impl(AsconAead128::new(&k)))
        }
    };
    (@special aes_siv) => {
        /// AES-SIV (RFC 5297). The `nonce` is passed as the first S2V
        /// associated-data component, matching OpenSSL; `additional_data`
        /// becomes the second component when non-empty.
        pub fn new_aes_siv(key: &[u8]) -> CryptoResult<Self> {
            Ok(Self::new_siv_impl(AesSiv::new(key)?))
        }
    };
}

impl EvpAeadCipher {
    impl_gcm_aead_cipher!(
        basic: [
            (new_aes_gcm, Aes),
            (new_aria_gcm, Aria),
            (new_twofish_gcm, Twofish),
            (new_sm4_gcm, Sm4),
            (new_serpent_gcm, Serpent),
        ],
        rounds: [
            (new_camellia_gcm, Camellia),
        ],
        special: [chacha20_poly1305, xchacha20_poly1305, aes_gcm_siv, ascon_aead128, aes_siv],
    );

    pub(crate) fn new_impl<const N: usize>(aead: impl Aead<N> + Send + Sync + 'static) -> Self {
        struct Wrapper<T, const N: usize>(T);

        impl<const N: usize, T> ErasedAeadInner for Wrapper<T, N>
        where
            T: Aead<N> + Send + Sync + 'static,
        {
            fn nonce_size(&self) -> usize {
                self.0.nonce_size()
            }

            fn tag_size(&self) -> usize {
                self.0.tag_size()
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

            fn seal_in_place_separate_tag(
                &self,
                inout: &mut [u8],
                nonce: &[u8],
                additional_data: &[u8],
            ) -> CryptoResult<Vec<u8>> {
                self.0
                    .seal_in_place_separate_tag(inout, nonce, additional_data)
                    .map(|v| v.to_vec())
            }
        }
        Self(Box::new(Wrapper(aead)))
    }

    fn new_siv_impl(siv: AesSiv) -> Self {
        struct SivWrapper(AesSiv);

        impl ErasedAeadInner for SivWrapper {
            fn nonce_size(&self) -> usize {
                // SIV has no fixed nonce size; any non-negative length works.
                0
            }

            fn tag_size(&self) -> usize {
                AesSiv::tag_size()
            }

            fn open_in_place_separate_tag(
                &self,
                inout: &mut [u8],
                tag: &[u8],
                nonce: &[u8],
                additional_data: &[u8],
            ) -> CryptoResult<()> {
                if nonce.is_empty() && additional_data.is_empty() {
                    self.0.open_in_place(inout, tag, &[])
                } else {
                    // Keep empty components. Dropping them makes
                    // (nonce=X, aad="") collide with (nonce="", aad=X).
                    let aads = [additional_data, nonce];
                    self.0.open_in_place(inout, tag, &aads)
                }
            }

            fn seal_in_place_separate_tag(
                &self,
                inout: &mut [u8],
                nonce: &[u8],
                additional_data: &[u8],
            ) -> CryptoResult<Vec<u8>> {
                let tag = if nonce.is_empty() && additional_data.is_empty() {
                    self.0.seal_in_place(inout, &[])?
                } else {
                    let aads = [additional_data, nonce];
                    self.0.seal_in_place(inout, &aads)?
                };
                Ok(tag.to_vec())
            }
        }

        Self(Box::new(SivWrapper(siv)))
    }

    /// Return the expected nonce size in bytes (or `0` for variable-nonce schemes such as AES-SIV).
    pub fn nonce_size(&self) -> usize {
        self.0.nonce_size()
    }

    /// Return the authentication tag size in bytes.
    pub fn tag_size(&self) -> usize {
        self.0.tag_size()
    }

    /// Encrypt `inout` in place and return the detached authentication tag.
    pub fn seal_in_place_separate_tag(
        &self,
        inout: &mut [u8],
        nonce: &[u8],
        additional_data: &[u8],
    ) -> CryptoResult<Vec<u8>> {
        self.0
            .seal_in_place_separate_tag(inout, nonce, additional_data)
    }

    /// Encrypt `inout` in place and append the authentication tag.
    pub fn seal_in_place_append_tag<T>(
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

    /// Authenticate `tag` and decrypt `inout` in place.
    pub fn open_in_place_separate_tag(
        &self,
        inout: &mut [u8],
        tag: &[u8],
        nonce: &[u8],
        additional_data: &[u8],
    ) -> CryptoResult<()> {
        self.0
            .open_in_place_separate_tag(inout, tag, nonce, additional_data)
    }

    /// Authenticate the trailing tag of `inout` and decrypt the prefix in place.
    pub fn open_in_place<'a>(
        &self,
        inout: &'a mut [u8],
        nonce: &[u8],
        additional_data: &[u8],
    ) -> CryptoResult<&'a mut [u8]> {
        let tag_size = self.tag_size();
        if inout.len() < tag_size {
            return Err(CryptoError::AuthenticationFailed);
        }
        let pos = inout.len() - tag_size;
        let (inout, tag) = inout.split_at_mut(pos);
        self.open_in_place_separate_tag(inout, tag, nonce, additional_data)?;
        Ok(inout)
    }
}

impl AeadUser for EvpAeadCipher {
    fn nonce_size(&self) -> usize {
        self.0.nonce_size()
    }

    fn tag_size(&self) -> usize {
        self.0.tag_size()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn open_in_place_rejects_short_buffers_without_panicking() {
        let key16 = [0x11u8; 16];
        let key32 = [0x22u8; 32];
        let nonce12 = [0x33u8; 12];

        let ciphers = [
            EvpAeadCipher::new_aes_gcm(&key16).unwrap(),
            EvpAeadCipher::new_chacha20_poly1305(&key32).unwrap(),
            EvpAeadCipher::new_aes_siv(&key32).unwrap(),
        ];

        for cipher in ciphers {
            let tag_size = cipher.tag_size();
            for len in 0..tag_size {
                let mut buf = alloc::vec![0u8; len];
                assert_eq!(
                    cipher.open_in_place(&mut buf, &nonce12, &[]),
                    Err(CryptoError::AuthenticationFailed)
                );
            }
        }
    }

    #[test]
    fn aes_siv_envelope_matches_direct_siv_across_empty_and_non_empty_nonce_aad() {
        let key: [u8; 32] = core::array::from_fn(|i| (i as u8).wrapping_mul(29).wrapping_add(0x07));
        let evp = EvpAeadCipher::new_aes_siv(&key).unwrap();
        let direct = AesSiv::new(&key).unwrap();

        type SivCase<'a> = (&'a [u8], &'a [u8], &'a [&'a [u8]]);
        let nonce: &[u8] = b"siv-envelope-nonce";
        let aad: &[u8] = b"siv-envelope-aad";
        let empty: &[u8] = b"";
        let cases: &[SivCase<'_>] = &[
            (&[], &[], &[]),
            (nonce, &[], &[empty, nonce]),
            (&[], aad, &[aad, empty]),
            (nonce, aad, &[aad, nonce]),
        ];
        let plaintexts: [&[u8]; 2] = [&[], b"aes-siv envelope boundary payload"];

        for plaintext in plaintexts {
            for &(n, ad, expected_aads) in cases {
                let mut evp_buf = plaintext.to_vec();
                let evp_tag = evp.seal_in_place_separate_tag(&mut evp_buf, n, ad).unwrap();

                let mut direct_buf = plaintext.to_vec();
                let direct_tag = direct
                    .seal_in_place(&mut direct_buf, expected_aads)
                    .unwrap();

                assert_eq!(evp_buf, direct_buf);
                assert_eq!(evp_tag.as_slice(), direct_tag.as_slice());

                evp.open_in_place_separate_tag(&mut evp_buf, &evp_tag, n, ad)
                    .unwrap();
                assert_eq!(evp_buf.as_slice(), plaintext);
            }
        }

        // Order of (nonce, additional_data) and presence of both components are authenticated.
        let pt = b"order-sensitive payload";
        let mut ct = pt.to_vec();
        let tag = evp.seal_in_place_separate_tag(&mut ct, nonce, aad).unwrap();

        let mut swapped = ct.clone();
        assert_eq!(
            evp.open_in_place_separate_tag(&mut swapped, &tag, aad, nonce),
            Err(CryptoError::AuthenticationFailed)
        );
        assert!(swapped.iter().all(|&b| b == 0));

        let mut dropped_aad = ct.clone();
        assert_eq!(
            evp.open_in_place_separate_tag(&mut dropped_aad, &tag, nonce, &[]),
            Err(CryptoError::AuthenticationFailed)
        );
        assert!(dropped_aad.iter().all(|&b| b == 0));

        let mut short_tag_buf = ct.clone();
        assert_eq!(
            evp.open_in_place_separate_tag(&mut short_tag_buf, &tag[..15], nonce, aad),
            Err(CryptoError::InvalidTagSize {
                expected: "16",
                actual: 15,
            })
        );
        assert_eq!(short_tag_buf, ct);
    }

    #[test]
    fn aes_siv_empty_nonce_and_empty_aad_do_not_collide() {
        let key = [0x42u8; 32];
        let evp = EvpAeadCipher::new_aes_siv(&key).unwrap();
        let pt = b"domain-separation-payload";
        let mut as_nonce = pt.to_vec();
        let mut as_aad = pt.to_vec();
        let tag_nonce = evp
            .seal_in_place_separate_tag(&mut as_nonce, b"X", b"")
            .unwrap();
        let tag_aad = evp
            .seal_in_place_separate_tag(&mut as_aad, b"", b"X")
            .unwrap();
        assert!(
            as_nonce != as_aad || tag_nonce != tag_aad,
            "(nonce=X, aad=empty) must not match (nonce=empty, aad=X)"
        );
    }
}
