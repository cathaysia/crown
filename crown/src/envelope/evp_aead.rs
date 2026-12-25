use crate::aead::ascon::AsconAead128;
use crate::aead::ccm::Ccm;
use crate::aead::eax::Eax;
use crate::aead::gcm::Gcm;
use crate::aead::gcm_siv::AesGcmSiv;
use crate::aead::ocb3::Ocb3;
use crate::aead::siv::AesSiv;
use crate::block::aes::Aes;
#[cfg(feature = "legacy")]
use crate::block::anubis::Anubis;
use crate::block::aria::Aria;
#[cfg(feature = "legacy")]
use crate::block::blowfish::Blowfish;
use crate::block::camellia::Camellia;
#[cfg(feature = "legacy")]
use crate::block::cast5::Cast5;
#[cfg(feature = "legacy")]
use crate::block::des::Des;
#[cfg(feature = "legacy")]
use crate::block::des::TripleDes;
#[cfg(feature = "legacy")]
use crate::block::idea::Idea;
#[cfg(feature = "legacy")]
use crate::block::kasumi::Kasumi;
#[cfg(feature = "legacy")]
use crate::block::khazad::Khazad;
#[cfg(feature = "legacy")]
use crate::block::kseed::Kseed;
#[cfg(feature = "legacy")]
use crate::block::multi2::Multi2;
#[cfg(feature = "legacy")]
use crate::block::noekeon::Noekeon;
#[cfg(feature = "legacy")]
use crate::block::rc2::Rc2;
#[cfg(feature = "legacy")]
use crate::block::rc5::Rc5;
#[cfg(feature = "legacy")]
use crate::block::rc6::Rc6;
use crate::block::serpent::Serpent;
#[cfg(feature = "legacy")]
use crate::block::skipjack::Skipjack;
use crate::block::sm4::Sm4;
#[cfg(feature = "legacy")]
use crate::block::tea::Tea;
use crate::block::twofish::Twofish;
#[cfg(feature = "legacy")]
use crate::block::xtea::Xtea;
use crate::{
    aead::Aead,
    error::{CryptoError, CryptoResult},
};
use alloc::boxed::Box;
use alloc::vec::Vec;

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

pub struct EvpAeadCipher(Box<dyn ErasedAeadInner>);

macro_rules! impl_aead_cipher {
    (
        basic: [$($basic:ident),* $(,)?],
        rounds: [$($rc:ident),* $(,)?],
        special: [$($special:ident),* $(,)?] $(,)?
    ) => {
        $(
            paste::paste! {
                pub fn [<new_ $basic:lower _gcm>](key: &[u8]) -> CryptoResult<Self> {
                    Ok(Self::new_impl($basic::new(key)?.to_gcm()?))
                }
                pub fn [<new_ $basic:lower _ocb3>]<const TAG_SIZE: usize, const NONCE_SIZE: usize>(key: &[u8]) -> CryptoResult<Self> {
                    Ok(Self::new_impl($basic::new(key)?.to_ocb3::<TAG_SIZE, NONCE_SIZE>()?))
                }
                pub fn [<new_ $basic:lower _ccm>]<const TAG_SIZE: usize, const NONCE_SIZE: usize>(key: &[u8]) -> CryptoResult<Self> {
                    Ok(Self::new_impl($basic::new(key)?.to_ccm::<TAG_SIZE, NONCE_SIZE>()?))
                }
                pub fn [<new_ $basic:lower _eax>]<const TAG_SIZE: usize>(key: &[u8], nonce_size: usize) -> CryptoResult<Self> {
                    Ok(Self::new_impl($basic::new(key)?.to_eax::<TAG_SIZE>(nonce_size)?))
                }
            }
        )*
        $(
            paste::paste! {
                pub fn [<new_ $rc:lower _gcm>](key: &[u8], rounds: Option<usize>) -> CryptoResult<Self> {
                    Ok(Self::new_impl($rc::new(key, rounds)?.to_gcm()?))
                }
                pub fn [<new_ $rc:lower _ccm>]<const TAG_SIZE: usize, const NONCE_SIZE: usize>(key: &[u8], rounds: Option<usize>) -> CryptoResult<Self> {
                    Ok(Self::new_impl($rc::new(key, rounds)?.to_ccm::<TAG_SIZE, NONCE_SIZE>()?))
                }
                pub fn [<new_ $rc:lower _eax>]<const TAG_SIZE: usize>(key: &[u8], nonce_size: usize, rounds: Option<usize>) -> CryptoResult<Self> {
                    Ok(Self::new_impl($rc::new(key, rounds)?.to_eax::<TAG_SIZE>(nonce_size)?))
                }
            }
        )*
        $(
            impl_aead_cipher!(@special $special);
        )*
    };
    (@special chacha20_poly1305) => {
        pub fn new_chacha20_poly1305(key: &[u8]) -> CryptoResult<Self> {
            Ok(Self::new_impl(crate::aead::chacha20poly1305::ChaCha20Poly1305::new(key)?))
        }
    };
    (@special xchacha20_poly1305) => {
        pub fn new_xchacha20_poly1305(key: &[u8]) -> CryptoResult<Self> {
            Ok(Self::new_impl(crate::aead::chacha20poly1305::XChaCha20Poly1305::new(key)?))
        }
    };
    (@special aes_gcm_siv) => {
        pub fn new_aes_gcm_siv(key: &[u8]) -> CryptoResult<Self> {
            Ok(Self::new_impl(AesGcmSiv::new(key)?))
        }
    };
    (@special ascon_aead128) => {
        pub fn new_ascon_aead128(key: &[u8]) -> CryptoResult<Self> {
            if key.len() != 16 {
                return Err(crate::error::CryptoError::InvalidKeySize {
                    expected: "16",
                    actual: key.len(),
                });
            }
            let mut k = [0u8; 16];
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
    impl_aead_cipher!(
        basic: [Aes, Aria, Twofish, Sm4, Serpent],
        rounds: [Camellia],
        special: [chacha20_poly1305, xchacha20_poly1305, aes_gcm_siv, ascon_aead128, aes_siv],
    );

    fn new_impl<const N: usize>(aead: impl Aead<N> + Send + Sync + 'static) -> Self {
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
                let mut aads = [&[][..]; 2];
                let mut n = 0;
                if !nonce.is_empty() {
                    aads[n] = nonce;
                    n += 1;
                }
                if !additional_data.is_empty() {
                    aads[n] = additional_data;
                    n += 1;
                }
                self.0.open_in_place(inout, tag, &aads[..n])
            }

            fn seal_in_place_separate_tag(
                &self,
                inout: &mut [u8],
                nonce: &[u8],
                additional_data: &[u8],
            ) -> CryptoResult<Vec<u8>> {
                let mut aads = [&[][..]; 2];
                let mut n = 0;
                if !nonce.is_empty() {
                    aads[n] = nonce;
                    n += 1;
                }
                if !additional_data.is_empty() {
                    aads[n] = additional_data;
                    n += 1;
                }
                let tag = self.0.seal_in_place(inout, &aads[..n])?;
                Ok(tag.to_vec())
            }
        }

        Self(Box::new(SivWrapper(siv)))
    }

    pub fn nonce_size(&self) -> usize {
        self.0.nonce_size()
    }

    pub fn tag_size(&self) -> usize {
        self.0.tag_size()
    }

    pub fn seal_in_place_separate_tag(
        &self,
        inout: &mut [u8],
        nonce: &[u8],
        additional_data: &[u8],
    ) -> CryptoResult<Vec<u8>> {
        self.0
            .seal_in_place_separate_tag(inout, nonce, additional_data)
    }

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

#[cfg(feature = "legacy")]
impl EvpAeadCipher {
    impl_aead_cipher!(
        basic: [Blowfish, Cast5, Des, TripleDes, Tea, Xtea, Idea, Rc6, Skipjack, Kasumi, Kseed, Anubis, Noekeon, Khazad],
        rounds: [Rc2, Rc5, Multi2],
        special: [],
    );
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

        let nonce: &[u8] = b"siv-envelope-nonce";
        let aad: &[u8] = b"siv-envelope-aad";
        let cases: &[(&[u8], &[u8], &[&[u8]])] = &[
            (&[], &[], &[]),
            (nonce, &[], &[nonce]),
            (&[], aad, &[aad]),
            (nonce, aad, &[nonce, aad]),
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
}
