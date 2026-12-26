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
#[cfg(feature = "legacy")]
use crate::modes::cfb::Cfb;
use crate::modes::ctr::Ctr;
#[cfg(feature = "legacy")]
use crate::modes::ofb::Ofb;
use crate::stream::chacha20::Chacha20;
#[cfg(feature = "legacy")]
use crate::stream::rabbit::Rabbit;
#[cfg(feature = "legacy")]
use crate::stream::rc4::Rc4;
use crate::stream::salsa20::Salsa20;
#[cfg(feature = "legacy")]
use crate::stream::sober128::Sober128;
#[cfg(feature = "legacy")]
use crate::stream::sosemanuk::Sosemanuk;
use crate::{error::CryptoResult, stream::StreamCipher};
use alloc::boxed::Box;

trait EvpStreamInner: Send + Sync {
    fn encrypt(&mut self, inout: &mut [u8]) -> CryptoResult<()>;
    fn decrypt(&mut self, inout: &mut [u8]) -> CryptoResult<()>;
}

pub struct EvpStreamCipher(Box<dyn EvpStreamInner>);

macro_rules! impl_ctr_cipher {
    (
        basic: [$($basic:ident),* $(,)?],
        rounds: [$($rc:ident),* $(,)?] $(,)?
    ) => {
        $(
            paste::paste! {
                pub fn [<new_ $basic:lower _ctr>](key: &[u8], iv: &[u8]) -> CryptoResult<Self> {
                    Self::new_impl($basic::new(key)?.to_ctr(iv)?)
                }
            }
        )*
        $(
            paste::paste! {
                pub fn [<new_ $rc:lower _ctr>](key: &[u8], iv: &[u8], rounds: Option<usize>) -> CryptoResult<Self> {
                    Self::new_impl($rc::new(key, rounds)?.to_ctr(iv)?)
                }
            }
        )*
    };
}

#[cfg(feature = "legacy")]
macro_rules! impl_legacy_feedback_cipher {
    (
        basic: [$($basic:ident),* $(,)?],
        rounds: [$($rc:ident),* $(,)?] $(,)?
    ) => {
        $(
            paste::paste! {
                pub fn [<new_ $basic:lower _cfb>](key: &[u8], iv: &[u8]) -> CryptoResult<Self> {
                    Self::new_cfb_mode(
                        $basic::new(key)?.to_cfb_encryptor(iv)?,
                        $basic::new(key)?.to_cfb_decryptor(iv)?,
                    )
                }

                pub fn [<new_ $basic:lower _ofb>](key: &[u8], iv: &[u8]) -> CryptoResult<Self> {
                    Self::new_impl($basic::new(key)?.to_ofb(iv)?)
                }
            }
        )*
        $(
            paste::paste! {
                pub fn [<new_ $rc:lower _cfb>](key: &[u8], iv: &[u8], rounds: Option<usize>) -> CryptoResult<Self> {
                    Self::new_cfb_mode(
                        $rc::new(key, rounds)?.to_cfb_encryptor(iv)?,
                        $rc::new(key, rounds)?.to_cfb_decryptor(iv)?,
                    )
                }

                pub fn [<new_ $rc:lower _ofb>](key: &[u8], iv: &[u8], rounds: Option<usize>) -> CryptoResult<Self> {
                    Self::new_impl($rc::new(key, rounds)?.to_ofb(iv)?)
                }
            }
        )*
    };
}

impl EvpStreamCipher {
    impl_ctr_cipher!(
        basic: [Aes, Aria, Twofish, Sm4, Serpent],
        rounds: [Camellia],
    );

    pub fn new_salsa20(key: &[u8], iv: &[u8]) -> CryptoResult<Self> {
        Self::new_impl(Salsa20::new(key, iv)?)
    }

    pub fn new_chacha20(key: &[u8], iv: &[u8]) -> CryptoResult<Self> {
        Self::new_impl(Chacha20::new(key, iv)?)
    }

    fn new_impl(stream_cipher: impl StreamCipher + Send + Sync + 'static) -> CryptoResult<Self> {
        struct Wrapper<T>(T);

        impl<T> EvpStreamInner for Wrapper<T>
        where
            T: StreamCipher + Send + Sync + 'static,
        {
            fn encrypt(&mut self, inout: &mut [u8]) -> CryptoResult<()> {
                self.0.apply_keystream(inout)
            }
            fn decrypt(&mut self, inout: &mut [u8]) -> CryptoResult<()> {
                self.0.apply_keystream(inout)
            }
        }
        Ok(Self(Box::new(Wrapper(stream_cipher))))
    }

    pub fn encrypt(&mut self, inout: &mut [u8]) -> CryptoResult<()> {
        self.0.encrypt(inout)
    }

    pub fn decrypt(&mut self, inout: &mut [u8]) -> CryptoResult<()> {
        self.0.decrypt(inout)
    }
}

#[cfg(feature = "legacy")]
impl EvpStreamCipher {
    impl_ctr_cipher!(
        basic: [Blowfish, Cast5, Des, TripleDes, Tea, Xtea, Idea, Rc6, Skipjack, Kasumi, Kseed, Anubis, Noekeon, Khazad],
        rounds: [Rc2, Rc5, Multi2],
    );

    impl_legacy_feedback_cipher!(
        basic: [Aes, Aria, Blowfish, Cast5, Des, TripleDes, Tea, Twofish, Xtea, Idea, Rc6, Sm4, Skipjack, Kasumi, Kseed, Anubis, Noekeon, Khazad, Serpent],
        rounds: [Rc2, Rc5, Camellia, Multi2],
    );

    pub fn new_rc4(key: &[u8]) -> CryptoResult<Self> {
        Self::new_impl(Rc4::new(key)?)
    }

    pub fn new_rabbit(key: &[u8], iv: &[u8]) -> CryptoResult<Self> {
        let iv = if iv.is_empty() { None } else { Some(iv) };
        Self::new_impl(Rabbit::new(key, iv)?)
    }

    pub fn new_sosemanuk(key: &[u8], iv: &[u8]) -> CryptoResult<Self> {
        let mut cipher = Sosemanuk::new(key)?;
        cipher.set_iv(iv)?;
        Self::new_impl(cipher)
    }

    pub fn new_sober128(key: &[u8], iv: &[u8]) -> CryptoResult<Self> {
        let mut cipher = Sober128::new(key)?;
        cipher.set_iv(iv)?;
        Self::new_impl(cipher)
    }

    fn new_cfb_mode(
        encryptoer: impl StreamCipher + Send + Sync + 'static,
        decryptoer: impl StreamCipher + Send + Sync + 'static,
    ) -> CryptoResult<Self> {
        struct Wrapper<A, B> {
            encryptoer: A,
            decryptoer: B,
        }
        impl<A, B> EvpStreamInner for Wrapper<A, B>
        where
            A: StreamCipher + Send + Sync + 'static,
            B: StreamCipher + Send + Sync + 'static,
        {
            fn encrypt(&mut self, inout: &mut [u8]) -> CryptoResult<()> {
                self.encryptoer.apply_keystream(inout)
            }
            fn decrypt(&mut self, inout: &mut [u8]) -> CryptoResult<()> {
                self.decryptoer.apply_keystream(inout)
            }
        }

        Ok(Self(Box::new(Wrapper {
            encryptoer,
            decryptoer,
        })))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_evp_chacha20() {
        let key = hex::decode("2be077349f80bf45faa1f427e81d90dbdc90a1d8d4212c1dacf2bd870000bfdf")
            .unwrap();
        let nonce = hex::decode("ddfa69041ecc3feeb077cf45").unwrap();
        let pt = hex::decode("23dbad0780").unwrap();
        let expected = hex::decode("415a3e498d").unwrap();

        let mut enc = EvpStreamCipher::new_chacha20(&key, &nonce).unwrap();
        let mut buf = pt.clone();
        enc.encrypt(&mut buf).unwrap();
        assert_eq!(buf, expected);

        let mut dec = EvpStreamCipher::new_chacha20(&key, &nonce).unwrap();
        dec.decrypt(&mut buf).unwrap();
        assert_eq!(buf, pt);
    }

    #[test]
    fn test_evp_salsa20() {
        let key = b"this is 32-byte key for xsalsa20";
        let nonce = b"24-byte nonce for xsalsa";
        let pt = b"Hello world!";
        let expected = [
            0x00, 0x2d, 0x45, 0x13, 0x84, 0x3f, 0xc2, 0x40, 0xc4, 0x01, 0xe5, 0x41,
        ];

        let mut enc = EvpStreamCipher::new_salsa20(key, nonce).unwrap();
        let mut buf = *pt;
        enc.encrypt(&mut buf).unwrap();
        assert_eq!(buf, expected);

        let mut dec = EvpStreamCipher::new_salsa20(key, nonce).unwrap();
        dec.decrypt(&mut buf).unwrap();
        assert_eq!(&buf, pt);
    }

    #[test]
    fn test_evp_aes_ctr() {
        // NIST SP 800-38A F.5.1 AES-128-CTR (first two blocks).
        let key = hex::decode("2b7e151628aed2a6abf7158809cf4f3c").unwrap();
        let iv = hex::decode("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff").unwrap();
        let pt = hex::decode("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51")
            .unwrap();
        let expected =
            hex::decode("874d6191b620e3261bef6864990db6ce9806f66b7970fdff8617187bb9fffdff")
                .unwrap();

        let mut enc = EvpStreamCipher::new_aes_ctr(&key, &iv).unwrap();
        let mut buf = pt.clone();
        enc.encrypt(&mut buf).unwrap();
        assert_eq!(buf, expected);

        let mut dec = EvpStreamCipher::new_aes_ctr(&key, &iv).unwrap();
        dec.decrypt(&mut buf).unwrap();
        assert_eq!(buf, pt);
    }

    #[cfg(feature = "legacy")]
    #[test]
    fn test_evp_rabbit() {
        let key = [0u8; 16];
        let iv = [0u8; 8];
        let mut cipher = EvpStreamCipher::new_rabbit(&key, &iv).unwrap();
        let mut data = [0u8; 32];
        cipher.encrypt(&mut data).unwrap();

        let expected = [
            0xED, 0xB7, 0x05, 0x67, 0x37, 0x5D, 0xCD, 0x7C, 0xD8, 0x95, 0x54, 0xF8, 0x5E, 0x27,
            0xA7, 0xC6, 0x8D, 0x4A, 0xDC, 0x70, 0x32, 0x29, 0x8F, 0x7B, 0xD4, 0xEF, 0xF5, 0x04,
            0xAC, 0xA6, 0x29, 0x5F,
        ];
        assert_eq!(data, expected);
    }

    #[cfg(feature = "legacy")]
    #[test]
    fn test_evp_sober128() {
        let key = hex::decode("74657374206b65792031323862697473").unwrap();
        let iv = hex::decode("00000000").unwrap();
        let mut cipher = EvpStreamCipher::new_sober128(&key, &iv).unwrap();
        let mut data = [0u8; 20];
        cipher.encrypt(&mut data).unwrap();

        let expected = hex::decode("43500ccf89919f1daa377495f4b458c240378bbb").unwrap();
        assert_eq!(data.as_slice(), expected.as_slice());
    }
}
