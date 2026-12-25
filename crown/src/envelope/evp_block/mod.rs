mod block_mode;

#[cfg(test)]
mod tests;

#[cfg(feature = "legacy")]
use crate::block::anubis::Anubis;
use crate::block::aria::Aria;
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
use crate::block::safer::Safer;
use crate::block::serpent::Serpent;
#[cfg(feature = "legacy")]
use crate::block::skipjack::Skipjack;
use crate::block::sm4::Sm4;
use crate::block::BlockCipher;
use crate::modes::cbc::{CbcDecryptor, CbcEncryptor};
use crate::modes::BlockMode;
use crate::{block::aes::Aes, block::camellia::Camellia, block::twofish::Twofish, padding::Pkcs7};
#[cfg(feature = "legacy")]
use crate::{
    block::blowfish::Blowfish,
    block::cast5::Cast5,
    block::des::{Des, Desx, TripleDes},
    block::rc2::Rc2,
    block::rc5::Rc5,
    block::rc6::Rc6,
    block::tea::Tea,
    block::xtea::Xtea,
};
use crate::{
    error::{CryptoError, CryptoResult},
    padding::Padding,
};
use alloc::boxed::Box;
use block_mode::ErasedBlockMode;

pub struct EvpBlockCipher {
    cipher: ErasedBlockMode,
    padding: Box<dyn Padding>,
}

macro_rules! cbc_from_ciphers {
    ($enc:expr, $dec:expr, $iv:expr) => {{
        let enc = $enc;
        let dec = $dec;
        if $iv.len() != enc.block_size() {
            return Err(CryptoError::InvalidIvSize($iv.len()));
        }
        Self::new_impl(enc.to_cbc_enc($iv), dec.to_cbc_dec($iv), Box::new(Pkcs7))
    }};
}

macro_rules! impl_newer {
    (
        basic: [$($name:ident),* $(,)?],
        rounds: [$($rc:ident),* $(,)?]
    ) => {
        $(
            paste::paste! {
                pub fn [<new_ $name:lower _cbc>](key: &[u8], iv: &[u8]) -> CryptoResult<Self> {
                    cbc_from_ciphers!($name::new(key)?, $name::new(key)?, iv)
                }
            }
        )*
        $(
            paste::paste! {
                 pub fn [<new_ $rc:lower _cbc>](key: &[u8], iv: &[u8], rounds: Option<usize>) -> CryptoResult<Self> {
                    cbc_from_ciphers!($rc::new(key, rounds)?, $rc::new(key, rounds)?, iv)
                }
            }
        )*
    };
}

impl EvpBlockCipher {
    impl_newer!(
        basic: [Aes, Aria, Twofish, Sm4, Serpent],
        rounds: [Camellia]
    );

    fn new_impl(
        enc: impl BlockMode + Send + Sync + 'static,
        dec: impl BlockMode + Send + Sync + 'static,
        padding: Box<dyn Padding>,
    ) -> CryptoResult<Self> {
        Ok(EvpBlockCipher {
            cipher: ErasedBlockMode::new_cbc(enc, dec),
            padding,
        })
    }

    pub fn set_padding(&mut self, padding: Box<dyn Padding>) {
        self.padding = padding;
    }

    fn block_size(&self) -> usize {
        self.cipher.block_size()
    }

    /// Encrypts the input data with padding
    ///
    /// ```svgbob
    /// |<------------ inout ----------->|
    /// +----------------+---------+-----+
    /// |   plaintext    | padding |     |
    /// +----------------+---------+-----+
    /// |<------- returns -------->|
    /// ```
    ///
    pub fn encrypt(&mut self, inout: &mut [u8], pos: usize) -> CryptoResult<usize> {
        let mut end = pos.div_ceil(self.block_size()) * self.block_size();

        let start = (pos / self.block_size()) * self.block_size();
        if start == end {
            end = start + self.block_size();
        }
        if end > inout.len() {
            return Err(CryptoError::InvalidLength);
        }
        self.padding.pad(&mut inout[start..end], pos - start);
        self.cipher.encrypt(&mut inout[..end]);

        Ok(end)
    }

    /// Decrypts the input data with padding
    ///
    /// ```svgbob
    /// |<------- inout ---------->|
    /// +----------------+---------+
    /// |   plaintext    | padding |
    /// +----------------+---------+
    /// |<-- returns --->|
    /// ```
    ///
    pub fn decrypt(&mut self, inout: &mut [u8]) -> CryptoResult<usize> {
        if !inout.len().is_multiple_of(self.block_size()) {
            return Err(CryptoError::InvalidLength);
        }

        self.cipher.decrypt(inout);
        let start = inout.len() - self.block_size();
        let end = inout.len();

        let new_array = self.padding.unpad(&inout[start..end])?;
        let len = new_array.len();

        Ok(start + len)
    }

    #[cfg(feature = "alloc")]
    pub fn encrypt_alloc(&mut self, inout: &mut alloc::vec::Vec<u8>) -> CryptoResult<()> {
        let pos = inout.len();
        let mut len = inout.len().div_ceil(self.block_size()) * self.block_size();
        if pos == len {
            len += self.block_size();
        }
        #[cfg(debug_assertions)]
        assert!(len > pos);

        inout.resize(len, 0);
        self.encrypt(inout, pos).unwrap();
        Ok(())
    }

    #[cfg(feature = "alloc")]
    pub fn decrypt_alloc(&mut self, inout: &mut alloc::vec::Vec<u8>) -> CryptoResult<()> {
        let len = self.decrypt(inout)?;
        inout.truncate(len);
        Ok(())
    }
}

#[cfg(feature = "legacy")]
impl EvpBlockCipher {
    impl_newer!(
        basic: [Blowfish, Cast5, Des, TripleDes, Tea, Xtea, Idea, Rc6, Skipjack, Kasumi, Kseed, Anubis, Noekeon, Khazad],
        rounds: [Rc2, Rc5, Multi2]
    );

    pub fn new_safer_k64_cbc(key: &[u8], iv: &[u8], rounds: u8) -> CryptoResult<Self> {
        cbc_from_ciphers!(
            Safer::new_k64(key, rounds)?,
            Safer::new_k64(key, rounds)?,
            iv
        )
    }

    pub fn new_safer_sk64_cbc(key: &[u8], iv: &[u8], rounds: u8) -> CryptoResult<Self> {
        cbc_from_ciphers!(
            Safer::new_sk64(key, rounds)?,
            Safer::new_sk64(key, rounds)?,
            iv
        )
    }

    pub fn new_safer_k128_cbc(key: &[u8], iv: &[u8], rounds: u8) -> CryptoResult<Self> {
        cbc_from_ciphers!(
            Safer::new_k128(key, rounds)?,
            Safer::new_k128(key, rounds)?,
            iv
        )
    }

    pub fn new_safer_sk128_cbc(key: &[u8], iv: &[u8], rounds: u8) -> CryptoResult<Self> {
        cbc_from_ciphers!(
            Safer::new_sk128(key, rounds)?,
            Safer::new_sk128(key, rounds)?,
            iv
        )
    }

    /// DES-X CBC. Key is 24 bytes: k1 (8) || k2 (8) || DES key (8).
    pub fn new_desx_cbc(key: &[u8], iv: &[u8]) -> CryptoResult<Self> {
        if key.len() != 24 {
            return Err(CryptoError::InvalidKeySize {
                expected: "24",
                actual: key.len(),
            });
        }
        let mut k1 = [0u8; 8];
        let mut k2 = [0u8; 8];
        let mut dk = [0u8; 8];
        k1.copy_from_slice(&key[0..8]);
        k2.copy_from_slice(&key[8..16]);
        dk.copy_from_slice(&key[16..24]);
        let enc = Desx::new(&k1, &k2, &dk)?;
        let dec = Desx::new(&k1, &k2, &dk)?;
        cbc_from_ciphers!(enc, dec, iv)
    }
}
