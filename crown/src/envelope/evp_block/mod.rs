mod block_mode;

#[cfg(test)]
mod tests;

use crate::block::aria::Aria;
use crate::block::serpent::Serpent;
use crate::block::sm4::Sm4;
use crate::modes::cbc::Cbc;
use crate::modes::{BlockDecryptor, BlockEncryptor};
use crate::{block::aes::Aes, block::camellia::Camellia, block::twofish::Twofish, padding::Pkcs7};
use crate::{
    error::{CryptoError, CryptoResult},
    padding::Padding,
};
use alloc::boxed::Box;
use block_mode::ErasedBlockMode;
use zeroize::Zeroize;

/// Type-erased padded block-mode cipher supporting runtime algorithm selection.
pub struct EvpBlockCipher {
    cipher: ErasedBlockMode,
    padding: Box<dyn Padding>,
}

impl core::fmt::Debug for EvpBlockCipher {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("EvpBlockCipher")
            .field("block_size", &self.block_size())
            .finish_non_exhaustive()
    }
}

macro_rules! cbc_from_ciphers {
    ($enc:expr, $dec:expr, $iv:expr) => {{
        let enc = $enc;
        let dec = $dec;
        Self::new_impl(enc.to_cbc_enc($iv)?, dec.to_cbc_dec($iv)?, Box::new(Pkcs7))
    }};
}

macro_rules! impl_newer {
    (
        basic: [$(($fn_name:ident, $name:ident)),* $(,)?],
        rounds: [$(($rc_fn_name:ident, $rc:ident)),* $(,)?]
    ) => {
        $(
            /// Create a PKCS#7-padded CBC cipher instance with `key` and `iv`.
            pub fn $fn_name(key: &[u8], iv: &[u8]) -> CryptoResult<Self> {
                cbc_from_ciphers!($name::new(key)?, $name::new(key)?, iv)
            }
        )*
        $(
            /// Create a PKCS#7-padded CBC cipher instance with `key`, `iv`, and optional round count.
            pub fn $rc_fn_name(key: &[u8], iv: &[u8], rounds: Option<usize>) -> CryptoResult<Self> {
                cbc_from_ciphers!($rc::new(key, rounds)?, $rc::new(key, rounds)?, iv)
            }
        )*
    };
}

impl EvpBlockCipher {
    impl_newer!(
        basic: [
            (new_aes_cbc, Aes),
            (new_aria_cbc, Aria),
            (new_twofish_cbc, Twofish),
            (new_sm4_cbc, Sm4),
            (new_serpent_cbc, Serpent),
        ],
        rounds: [
            (new_camellia_cbc, Camellia),
        ]
    );

    pub(crate) fn new_impl(
        enc: impl BlockEncryptor + Send + Sync + 'static,
        dec: impl BlockDecryptor + Send + Sync + 'static,
        padding: Box<dyn Padding>,
    ) -> CryptoResult<Self> {
        Ok(EvpBlockCipher {
            cipher: ErasedBlockMode::new_cbc(enc, dec),
            padding,
        })
    }

    /// Replace the active padding scheme (defaults to [`Pkcs7`]).
    pub fn set_padding(&mut self, padding: Box<dyn Padding>) {
        self.padding = padding;
    }

    /// Return the underlying block size in bytes.
    pub fn block_size(&self) -> usize {
        self.cipher.block_size()
    }

    /// Encrypts the input data with padding
    ///
    /// ```text
    /// |<------------ inout ----------->|
    /// +----------------+---------+-----+
    /// |   plaintext    | padding |     |
    /// +----------------+---------+-----+
    /// |<------- returns -------->|
    /// ```
    ///
    pub fn encrypt(&mut self, inout: &mut [u8], pos: usize) -> CryptoResult<usize> {
        let bs = self.block_size();
        if bs == 0 {
            return Err(CryptoError::InvalidBlockSize(0));
        }
        if pos > inout.len() {
            return Err(CryptoError::InvalidLength);
        }
        let mut end = pos.div_ceil(bs) * bs;

        let start = (pos / bs) * bs;
        if start == end {
            end = start + bs;
        }
        if end > inout.len() {
            return Err(CryptoError::InvalidLength);
        }
        self.padding.pad(&mut inout[start..end], pos - start)?;
        self.cipher.encrypt(&mut inout[..end])?;

        Ok(end)
    }

    /// Decrypts the input data with padding
    ///
    /// ```text
    /// |<------- inout ---------->|
    /// +----------------+---------+
    /// |   plaintext    | padding |
    /// +----------------+---------+
    /// |<-- returns --->|
    /// ```
    ///
    pub fn decrypt(&mut self, inout: &mut [u8]) -> CryptoResult<usize> {
        let bs = self.block_size();
        if bs == 0 {
            return Err(CryptoError::InvalidBlockSize(0));
        }
        if inout.is_empty() || !inout.len().is_multiple_of(bs) {
            return Err(CryptoError::InvalidLength);
        }

        self.cipher.decrypt(inout)?;
        let start = inout.len() - bs;
        let end = inout.len();

        let new_array = match self.padding.unpad(&inout[start..end]) {
            Ok(unpadded) => unpadded,
            Err(err) => {
                inout.zeroize();
                return Err(err);
            }
        };
        let len = new_array.len();

        Ok(start + len)
    }

    /// Append padding to `inout` and encrypt it in place.
    #[cfg(feature = "alloc")]
    #[cfg_attr(docsrs, doc(cfg(feature = "alloc")))]
    pub fn encrypt_alloc(&mut self, inout: &mut alloc::vec::Vec<u8>) -> CryptoResult<()> {
        let bs = self.block_size();
        if bs == 0 {
            return Err(CryptoError::InvalidBlockSize(0));
        }
        let pos = inout.len();
        let mut len = inout.len().div_ceil(bs) * bs;
        if pos == len {
            len += bs;
        }
        #[cfg(debug_assertions)]
        assert!(len > pos);

        inout.resize(len, 0);
        self.encrypt(inout, pos)?;
        Ok(())
    }

    /// Decrypt `inout` in place and truncate the verified padding bytes.
    #[cfg(feature = "alloc")]
    #[cfg_attr(docsrs, doc(cfg(feature = "alloc")))]
    pub fn decrypt_alloc(&mut self, inout: &mut alloc::vec::Vec<u8>) -> CryptoResult<()> {
        let len = self.decrypt(inout)?;
        inout.truncate(len);
        Ok(())
    }
}
