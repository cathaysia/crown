//! Cipher block chaining (CBC) mode.
//!
//! CBC provides confidentiality by xoring (chaining) each plaintext block
//! with the previous ciphertext block before applying the block cipher.
//!
//! See NIST SP 800-38A, pp 10-11

#[cfg(test)]
mod tests;

mod decrypter;
pub use decrypter::CbcDecryptor;

mod encryptor;
pub use encryptor::CbcEncryptor;

pub use crate::block::aes::cbc::{AesCbcDecryptor, AesCbcEncryptor};

use crate::block::{BlockCipher, BlockCipherMarker, MAX_BLOCK_SIZE};
use crate::error::{CryptoError, CryptoResult};
use crate::modes::{BlockDecryptor, BlockEncryptor};
use zeroize::Zeroize;

/// Conversion trait for turning a block cipher into CBC encryptor / decryptor
/// modes.
pub trait Cbc: Sized {
    /// Concrete encrypting block mode type.
    type Encryptor: BlockEncryptor + Send + Sync + 'static;
    /// Concrete decrypting block mode type.
    type Decryptor: BlockDecryptor + Send + Sync + 'static;

    /// Creates a new CBC encryptor with the given initialization vector.
    ///
    /// Returns [`CryptoError::InvalidIvSize`] if `iv.len()` does not match the
    /// cipher's block size.
    fn to_cbc_enc(self, iv: &[u8]) -> CryptoResult<Self::Encryptor>;

    /// Creates a new CBC decryptor with the given initialization vector.
    ///
    /// Returns [`CryptoError::InvalidIvSize`] if `iv.len()` does not match the
    /// cipher's block size.
    fn to_cbc_dec(self, iv: &[u8]) -> CryptoResult<Self::Decryptor>;
}

/// Marker trait for block ciphers using the generic CBC implementation.
pub trait CbcMarker {}
impl<T: BlockCipherMarker> CbcMarker for T {}

impl Cbc for crate::block::aes::Aes {
    type Encryptor = AesCbcEncryptor;
    type Decryptor = AesCbcDecryptor;

    fn to_cbc_enc(self, iv: &[u8]) -> CryptoResult<Self::Encryptor> {
        AesCbcEncryptor::from_cipher(self, iv)
    }

    fn to_cbc_dec(self, iv: &[u8]) -> CryptoResult<Self::Decryptor> {
        AesCbcDecryptor::from_cipher(self, iv)
    }
}

impl<B> Cbc for B
where
    B: BlockCipher + CbcMarker + Send + Sync + 'static,
{
    type Encryptor = CbcEncryptor<B>;
    type Decryptor = CbcDecryptor<B>;

    fn to_cbc_enc(self, iv: &[u8]) -> CryptoResult<Self::Encryptor> {
        CbcEncryptor::new(self, iv)
    }

    fn to_cbc_dec(self, iv: &[u8]) -> CryptoResult<Self::Decryptor> {
        CbcDecryptor::new(self, iv)
    }
}

/// CBC mode internal state.
struct CbcImpl<B: BlockCipher> {
    b: B,
    block_size: usize,
    iv: [u8; MAX_BLOCK_SIZE],
    tmp: [u8; MAX_BLOCK_SIZE],
}

impl<B: BlockCipher> CbcImpl<B> {
    fn new(b: B, iv: &[u8]) -> CryptoResult<Self> {
        let block_size = b.block_size();
        if block_size == 0 || block_size > MAX_BLOCK_SIZE {
            return Err(CryptoError::InvalidBlockSize(block_size));
        }
        if iv.len() != block_size {
            return Err(CryptoError::InvalidIvSize(iv.len()));
        }
        let mut iv_buf = [0u8; MAX_BLOCK_SIZE];
        iv_buf[..block_size].copy_from_slice(iv);
        Ok(Self {
            b,
            block_size,
            iv: iv_buf,
            tmp: [0u8; MAX_BLOCK_SIZE],
        })
    }
}

impl<B: BlockCipher> Zeroize for CbcImpl<B> {
    fn zeroize(&mut self) {
        self.iv.zeroize();
        self.tmp.zeroize();
        self.block_size.zeroize();
    }
}

impl<B: BlockCipher> Drop for CbcImpl<B> {
    fn drop(&mut self) {
        self.zeroize();
    }
}

#[cfg(test)]
mod zeroize_tests {
    use super::*;
    use crate::block::sm4::Sm4;

    #[test]
    fn cbc_encryptor_and_decryptor_zeroize_clears_iv_and_tmp() {
        let key = [0x11u8; 16];
        let iv = [0x22u8; 16];
        let mut buf = [0x33u8; 32];

        let mut enc = CbcEncryptor::new(Sm4::new(&key).unwrap(), &iv).unwrap();
        enc.encrypt(&mut buf).unwrap();
        assert!(enc.0.iv.iter().any(|&b| b != 0));
        assert_eq!(enc.0.block_size, 16);

        enc.zeroize();
        assert_eq!(enc.0.iv, [0u8; MAX_BLOCK_SIZE]);
        assert_eq!(enc.0.block_size, 0);

        let mut dec = CbcDecryptor::new(Sm4::new(&key).unwrap(), &iv).unwrap();
        dec.decrypt(&mut buf).unwrap();
        // CbcDecryptor::decrypt swaps the old IV into tmp and must scrub it.
        assert_eq!(dec.0.tmp, [0u8; MAX_BLOCK_SIZE]);
        assert!(dec.0.iv[..16].iter().any(|&b| b != 0));
        assert_eq!(dec.0.block_size, 16);

        // Populate tmp with non-zero bytes to verify CbcDecryptor::zeroize clears it too.
        dec.0.tmp[..16].copy_from_slice(&[0xaa; 16]);
        assert!(dec.0.tmp.iter().any(|&b| b != 0));

        dec.zeroize();
        assert_eq!(dec.0.iv, [0u8; MAX_BLOCK_SIZE]);
        assert_eq!(dec.0.tmp, [0u8; MAX_BLOCK_SIZE]);
        assert_eq!(dec.0.block_size, 0);
    }
}
