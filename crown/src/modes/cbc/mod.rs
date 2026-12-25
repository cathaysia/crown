//! Cipher block chaining (CBC) mode.
//!
//! CBC provides confidentiality by xoring (chaining) each plaintext block
//! with the previous ciphertext block before applying the block cipher.
//!
//! See NIST SP 800-38A, pp 10-11

#[cfg(test)]
mod tests;

mod decrypter;
pub use decrypter::*;

mod encryptor;
pub use encryptor::*;

use crate::block::BlockCipher;
use alloc::vec;
use alloc::vec::Vec;
use zeroize::Zeroize;

/// CBC mode structure
struct CbcImpl<B: BlockCipher> {
    b: B,
    block_size: usize,
    iv: Vec<u8>,
    tmp: Vec<u8>,
}

impl<B: BlockCipher> CbcImpl<B> {
    fn new(b: B, iv: &[u8]) -> Self {
        let block_size = b.block_size();
        Self {
            b,
            block_size,
            iv: iv.to_vec(),
            tmp: vec![0u8; block_size],
        }
    }
}

impl<B: BlockCipher> Zeroize for CbcImpl<B> {
    fn zeroize(&mut self) {
        self.iv.as_mut_slice().zeroize();
        self.tmp.as_mut_slice().zeroize();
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
    use crate::modes::BlockMode;

    #[test]
    fn cbc_encryptor_and_decryptor_zeroize_clears_iv_and_tmp() {
        let key = [0x11u8; 16];
        let iv = [0x22u8; 16];
        let mut buf = [0x33u8; 32];

        let mut enc = CbcEncryptorImpl(CbcImpl::new(Sm4::new(&key).unwrap(), &iv));
        enc.encrypt(&mut buf);
        assert!(enc.0.iv.iter().any(|&b| b != 0));
        assert_eq!(enc.0.block_size, 16);

        enc.zeroize();
        assert_eq!(enc.0.iv, alloc::vec![0u8; 16]);
        assert_eq!(enc.0.block_size, 0);

        let mut dec = CbcDecryptorImpl(CbcImpl::new(Sm4::new(&key).unwrap(), &iv));
        dec.encrypt(&mut buf);
        // CbcDecryptorImpl::encrypt swaps the old IV into tmp and must scrub it.
        assert_eq!(dec.0.tmp, alloc::vec![0u8; 16]);
        assert!(dec.0.iv.iter().any(|&b| b != 0));
        assert_eq!(dec.0.block_size, 16);

        // Populate tmp with non-zero bytes to verify CbcDecryptorImpl::zeroize clears it too.
        dec.0.tmp.copy_from_slice(&[0xaa; 16]);
        assert!(dec.0.tmp.iter().any(|&b| b != 0));

        dec.zeroize();
        assert_eq!(dec.0.iv, alloc::vec![0u8; 16]);
        assert_eq!(dec.0.tmp, alloc::vec![0u8; 16]);
        assert_eq!(dec.0.block_size, 0);
    }
}
