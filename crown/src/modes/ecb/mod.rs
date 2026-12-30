//! ECB (Electronic Codebook) Mode implementation.
//!
//! ECB is the simplest encryption mode where each block of plaintext is encrypted
//! independently with the same key. While simple, ECB is not semantically secure
//! and should not be used for most applications as identical plaintext blocks
//! produce identical ciphertext blocks.

use crate::block::BlockCipher;
use crate::block::BlockCipherMarker;
use crate::error::{CryptoError, CryptoResult};
use crate::modes::{BlockDecryptor, BlockEncryptor, BlockMode, BlockModeUser};

/// ECB mode cipher wrapping a block cipher `B`.
pub struct EcbCipher<B: BlockCipher> {
    cipher: B,
}

impl<B: BlockCipher> core::fmt::Debug for EcbCipher<B> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("EcbCipher").finish_non_exhaustive()
    }
}

impl<B: BlockCipher> EcbCipher<B> {
    /// Creates a new ECB mode cipher wrapping `cipher`.
    pub fn new(cipher: B) -> Self {
        Self { cipher }
    }
}

/// Trait for block ciphers that can be used with ECB mode.
pub trait Ecb: Sized {
    /// Concrete bidirectional ECB mode type.
    type Cipher: BlockMode + Send + Sync + 'static;

    /// Converts this block cipher into ECB mode.
    fn to_ecb(self) -> CryptoResult<Self::Cipher>;
}

/// Marker trait selecting the generic [`EcbCipher`] adapter for block ciphers.
pub trait EcbMarker {}
impl<T: BlockCipherMarker> EcbMarker for T {}

impl<T> Ecb for T
where
    T: BlockCipher + EcbMarker + Send + Sync + 'static,
{
    type Cipher = EcbCipher<T>;

    fn to_ecb(self) -> CryptoResult<Self::Cipher> {
        Ok(EcbCipher::new(self))
    }
}

impl<B: BlockCipher> BlockModeUser for EcbCipher<B> {
    fn block_size(&self) -> usize {
        self.cipher.block_size()
    }
}

impl<B: BlockCipher + 'static> BlockEncryptor for EcbCipher<B> {
    fn encrypt(&mut self, inout: &mut [u8]) -> CryptoResult<()> {
        let block_size = self.cipher.block_size();
        if block_size == 0 || !inout.len().is_multiple_of(block_size) {
            return Err(CryptoError::InvalidBlockSize(inout.len()));
        }

        if crate::block::try_bulk_crypt(&self.cipher, inout, true) {
            return Ok(());
        }
        for chunk in inout.chunks_mut(block_size) {
            self.cipher.encrypt_block(chunk)?;
        }
        Ok(())
    }
}

impl<B: BlockCipher + 'static> BlockDecryptor for EcbCipher<B> {
    fn decrypt(&mut self, inout: &mut [u8]) -> CryptoResult<()> {
        let block_size = self.cipher.block_size();
        if block_size == 0 || !inout.len().is_multiple_of(block_size) {
            return Err(CryptoError::InvalidBlockSize(inout.len()));
        }

        if crate::block::try_bulk_crypt(&self.cipher, inout, false) {
            return Ok(());
        }
        for chunk in inout.chunks_mut(block_size) {
            self.cipher.decrypt_block(chunk)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block::sm4::Sm4;

    #[test]
    fn ecb_rejects_non_multiple_block_size_and_roundtrips() {
        let mut ecb = Sm4::new(&[0x11u8; 16]).unwrap().to_ecb().unwrap();
        let mut bad = [0u8; 15];
        assert_eq!(
            ecb.encrypt(&mut bad),
            Err(CryptoError::InvalidBlockSize(15))
        );
        assert_eq!(
            ecb.decrypt(&mut bad),
            Err(CryptoError::InvalidBlockSize(15))
        );

        let pt = [0x42u8; 32];
        let mut buf = pt;
        ecb.encrypt(&mut buf).unwrap();
        assert_ne!(buf, pt);
        ecb.decrypt(&mut buf).unwrap();
        assert_eq!(buf, pt);

        // Verify AES multi-block ECB fast-path dispatch roundtrips cleanly too.
        let mut aes_ecb = EcbCipher::new(crate::block::aes::Aes::new(&[0x22u8; 16]).unwrap());
        let mut aes_buf = [0x99u8; 64];
        aes_ecb.encrypt(&mut aes_buf).unwrap();
        assert_ne!(aes_buf, [0x99u8; 64]);
        aes_ecb.decrypt(&mut aes_buf).unwrap();
        assert_eq!(aes_buf, [0x99u8; 64]);
    }
}
