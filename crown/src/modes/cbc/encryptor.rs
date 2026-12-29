use crate::{
    block::BlockCipher,
    error::{CryptoError, CryptoResult},
    modes::{BlockEncryptor, BlockModeUser},
    utils::subtle::xor::xor_bytes,
};
use zeroize::{Zeroize, Zeroizing};

use super::CbcImpl;

/// Generic CBC encryptor over any [`BlockCipher`].
pub struct CbcEncryptor<B: BlockCipher>(pub(super) CbcImpl<B>);

impl<B: BlockCipher> core::fmt::Debug for CbcEncryptor<B> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CbcEncryptor").finish_non_exhaustive()
    }
}

impl<B: BlockCipher> CbcEncryptor<B> {
    /// Creates a new CBC encryptor wrapping `cipher` with the given `iv`.
    ///
    /// Returns [`CryptoError::InvalidIvSize`] if `iv.len() != cipher.block_size()`.
    pub fn new(cipher: B, iv: &[u8]) -> CryptoResult<Self> {
        Ok(Self(CbcImpl::new(cipher, iv)?))
    }
}

impl<B: BlockCipher> Zeroize for CbcEncryptor<B> {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl<B: BlockCipher> BlockModeUser for CbcEncryptor<B> {
    fn block_size(&self) -> usize {
        self.0.block_size
    }
}

impl<B: BlockCipher> BlockEncryptor for CbcEncryptor<B> {
    fn encrypt(&mut self, inout: &mut [u8]) -> CryptoResult<()> {
        if !inout.len().is_multiple_of(self.0.block_size) {
            return Err(CryptoError::InvalidBlockSize(inout.len()));
        }
        if inout.is_empty() {
            return Ok(());
        }

        let block_size = self.0.block_size;
        let mut iv = Zeroizing::new(self.0.iv);
        let dst_chunks = inout.chunks_exact_mut(block_size);

        for dst_block in dst_chunks {
            // Write the xor to dst, then encrypt in place
            xor_bytes(dst_block, &iv[..block_size]);
            self.0.b.encrypt_block(dst_block)?;

            // Move to the next block with this block as the next iv
            iv[..block_size].copy_from_slice(dst_block);
        }

        // Save the iv for the next encrypt call
        self.0.iv[..block_size].copy_from_slice(&iv[..block_size]);
        Ok(())
    }
}
