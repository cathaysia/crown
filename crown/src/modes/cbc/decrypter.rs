use crate::{
    block::BlockCipher,
    error::{CryptoError, CryptoResult},
    modes::{BlockDecryptor, BlockModeUser},
    utils::subtle::xor::xor_bytes,
};
use zeroize::Zeroize;

use super::CbcImpl;

/// Generic CBC decryptor over any [`BlockCipher`].
pub struct CbcDecryptor<B: BlockCipher>(pub(super) CbcImpl<B>);

impl<B: BlockCipher> core::fmt::Debug for CbcDecryptor<B> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CbcDecryptor").finish_non_exhaustive()
    }
}

impl<B: BlockCipher> CbcDecryptor<B> {
    /// Creates a new CBC decryptor wrapping `cipher` with the given `iv`.
    ///
    /// Returns [`CryptoError::InvalidIvSize`] if `iv.len() != cipher.block_size()`.
    pub fn new(cipher: B, iv: &[u8]) -> CryptoResult<Self> {
        Ok(Self(CbcImpl::new(cipher, iv)?))
    }
}

impl<B: BlockCipher> Zeroize for CbcDecryptor<B> {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl<B: BlockCipher> BlockModeUser for CbcDecryptor<B> {
    fn block_size(&self) -> usize {
        self.0.block_size
    }
}

impl<B: BlockCipher> BlockDecryptor for CbcDecryptor<B> {
    fn decrypt(&mut self, inout: &mut [u8]) -> CryptoResult<()> {
        if !inout.len().is_multiple_of(self.0.block_size) {
            return Err(CryptoError::InvalidBlockSize(inout.len()));
        }

        if inout.is_empty() {
            return Ok(());
        }

        let block_size = self.0.block_size;

        // For each block, we need to xor the decrypted data with the previous block's ciphertext (the iv).
        // To avoid making a copy each time, we loop over the blocks BACKWARDS.
        let mut end = inout.len();
        let mut start = end - block_size;

        // Copy the last block of ciphertext in preparation as the new iv
        self.0.tmp[..block_size].copy_from_slice(&inout[start..end]);

        // Loop over all but the first block
        while start > 0 {
            let prev = start - block_size;
            let (head, tail) = inout.split_at_mut(start);
            let cur = &mut tail[..block_size];

            if let Err(err) = self.0.b.decrypt_block(cur) {
                self.0.tmp.zeroize();
                return Err(err);
            }
            xor_bytes(cur, &head[prev..start]);

            end = start;
            start = prev;
        }

        // The first block is special because it uses the saved iv
        if let Err(err) = self.0.b.decrypt_block(&mut inout[start..end]) {
            self.0.tmp.zeroize();
            return Err(err);
        }
        xor_bytes(&mut inout[start..end], &self.0.iv[..block_size]);

        // Set the new iv to the last ciphertext block we copied earlier, and
        // scrub the old iv sitting in tmp.
        core::mem::swap(&mut self.0.iv, &mut self.0.tmp);
        self.0.tmp.zeroize();
        Ok(())
    }
}
