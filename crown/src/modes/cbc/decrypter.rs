use crate::{
    block::{BlockCipher, BlockCipherMarker},
    modes::BlockMode,
    utils::{copy, subtle::xor::xor_bytes},
};
use zeroize::Zeroize;

use super::CbcImpl;

/// Trait for ciphers that have optimized CBC decryption implementation
pub trait CbcDecryptor<B: BlockCipher> {
    /// Creates a new CBC decrypter
    ///
    /// # Panics
    ///
    /// Panics if the IV length doesn't match the block size
    fn to_cbc_dec(self, iv: &[u8]) -> impl BlockMode + 'static;
}

pub trait CbcDecryptorMarker {}
impl<T: BlockCipherMarker> CbcDecryptorMarker for T {}

impl<B: BlockCipher + CbcDecryptorMarker + 'static> CbcDecryptor<B> for B {
    fn to_cbc_dec(self, iv: &[u8]) -> impl BlockMode + 'static {
        CbcDecryptorImpl(CbcImpl::new(self, iv))
    }
}

impl CbcDecryptor<crate::block::aes::Aes> for crate::block::aes::Aes {
    fn to_cbc_dec(self, iv: &[u8]) -> impl BlockMode + 'static {
        crate::block::aes::cbc::CBCDecrypter::new(self, iv.try_into().unwrap())
    }
}

/// CBC decrypter
pub(super) struct CbcDecryptorImpl<B: BlockCipher>(pub(super) CbcImpl<B>);

impl<B: BlockCipher> Zeroize for CbcDecryptorImpl<B> {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl<B: BlockCipher> BlockMode for CbcDecryptorImpl<B> {
    fn block_size(&self) -> usize {
        self.0.block_size
    }

    fn encrypt(&mut self, inout: &mut [u8]) {
        if !inout.len().is_multiple_of(self.0.block_size) {
            panic!("crypto/cipher: input not full blocks");
        }

        if inout.is_empty() {
            return;
        }

        let block_size = self.0.block_size;

        // For each block, we need to xor the decrypted data with the previous block's ciphertext (the iv).
        // To avoid making a copy each time, we loop over the blocks BACKWARDS.
        let mut end = inout.len();
        let mut start = end - block_size;

        // Copy the last block of ciphertext in preparation as the new iv
        copy(&mut self.0.tmp, &inout[start..end]);

        // Loop over all but the first block
        while start > 0 {
            let prev = start - block_size;
            let (head, tail) = inout.split_at_mut(start);
            let cur = &mut tail[..block_size];

            self.0.b.decrypt_block(cur);
            xor_bytes(cur, &head[prev..start]);

            end = start;
            start = prev;
        }

        // The first block is special because it uses the saved iv
        self.0.b.decrypt_block(&mut inout[start..end]);
        xor_bytes(&mut inout[start..end], &self.0.iv);

        // Set the new iv to the last ciphertext block we copied earlier, and
        // scrub the old iv sitting in tmp.
        core::mem::swap(&mut self.0.iv, &mut self.0.tmp);
        self.0.tmp.as_mut_slice().zeroize();
    }

    fn decrypt(&mut self, _inout: &mut [u8]) {
        unreachable!()
    }
}
