use crate::{
    block::aes::Aes,
    block::BlockCipher,
    error::{CryptoError, CryptoResult},
    modes::{BlockDecryptor, BlockModeUser},
    utils::subtle::xor::xor_bytes,
};
use zeroize::{Zeroize, Zeroizing};

/// AES-CBC decryptor.
pub struct AesCbcDecryptor {
    block: Aes,
    pub(super) iv: [u8; Aes::BLOCK_SIZE],
}

impl core::fmt::Debug for AesCbcDecryptor {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AesCbcDecryptor").finish_non_exhaustive()
    }
}

impl Zeroize for AesCbcDecryptor {
    fn zeroize(&mut self) {
        self.iv.zeroize();
    }
}

impl Drop for AesCbcDecryptor {
    fn drop(&mut self) {
        self.iv.zeroize();
    }
}

impl BlockModeUser for AesCbcDecryptor {
    /// Returns the block size (16 bytes).
    fn block_size(&self) -> usize {
        Aes::BLOCK_SIZE
    }
}

impl BlockDecryptor for AesCbcDecryptor {
    /// Decrypts whole 16-byte blocks in place.
    ///
    /// Returns [`CryptoError::InvalidBlockSize`] if `inout.len()` is not a
    /// multiple of 16 bytes.
    fn decrypt(&mut self, inout: &mut [u8]) -> CryptoResult<()> {
        if !inout.len().is_multiple_of(Aes::BLOCK_SIZE) {
            return Err(CryptoError::InvalidBlockSize(inout.len()));
        }
        if inout.is_empty() {
            return Ok(());
        }

        self.crypt_blocks_dec(inout)
    }
}

impl AesCbcDecryptor {
    /// Creates a new AES-CBC decryptor from a 16-, 24-, or 32-byte `key` and
    /// a 16-byte `iv`.
    pub fn new(key: &[u8], iv: &[u8]) -> CryptoResult<Self> {
        let block = Aes::new(key)?;
        Self::from_cipher(block, iv)
    }

    /// Creates a new AES-CBC decryptor from an existing [`Aes`] cipher and a
    /// 16-byte `iv`.
    pub fn from_cipher(block: Aes, iv: &[u8]) -> CryptoResult<Self> {
        let iv: [u8; Aes::BLOCK_SIZE] = iv
            .try_into()
            .map_err(|_| CryptoError::InvalidIvSize(iv.len()))?;
        Ok(Self { block, iv })
    }

    /// Generic CBC decryption function.
    fn crypt_blocks_dec(&mut self, inout: &mut [u8]) -> CryptoResult<()> {
        #[cfg(any(
            crown_x86_64_asm,
            crown_aarch64_asm,
            crown_riscv64_asm,
            all(feature = "asm", target_arch = "aarch64", not(crown_aarch64_asm)),
            all(feature = "asm", target_arch = "x86_64", not(crown_x86_64_asm))
        ))]
        {
            if inout.len() >= 16 {
                self.block.cbc_blocks(inout, &mut self.iv, false);
                return Ok(());
            }
        }

        // For each block, we need to xor the decrypted data with the previous
        // block's ciphertext (the iv). To avoid making a copy each time, we loop
        // over the blocks backwards.
        let mut end = inout.len();
        let mut start = end - Aes::BLOCK_SIZE;

        // Copy the last block of ciphertext as the IV of the next call
        let iv = Zeroizing::new(self.iv);
        let mut next_iv = Zeroizing::new([0u8; Aes::BLOCK_SIZE]);
        next_iv.copy_from_slice(&inout[start..end]);

        while start < inout.len() {
            // Decrypt the block
            self.block.decrypt_block(&mut inout[start..end])?;

            if start > 0 {
                let prev = start - Aes::BLOCK_SIZE;
                let mut prev_ct = Zeroizing::new([0u8; Aes::BLOCK_SIZE]);
                prev_ct.copy_from_slice(&inout[prev..start]);
                xor_bytes(&mut inout[start..end], &*prev_ct);
            } else {
                // The first block is special because it uses the saved iv
                xor_bytes(&mut inout[start..end], &*iv);
            }

            if start == 0 {
                break;
            }

            end -= Aes::BLOCK_SIZE;
            start -= Aes::BLOCK_SIZE;
        }

        self.iv = *next_iv;
        Ok(())
    }
}
