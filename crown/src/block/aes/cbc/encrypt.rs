use crate::{
    block::aes::Aes,
    block::BlockCipher,
    error::{CryptoError, CryptoResult},
    modes::{BlockEncryptor, BlockModeUser},
    utils::subtle::xor::xor_bytes,
};
use zeroize::Zeroize;

/// AES-CBC encryptor.
pub struct AesCbcEncryptor {
    block: Aes,
    pub(super) iv: [u8; Aes::BLOCK_SIZE],
}

impl core::fmt::Debug for AesCbcEncryptor {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AesCbcEncryptor").finish_non_exhaustive()
    }
}

impl Zeroize for AesCbcEncryptor {
    fn zeroize(&mut self) {
        self.iv.zeroize();
    }
}

impl Drop for AesCbcEncryptor {
    fn drop(&mut self) {
        self.iv.zeroize();
    }
}

impl BlockModeUser for AesCbcEncryptor {
    /// Returns the block size (16 bytes).
    fn block_size(&self) -> usize {
        Aes::BLOCK_SIZE
    }
}

impl BlockEncryptor for AesCbcEncryptor {
    /// Encrypts whole 16-byte blocks in place.
    ///
    /// Returns [`CryptoError::InvalidBlockSize`] if `inout.len()` is not a
    /// multiple of 16 bytes.
    fn encrypt(&mut self, inout: &mut [u8]) -> CryptoResult<()> {
        if !inout.len().is_multiple_of(Aes::BLOCK_SIZE) {
            return Err(CryptoError::InvalidBlockSize(inout.len()));
        }
        if inout.is_empty() {
            return Ok(());
        }

        self.crypt_blocks_enc(inout)
    }
}

impl AesCbcEncryptor {
    /// Creates a new AES-CBC encryptor from a 16-, 24-, or 32-byte `key` and
    /// a 16-byte `iv`.
    pub fn new(key: &[u8], iv: &[u8]) -> CryptoResult<Self> {
        let block = Aes::new(key)?;
        Self::from_cipher(block, iv)
    }

    /// Creates a new AES-CBC encryptor from an existing [`Aes`] cipher and a
    /// 16-byte `iv`.
    pub fn from_cipher(block: Aes, iv: &[u8]) -> CryptoResult<Self> {
        let iv: [u8; Aes::BLOCK_SIZE] = iv
            .try_into()
            .map_err(|_| CryptoError::InvalidIvSize(iv.len()))?;
        Ok(Self { block, iv })
    }

    /// Generic CBC encryption function.
    fn crypt_blocks_enc(&mut self, inout: &mut [u8]) -> CryptoResult<()> {
        #[cfg(any(
            crown_x86_64_asm,
            crown_aarch64_asm,
            crown_riscv64_asm,
            all(feature = "asm", target_arch = "aarch64", not(crown_aarch64_asm)),
            all(feature = "asm", target_arch = "x86_64", not(crown_x86_64_asm))
        ))]
        {
            if inout.len() >= 16 {
                self.block.cbc_blocks(inout, &mut self.iv, true);
                return Ok(());
            }
        }

        for dst_block in inout.as_chunks_mut::<{ Aes::BLOCK_SIZE }>().0 {
            // Write the xor to dst, then encrypt in place
            xor_bytes(dst_block, &self.iv);
            self.block.encrypt_block(dst_block)?;

            // Move to the next block with this block as the next iv
            self.iv.copy_from_slice(dst_block);
        }
        Ok(())
    }
}
