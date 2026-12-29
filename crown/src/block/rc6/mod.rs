//! Module rc6 implements the Rc6 stream cipher algorithm.
#[cfg(test)]
mod tests;

mod imp;
use crate::{
    aead::ocb3::Ocb3Marker,
    block::{BlockCipher, BlockCipherMarker},
    error::{CryptoError, CryptoResult},
};
use imp::*;

/// RC6-32/20 128-bit block cipher.
pub struct Rc6 {
    skey: Rc6Key,
}

impl core::fmt::Debug for Rc6 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Rc6").finish_non_exhaustive()
    }
}

impl Drop for Rc6 {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.skey.key.zeroize();
    }
}

impl BlockCipherMarker for Rc6 {}
impl Ocb3Marker for Rc6 {}

impl Rc6 {
    /// Creates a new [`Rc6`] cipher from `key`.
    pub fn new(key: &[u8]) -> CryptoResult<Self> {
        let mut skey: Rc6Key = Rc6Key { key: [0; 44] };

        rc6_setup(key, key.len(), &mut skey)?;

        Ok(Self { skey })
    }
}

impl BlockCipher for Rc6 {
    fn block_size(&self) -> usize {
        16
    }

    fn encrypt_block(&self, inout: &mut [u8]) -> CryptoResult<()> {
        if inout.len() != self.block_size() {
            return Err(CryptoError::InvalidBlockSize(inout.len()));
        }
        rc6_ecb_encrypt(inout, &self.skey)
    }

    fn decrypt_block(&self, inout: &mut [u8]) -> CryptoResult<()> {
        if inout.len() != self.block_size() {
            return Err(CryptoError::InvalidBlockSize(inout.len()));
        }
        rc6_ecb_decrypt(inout, &self.skey)
    }
}
