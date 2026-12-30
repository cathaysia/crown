#![cfg_attr(not(feature = "legacy"), allow(dead_code))]
//! Module blowfish implements Bruce Schneier's Blowfish encryption algorithm.
//!
//! # WARNING
//! Blowfish is a legacy cipher and its short block size makes it vulnerable to
//! birthday bound attacks (see <https://sweet32.info>). It should only be used
//! where compatibility with legacy systems, not security, is the goal.
//!

mod block;
mod consts;

#[cfg(test)]
mod tests;

pub(crate) use block::*;

use consts::{P, S0, S1, S2, S3};

use crate::{
    aead::ocb3::Ocb3Marker,
    block::{BlockCipher, BlockCipherMarker},
    error::{CryptoError, CryptoResult},
};

/// Blowfish 64-bit block cipher keyed with a variable-length key (1..=56 bytes).
pub struct Blowfish {
    p: [u32; 18],
    s0: [u32; 256],
    s1: [u32; 256],
    s2: [u32; 256],
    s3: [u32; 256],
}

impl core::fmt::Debug for Blowfish {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Blowfish").finish_non_exhaustive()
    }
}

impl zeroize::Zeroize for Blowfish {
    fn zeroize(&mut self) {
        self.p.zeroize();
        self.s0.zeroize();
        self.s1.zeroize();
        self.s2.zeroize();
        self.s3.zeroize();
    }
}

impl Drop for Blowfish {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.zeroize();
    }
}

impl BlockCipherMarker for Blowfish {}

impl Ocb3Marker for Blowfish {}

impl Blowfish {
    /// Blowfish block size in bytes (8).
    pub const BLOCK_SIZE: usize = 8;
    /// Creates and returns a Blowfish cipher.
    ///
    /// **key**: The key argument should be the Blowfish key, from 1 to 56 bytes.
    pub fn new(key: &[u8]) -> CryptoResult<Self> {
        if !(1..=56).contains(&key.len()) {
            return Err(CryptoError::InvalidKeySize {
                expected: "1..=56",
                actual: key.len(),
            });
        }
        let mut result = Self::init();
        expand_key(key, &mut result);
        Ok(result)
    }

    /// Creates a returns a Cipher that folds a salt into its key
    /// schedule. For most purposes, [Self::new], instead of [Self::new_salted], is
    /// sufficient and desirable.
    ///
    /// # Note
    /// For bcrypt compatibility, the key can be over 56
    /// bytes.
    pub fn new_salted(key: &[u8], salt: &[u8]) -> CryptoResult<Self> {
        if salt.is_empty() {
            return Self::new(key);
        }
        let k = key.len();
        if k < 1 {
            return Err(CryptoError::InvalidKeySize {
                expected: ">= 1",
                actual: k,
            });
        }
        let mut result = Self::init();
        expand_key_with_salt(key, salt, &mut result);
        Ok(result)
    }

    fn init() -> Self {
        Self {
            p: P,
            s0: S0,
            s1: S1,
            s2: S2,
            s3: S3,
        }
    }
}

impl BlockCipher for Blowfish {
    fn block_size(&self) -> usize {
        Self::BLOCK_SIZE
    }

    fn encrypt_block(&self, inout: &mut [u8]) -> CryptoResult<()> {
        if inout.len() != Self::BLOCK_SIZE {
            return Err(CryptoError::InvalidBlockSize(inout.len()));
        }
        let l = ((inout[0] as u32) << 24)
            | ((inout[1] as u32) << 16)
            | ((inout[2] as u32) << 8)
            | (inout[3] as u32);
        let r = ((inout[4] as u32) << 24)
            | ((inout[5] as u32) << 16)
            | ((inout[6] as u32) << 8)
            | (inout[7] as u32);
        let (l, r) = encrypt_block(l, r, self);
        inout[0] = (l >> 24) as u8;
        inout[1] = (l >> 16) as u8;
        inout[2] = (l >> 8) as u8;
        inout[3] = l as u8;
        inout[4] = (r >> 24) as u8;
        inout[5] = (r >> 16) as u8;
        inout[6] = (r >> 8) as u8;
        inout[7] = r as u8;
        Ok(())
    }

    fn decrypt_block(&self, inout: &mut [u8]) -> CryptoResult<()> {
        if inout.len() != Self::BLOCK_SIZE {
            return Err(CryptoError::InvalidBlockSize(inout.len()));
        }
        let l = ((inout[0] as u32) << 24)
            | ((inout[1] as u32) << 16)
            | ((inout[2] as u32) << 8)
            | (inout[3] as u32);
        let r = ((inout[4] as u32) << 24)
            | ((inout[5] as u32) << 16)
            | ((inout[6] as u32) << 8)
            | (inout[7] as u32);
        let (l, r) = decrypt_block(l, r, self);
        inout[0] = (l >> 24) as u8;
        inout[1] = (l >> 16) as u8;
        inout[2] = (l >> 8) as u8;
        inout[3] = l as u8;
        inout[4] = (r >> 24) as u8;
        inout[5] = (r >> 16) as u8;
        inout[6] = (r >> 8) as u8;
        inout[7] = r as u8;
        Ok(())
    }
}
