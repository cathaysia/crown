//! TEA (Tiny Encryption Algorithm) implementation
//!
//! This module implements the TEA algorithm, as defined in Needham and
//! Wheeler's 1994 technical report, "TEA, a Tiny Encryption Algorithm". See
//! <http://www.cix.co.uk/~klockstone/tea.pdf> for details.
//!
//! TEA is a legacy cipher and its short block size makes it vulnerable to
//! birthday bound attacks (see <https://sweet32.info>). It should only be used
//! where compatibility with legacy systems, not security, is the goal.
//!
//! Deprecated: any new system should use AES (from crypto/aes, if necessary in
//! an AEAD mode like crypto/cipher.NewGCM) or XChaCha20-Poly1305 (from
//! golang.org/x/crypto/chacha20poly1305).

#[cfg(test)]
mod tests;

use crate::aead::ocb3::Ocb3Marker;
use crate::block::BlockCipher;
use crate::block::BlockCipherMarker;

use crate::error::{CryptoError, CryptoResult};

/// The TEA key schedule constant.
const DELTA: u32 = 0x9e3779b9;

/// The standard number of rounds in TEA.
const NUM_ROUNDS: usize = 64;

/// TEA cipher instance with a particular key.
pub struct Tea {
    key: [u8; 16],
    rounds: usize,
}

impl core::fmt::Debug for Tea {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Tea").finish_non_exhaustive()
    }
}

impl Drop for Tea {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.key.zeroize();
        self.rounds.zeroize();
    }
}

impl BlockCipherMarker for Tea {}
impl Ocb3Marker for Tea {}

impl Tea {
    /// The size of a TEA block, in bytes.
    const BLOCK_SIZE: usize = 8;

    /// The size of a TEA key, in bytes.
    const KEY_SIZE: usize = 16;

    /// Creates a new TEA cipher instance with the standard number of rounds.
    /// The key must be exactly 16 bytes long.
    pub fn new(key: &[u8]) -> Result<Self, CryptoError> {
        Self::new_with_rounds(key, NUM_ROUNDS)
    }

    /// Creates a new TEA cipher instance with a given number of rounds.
    /// The number of rounds must be even and the key must be exactly 16 bytes long.
    pub fn new_with_rounds(key: &[u8], rounds: usize) -> Result<Self, CryptoError> {
        if key.len() != Self::KEY_SIZE {
            return Err(CryptoError::InvalidKeySize {
                expected: "16",
                actual: key.len(),
            });
        }

        if !rounds.is_multiple_of(2) {
            return Err(CryptoError::InvalidRound(rounds));
        }

        Ok(Tea {
            key: key.try_into().unwrap(),
            rounds,
        })
    }
}

impl BlockCipher for Tea {
    /// Returns the TEA block size, which is eight bytes.
    fn block_size(&self) -> usize {
        Self::BLOCK_SIZE
    }

    /// Encrypts the 8 byte buffer src using the key and stores the result in dst.
    /// Note that for amounts of data larger than a block, it is not safe to just
    /// call encrypt on successive blocks; instead, use an encryption mode like CBC.
    fn encrypt_block(&self, inout: &mut [u8]) -> CryptoResult<()> {
        if inout.len() != Self::BLOCK_SIZE {
            return Err(CryptoError::InvalidBlockSize(inout.len()));
        }

        let mut v0 = u32::from_be_bytes(inout[0..4].try_into().unwrap());
        let mut v1 = u32::from_be_bytes(inout[4..8].try_into().unwrap());
        let k0 = u32::from_be_bytes(self.key[0..4].try_into().unwrap());
        let k1 = u32::from_be_bytes(self.key[4..8].try_into().unwrap());
        let k2 = u32::from_be_bytes(self.key[8..12].try_into().unwrap());
        let k3 = u32::from_be_bytes(self.key[12..16].try_into().unwrap());

        let mut sum = 0u32;

        for _ in 0..(self.rounds / 2) {
            sum = sum.wrapping_add(DELTA);
            v0 = v0.wrapping_add(
                ((v1 << 4).wrapping_add(k0))
                    ^ (v1.wrapping_add(sum))
                    ^ ((v1 >> 5).wrapping_add(k1)),
            );
            v1 = v1.wrapping_add(
                ((v0 << 4).wrapping_add(k2))
                    ^ (v0.wrapping_add(sum))
                    ^ ((v0 >> 5).wrapping_add(k3)),
            );
        }

        inout[0..4].copy_from_slice(&v0.to_be_bytes());
        inout[4..8].copy_from_slice(&v1.to_be_bytes());
        Ok(())
    }

    /// Decrypts the 8 byte buffer src using the key and stores the result in dst.
    fn decrypt_block(&self, inout: &mut [u8]) -> CryptoResult<()> {
        if inout.len() != Self::BLOCK_SIZE {
            return Err(CryptoError::InvalidBlockSize(inout.len()));
        }

        let mut v0 = u32::from_be_bytes(inout[0..4].try_into().unwrap());
        let mut v1 = u32::from_be_bytes(inout[4..8].try_into().unwrap());
        let k0 = u32::from_be_bytes(self.key[0..4].try_into().unwrap());
        let k1 = u32::from_be_bytes(self.key[4..8].try_into().unwrap());
        let k2 = u32::from_be_bytes(self.key[8..12].try_into().unwrap());
        let k3 = u32::from_be_bytes(self.key[12..16].try_into().unwrap());

        let mut sum = DELTA.wrapping_mul(self.rounds as u32 / 2);

        for _ in 0..(self.rounds / 2) {
            v1 = v1.wrapping_sub(
                ((v0 << 4).wrapping_add(k2))
                    ^ (v0.wrapping_add(sum))
                    ^ ((v0 >> 5).wrapping_add(k3)),
            );
            v0 = v0.wrapping_sub(
                ((v1 << 4).wrapping_add(k0))
                    ^ (v1.wrapping_add(sum))
                    ^ ((v1 >> 5).wrapping_add(k1)),
            );
            sum = sum.wrapping_sub(DELTA);
        }

        inout[0..4].copy_from_slice(&v0.to_be_bytes());
        inout[4..8].copy_from_slice(&v1.to_be_bytes());
        Ok(())
    }
}
