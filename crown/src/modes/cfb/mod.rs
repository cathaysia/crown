//! CFB (Cipher Feedback) Mode implementation.

use crate::block::{BlockCipher, BlockCipherMarker, MAX_BLOCK_SIZE};
use crate::error::{CryptoError, CryptoResult};
use crate::stream::StreamCipher;
use crate::utils::copy;
use crate::utils::subtle::xor::xor_bytes;
use zeroize::{Zeroize, Zeroizing};

#[cfg(test)]
mod tests;

/// Full-block CFB stream cipher over any [`BlockCipher`].
pub struct CfbCipher<B: BlockCipher> {
    b: B,
    block_size: usize,
    next: [u8; MAX_BLOCK_SIZE],
    out: [u8; MAX_BLOCK_SIZE],
    out_used: usize,
    decrypt: bool,
}

impl<B: BlockCipher> core::fmt::Debug for CfbCipher<B> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CfbCipher").finish_non_exhaustive()
    }
}

impl<B: BlockCipher> CfbCipher<B> {
    /// Creates a new full-block CFB encryptor with the given `iv`.
    ///
    /// Returns [`CryptoError::InvalidIvSize`] if `iv.len() != cipher.block_size()`.
    pub fn new_encryptor(cipher: B, iv: &[u8]) -> CryptoResult<Self> {
        Self::new_inner(cipher, iv, false)
    }

    /// Creates a new full-block CFB decryptor with the given `iv`.
    ///
    /// Returns [`CryptoError::InvalidIvSize`] if `iv.len() != cipher.block_size()`.
    pub fn new_decryptor(cipher: B, iv: &[u8]) -> CryptoResult<Self> {
        Self::new_inner(cipher, iv, true)
    }

    fn new_inner(block: B, iv: &[u8], decrypt: bool) -> CryptoResult<Self> {
        let block_size = block.block_size();
        if block_size == 0 || block_size > MAX_BLOCK_SIZE {
            return Err(CryptoError::InvalidBlockSize(block_size));
        }
        if iv.len() != block_size {
            return Err(CryptoError::InvalidIvSize(iv.len()));
        }

        let mut next = [0u8; MAX_BLOCK_SIZE];
        next[..block_size].copy_from_slice(iv);

        Ok(Self {
            b: block,
            block_size,
            out: [0u8; MAX_BLOCK_SIZE],
            next,
            out_used: block_size,
            decrypt,
        })
    }
}

impl<B: BlockCipher> CfbCipher<B> {
    fn zeroize_state(&mut self) {
        self.next.zeroize();
        self.out.zeroize();
        self.out_used.zeroize();
        self.decrypt.zeroize();
        self.block_size.zeroize();
    }
}

impl<B: BlockCipher + Zeroize> Zeroize for CfbCipher<B> {
    fn zeroize(&mut self) {
        self.b.zeroize();
        self.zeroize_state();
    }
}

impl<B: BlockCipher> Drop for CfbCipher<B> {
    fn drop(&mut self) {
        self.zeroize_state();
    }
}

/// Trait for block ciphers that can be used with CFB mode.
pub trait Cfb: Sized {
    /// Concrete full-block CFB stream cipher type.
    type Cipher: StreamCipher + Send + Sync + 'static;

    /// Create a new CFB encryptor with the given IV.
    fn to_cfb_encryptor(self, iv: &[u8]) -> CryptoResult<Self::Cipher>;

    /// Create a new CFB decryptor with the given IV.
    fn to_cfb_decryptor(self, iv: &[u8]) -> CryptoResult<Self::Cipher>;

    /// Create a new CFB1 (1-bit feedback) encryptor with the given IV.
    fn to_cfb1_encryptor(self, iv: &[u8]) -> CryptoResult<CfbBitsCipher<Self>>
    where
        Self: BlockCipher,
    {
        CfbBitsCipher::new_cfb1_encryptor(self, iv)
    }

    /// Create a new CFB1 (1-bit feedback) decryptor with the given IV.
    fn to_cfb1_decryptor(self, iv: &[u8]) -> CryptoResult<CfbBitsCipher<Self>>
    where
        Self: BlockCipher,
    {
        CfbBitsCipher::new_cfb1_decryptor(self, iv)
    }

    /// Create a new CFB8 (8-bit feedback) encryptor with the given IV.
    fn to_cfb8_encryptor(self, iv: &[u8]) -> CryptoResult<CfbBitsCipher<Self>>
    where
        Self: BlockCipher,
    {
        CfbBitsCipher::new_cfb8_encryptor(self, iv)
    }

    /// Create a new CFB8 (8-bit feedback) decryptor with the given IV.
    fn to_cfb8_decryptor(self, iv: &[u8]) -> CryptoResult<CfbBitsCipher<Self>>
    where
        Self: BlockCipher,
    {
        CfbBitsCipher::new_cfb8_decryptor(self, iv)
    }
}

/// Marker trait for types that can be used with CFB.
pub trait CfbMarker {}
impl<T: BlockCipherMarker> CfbMarker for T {}

impl<T> Cfb for T
where
    T: BlockCipher + CfbMarker + Send + Sync + 'static,
{
    type Cipher = CfbCipher<T>;

    fn to_cfb_encryptor(self, iv: &[u8]) -> CryptoResult<Self::Cipher> {
        CfbCipher::new_encryptor(self, iv)
    }

    fn to_cfb_decryptor(self, iv: &[u8]) -> CryptoResult<Self::Cipher> {
        CfbCipher::new_decryptor(self, iv)
    }
}

impl<B: BlockCipher> StreamCipher for CfbCipher<B> {
    fn apply_keystream(&mut self, inout: &mut [u8]) -> CryptoResult<()> {
        let bs = self.block_size;
        if bs == 0 {
            return Err(CryptoError::InvalidBlockSize(0));
        }
        let mut inout = inout;

        while !inout.is_empty() {
            if self.out_used == bs {
                self.out[..bs].copy_from_slice(&self.next[..bs]);
                self.b.encrypt_block(&mut self.out[..bs])?;
                self.out_used = 0;
            }

            if self.decrypt {
                // We can precompute a larger segment of the
                // keystream on decryption. This will allow
                // larger batches for xor, and we should be
                // able to match CTR/OFB performance.
                let copy_len = copy(&mut self.next[self.out_used..bs], inout);
                let _ = copy_len; // Suppress unused variable warning
            }

            let n = xor_bytes(inout, &self.out[self.out_used..bs]);

            if !self.decrypt {
                let copy_len = copy(&mut self.next[self.out_used..bs], &inout[..n]);
                let _ = copy_len; // Suppress unused variable warning
            }

            inout = &mut inout[n..];
            self.out_used += n;
        }

        Ok(())
    }
}

/// CFB with 1- or 8-bit feedback, matching OpenSSL's `CFB1`/`CFB8` modes
/// (`CRYPTO_cfb128_1_encrypt` in `crypto/modes/cfb128.c`). The register is
/// shifted by `bits` per processed unit (one bit or one byte) and the
/// feedback is the ciphertext (encryption) or the received ciphertext
/// (decryption).
pub struct CfbBitsCipher<B: BlockCipher> {
    b: B,
    block_size: usize,
    reg: [u8; MAX_BLOCK_SIZE],
    bits: u8,
    decrypt: bool,
}

impl<B: BlockCipher> core::fmt::Debug for CfbBitsCipher<B> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CfbBitsCipher").finish_non_exhaustive()
    }
}

impl<B: BlockCipher> CfbBitsCipher<B> {
    /// Creates a new CFB1 (1-bit feedback) encryptor with the given `iv`.
    pub fn new_cfb1_encryptor(cipher: B, iv: &[u8]) -> CryptoResult<Self> {
        Self::new_bits(cipher, iv, 1, false)
    }

    /// Creates a new CFB1 (1-bit feedback) decryptor with the given `iv`.
    pub fn new_cfb1_decryptor(cipher: B, iv: &[u8]) -> CryptoResult<Self> {
        Self::new_bits(cipher, iv, 1, true)
    }

    /// Creates a new CFB8 (8-bit feedback) encryptor with the given `iv`.
    pub fn new_cfb8_encryptor(cipher: B, iv: &[u8]) -> CryptoResult<Self> {
        Self::new_bits(cipher, iv, 8, false)
    }

    /// Creates a new CFB8 (8-bit feedback) decryptor with the given `iv`.
    pub fn new_cfb8_decryptor(cipher: B, iv: &[u8]) -> CryptoResult<Self> {
        Self::new_bits(cipher, iv, 8, true)
    }

    /// Creates a new 1- or 8-bit feedback CFB stream cipher. `bits` must be 1 or 8.
    pub fn new_bits(cipher: B, iv: &[u8], bits: u8, decrypt: bool) -> CryptoResult<Self> {
        if bits != 1 && bits != 8 {
            return Err(CryptoError::InvalidParameter(
                crate::error::ParameterError::OutOfRange,
            ));
        }
        let block_size = cipher.block_size();
        if block_size == 0 || block_size > MAX_BLOCK_SIZE {
            return Err(CryptoError::InvalidBlockSize(block_size));
        }
        if iv.len() != block_size {
            return Err(CryptoError::InvalidIvSize(iv.len()));
        }
        let mut reg = [0u8; MAX_BLOCK_SIZE];
        reg[..block_size].copy_from_slice(iv);
        Ok(Self {
            b: cipher,
            block_size,
            reg,
            bits,
            decrypt,
        })
    }
}

impl<B: BlockCipher> CfbBitsCipher<B> {
    fn zeroize_state(&mut self) {
        self.reg.zeroize();
        self.bits.zeroize();
        self.decrypt.zeroize();
        self.block_size.zeroize();
    }
}

impl<B: BlockCipher + Zeroize> Zeroize for CfbBitsCipher<B> {
    fn zeroize(&mut self) {
        self.b.zeroize();
        self.zeroize_state();
    }
}

impl<B: BlockCipher> Drop for CfbBitsCipher<B> {
    fn drop(&mut self) {
        self.zeroize_state();
    }
}

impl<B: BlockCipher> StreamCipher for CfbBitsCipher<B> {
    fn apply_keystream(&mut self, inout: &mut [u8]) -> CryptoResult<()> {
        let bs = self.block_size;
        if bs == 0 {
            return Err(CryptoError::InvalidBlockSize(0));
        }
        let mut ks = Zeroizing::new([0u8; MAX_BLOCK_SIZE]);
        for byte in inout.iter_mut() {
            if self.bits == 8 {
                ks[..bs].copy_from_slice(&self.reg[..bs]);
                self.b.encrypt_block(&mut ks[..bs])?;
                let feedback = if self.decrypt { *byte } else { *byte ^ ks[0] };
                *byte ^= ks[0];
                self.reg.copy_within(1..bs, 0);
                self.reg[bs - 1] = feedback;
            } else {
                // One bit at a time, MSB first (packed bitstream).
                let mut out_byte = 0u8;
                for i in 0..8 {
                    ks[..bs].copy_from_slice(&self.reg[..bs]);
                    self.b.encrypt_block(&mut ks[..bs])?;
                    let in_bit = (*byte >> (7 - i)) & 1;
                    let out_bit = in_bit ^ (ks[0] >> 7);
                    let feedback = if self.decrypt { in_bit } else { out_bit };
                    // reg = (reg << 1) | feedback
                    for j in 0..bs - 1 {
                        self.reg[j] = (self.reg[j] << 1) | (self.reg[j + 1] >> 7);
                    }
                    self.reg[bs - 1] = (self.reg[bs - 1] << 1) | feedback;
                    out_byte = (out_byte << 1) | out_bit;
                }
                *byte = out_byte;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod zeroize_tests {
    use super::*;
    use crate::block::aes::Aes;

    #[test]
    fn cfb_and_cfb_bits_zeroize_clears_state() {
        let key = [0x11u8; 16];
        let iv = [0x22u8; 16];

        let mut cfb = CfbCipher::new_decryptor(Aes::new(&key).unwrap(), &iv).unwrap();
        let mut buf = [0x77u8; 20];
        cfb.apply_keystream(&mut buf).unwrap();
        assert!(cfb.next[..16].iter().any(|&b| b != 0));
        assert!(cfb.out[..16].iter().any(|&b| b != 0));
        assert_eq!(cfb.out_used, 4);
        assert!(cfb.decrypt);

        cfb.zeroize();
        assert!(cfb.b.is_zeroized());
        assert_eq!(cfb.next, [0u8; MAX_BLOCK_SIZE]);
        assert_eq!(cfb.out, [0u8; MAX_BLOCK_SIZE]);
        assert_eq!(cfb.out_used, 0);
        assert!(!cfb.decrypt);
        assert_eq!(cfb.block_size, 0);

        let mut cfb8 = CfbBitsCipher::new_cfb8_decryptor(Aes::new(&key).unwrap(), &iv).unwrap();
        let mut buf2 = [0x88u8; 12];
        cfb8.apply_keystream(&mut buf2).unwrap();
        assert!(cfb8.reg[..16].iter().any(|&b| b != 0));
        assert_eq!(cfb8.bits, 8);
        assert!(cfb8.decrypt);

        cfb8.zeroize();
        assert!(cfb8.b.is_zeroized());
        assert_eq!(cfb8.reg, [0u8; MAX_BLOCK_SIZE]);
        assert_eq!(cfb8.bits, 0);
        assert!(!cfb8.decrypt);
        assert_eq!(cfb8.block_size, 0);
    }
}
