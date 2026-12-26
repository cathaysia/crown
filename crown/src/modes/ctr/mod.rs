#[cfg(test)]
mod aes_tests;
#[cfg(test)]
mod tests;

use crate::block::aes;
use crate::block::BlockCipher;
use crate::block::BlockCipherMarker;
use crate::error::{CryptoError, CryptoResult};
use crate::stream::StreamCipher;
use crate::utils::subtle::xor::xor_bytes;
use alloc::vec::Vec;
use zeroize::Zeroize;

const STREAM_BUFFER_SIZE: usize = 512;

/// Conversion trait for turning a block cipher into CTR stream mode.
pub trait Ctr: Sized {
    /// Concrete CTR stream cipher type.
    type Cipher: StreamCipher + Send + Sync + 'static;

    fn to_ctr(self, iv: &[u8]) -> CryptoResult<Self::Cipher>;
}

pub trait CtrMarker {}
impl<T: BlockCipherMarker> CtrMarker for T {}

/// AES-CTR stream cipher backed by hardware-accelerated AES-CTR routines when available.
pub struct AesCtr {
    c: aes::ctr::Ctr,
}

impl AesCtr {
    /// Creates a new AES-CTR stream cipher from a 16-, 24-, or 32-byte `key`
    /// and a 16-byte `iv`.
    pub fn new(key: &[u8], iv: &[u8]) -> CryptoResult<Self> {
        let cipher = aes::Aes::new(key)?;
        Self::from_cipher(cipher, iv)
    }

    /// Creates a new AES-CTR stream cipher from an existing [`aes::Aes`]
    /// cipher and a 16-byte `iv`.
    pub fn from_cipher(cipher: aes::Aes, iv: &[u8]) -> CryptoResult<Self> {
        Ok(Self {
            c: aes::ctr::Ctr::new(cipher, iv)?,
        })
    }
}

impl StreamCipher for AesCtr {
    fn apply_keystream(&mut self, inout: &mut [u8]) -> CryptoResult<()> {
        self.c.apply_keystream(inout)
    }
}

impl Ctr for aes::Aes {
    type Cipher = AesCtr;

    fn to_ctr(self, iv: &[u8]) -> CryptoResult<Self::Cipher> {
        AesCtr::from_cipher(self, iv)
    }
}

impl<T> Ctr for T
where
    T: BlockCipher + CtrMarker + Send + Sync + 'static,
{
    type Cipher = CtrCipher<T>;

    fn to_ctr(self, iv: &[u8]) -> CryptoResult<Self::Cipher> {
        CtrCipher::new(self, iv)
    }
}

/// Generic CTR stream cipher over any [`BlockCipher`].
pub struct CtrCipher<B: BlockCipher> {
    b: B,
    ctr: Vec<u8>,
    out: Vec<u8>,
    out_used: usize,
}

impl<B: BlockCipher> CtrCipher<B> {
    /// Creates a new CTR stream cipher wrapping `cipher` with the given `iv`.
    ///
    /// Returns [`CryptoError::InvalidIvSize`] if `iv.len() != cipher.block_size()`.
    pub fn new(cipher: B, iv: &[u8]) -> CryptoResult<Self> {
        let block_size = cipher.block_size();
        if block_size == 0 {
            return Err(CryptoError::InvalidBlockSize(0));
        }
        if iv.len() != block_size {
            return Err(CryptoError::InvalidIvSize(iv.len()));
        }

        let buf_size = STREAM_BUFFER_SIZE.max(block_size);

        Ok(Self {
            b: cipher,
            ctr: iv.to_vec(),
            out: Vec::with_capacity(buf_size),
            out_used: 0,
        })
    }
}

impl<B: BlockCipher> Zeroize for CtrCipher<B> {
    fn zeroize(&mut self) {
        self.ctr.as_mut_slice().zeroize();
        let cap = self.out.capacity();
        self.out.resize(cap, 0);
        self.out.as_mut_slice().zeroize();
        self.out_used.zeroize();
    }
}

impl<B: BlockCipher> Drop for CtrCipher<B> {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl<B: BlockCipher> CtrCipher<B> {
    fn refill(&mut self) -> CryptoResult<()> {
        let remain = self.out.len() - self.out_used;

        // Move remaining data to the beginning
        self.out.copy_within(self.out_used.., 0);
        self.out.resize(self.out.capacity(), 0);

        let bs = self.b.block_size();
        let mut remain = remain;

        while remain <= self.out.len() - bs {
            self.out[remain..remain + bs].copy_from_slice(&self.ctr);
            if let Err(err) = self.b.encrypt_block(&mut self.out[remain..remain + bs]) {
                self.out[remain..].zeroize();
                self.out.truncate(remain);
                self.out_used = 0;
                return Err(err);
            }
            remain += bs;

            // Increment counter
            for i in (0..self.ctr.len()).rev() {
                self.ctr[i] = self.ctr[i].wrapping_add(1);
                if self.ctr[i] != 0 {
                    break;
                }
            }
        }

        self.out[remain..].zeroize();
        self.out.truncate(remain);
        self.out_used = 0;
        Ok(())
    }
}

impl<B: BlockCipher> StreamCipher for CtrCipher<B> {
    fn apply_keystream(&mut self, mut inout: &mut [u8]) -> CryptoResult<()> {
        while !inout.is_empty() {
            if self.out_used >= self.out.len().saturating_sub(self.b.block_size()) {
                self.refill()?;
            }

            let n = xor_bytes(inout, &self.out[self.out_used..]);
            inout = &mut inout[n..];
            self.out_used += n;
        }

        Ok(())
    }
}

#[cfg(test)]
mod zeroize_tests {
    use super::*;
    use crate::block::sm4::Sm4;

    #[test]
    fn ctr_zeroize_clears_counter_and_keystream_buffer() {
        let key = [0x42u8; 16];
        let iv = [0x99u8; 16];
        let cipher = Sm4::new(&key).unwrap();
        let mut ctr = CtrCipher::new(cipher, &iv).unwrap();

        let mut probe = [0x55u8; 1];
        ctr.apply_keystream(&mut probe).unwrap();
        let cap = ctr.out.capacity();
        // Drain to a non-block-aligned remainder in the final block, then request
        // 1 more byte to force a refill that truncates `out.len() < cap`.
        let to_drain = ctr.out.len() - ctr.out_used - 11;
        let mut drain = alloc::vec![0x55u8; to_drain];
        ctr.apply_keystream(&mut drain).unwrap();
        ctr.apply_keystream(&mut probe).unwrap();

        assert!(ctr.ctr.iter().any(|&b| b != 0));
        assert!(!ctr.out.is_empty());
        assert!(ctr.out.len() < cap);
        assert!(ctr.out.iter().any(|&b| b != 0));
        assert_eq!(ctr.out_used, 1);

        ctr.zeroize();
        assert_eq!(ctr.ctr, alloc::vec![0u8; 16]);
        assert_eq!(ctr.out.len(), cap);
        assert!(ctr.out.iter().all(|&b| b == 0));
        assert_eq!(ctr.out_used, 0);
    }
}
