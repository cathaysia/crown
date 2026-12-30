//! OFB (Output Feedback) Mode.

use crate::block::{BlockCipher, BlockCipherMarker, MAX_BLOCK_SIZE};
use crate::error::{CryptoError, CryptoResult};
use crate::stream::StreamCipher;
use crate::utils::subtle::xor::xor_bytes;

use zeroize::Zeroize;

#[cfg(test)]
mod tests;

const STREAM_BUFFER_SIZE: usize = 512;
const _: () = assert!(STREAM_BUFFER_SIZE >= MAX_BLOCK_SIZE);

/// Conversion trait for turning a block cipher into OFB stream mode.
pub trait Ofb: Sized {
    /// Concrete OFB stream cipher type.
    type Cipher: StreamCipher + Send + Sync + 'static;

    /// Converts this block cipher into an OFB stream cipher initialized with `iv`.
    fn to_ofb(self, iv: &[u8]) -> CryptoResult<Self::Cipher>;
}

/// Marker trait selecting the generic [`OfbCipher`] driver.
pub trait OfbMarker {}
impl<T: BlockCipherMarker> OfbMarker for T {}

impl<T> Ofb for T
where
    T: BlockCipher + OfbMarker + Send + Sync + 'static,
{
    type Cipher = OfbCipher<T>;

    fn to_ofb(self, iv: &[u8]) -> CryptoResult<Self::Cipher> {
        OfbCipher::new(self, iv)
    }
}

/// Generic OFB stream cipher over any [`BlockCipher`].
pub struct OfbCipher<B: BlockCipher> {
    b: B,
    block_size: usize,
    cipher: [u8; MAX_BLOCK_SIZE],
    out: [u8; STREAM_BUFFER_SIZE],
    out_len: usize,
    out_used: usize,
}

impl<B: BlockCipher> core::fmt::Debug for OfbCipher<B> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("OfbCipher").finish_non_exhaustive()
    }
}

impl<B: BlockCipher> OfbCipher<B> {
    /// Creates a new OFB stream cipher wrapping `cipher` with the given `iv`.
    ///
    /// Returns [`CryptoError::InvalidIvSize`] if `iv.len() != cipher.block_size()`.
    pub fn new(cipher: B, iv: &[u8]) -> CryptoResult<Self> {
        let block_size = cipher.block_size();
        if block_size == 0 || block_size > MAX_BLOCK_SIZE {
            return Err(CryptoError::InvalidBlockSize(block_size));
        }
        if iv.len() != block_size {
            return Err(CryptoError::InvalidIvSize(iv.len()));
        }

        let mut cipher_buf = [0u8; MAX_BLOCK_SIZE];
        cipher_buf[..block_size].copy_from_slice(iv);

        Ok(Self {
            b: cipher,
            block_size,
            cipher: cipher_buf,
            out: [0u8; STREAM_BUFFER_SIZE],
            out_len: 0,
            out_used: 0,
        })
    }
}

impl<B: BlockCipher> OfbCipher<B> {
    fn zeroize_state(&mut self) {
        self.cipher.zeroize();
        self.out.zeroize();
        self.out_len.zeroize();
        self.out_used.zeroize();
        self.block_size.zeroize();
    }
}

impl<B: BlockCipher + Zeroize> Zeroize for OfbCipher<B> {
    fn zeroize(&mut self) {
        self.b.zeroize();
        self.zeroize_state();
    }
}

impl<B: BlockCipher> Drop for OfbCipher<B> {
    fn drop(&mut self) {
        self.zeroize_state();
    }
}

impl<B: BlockCipher> OfbCipher<B> {
    fn refill(&mut self) -> CryptoResult<()> {
        let bs = self.block_size;
        let mut remain = self.out_len - self.out_used;

        if remain > self.out_used {
            return Ok(());
        }

        // Move remaining data to the beginning
        self.out.copy_within(self.out_used..self.out_len, 0);

        while remain < STREAM_BUFFER_SIZE - bs {
            if let Err(err) = self.b.encrypt_block(&mut self.cipher[..bs]) {
                self.out[remain..].zeroize();
                self.out_len = remain;
                self.out_used = 0;
                return Err(err);
            }
            self.out[remain..remain + bs].copy_from_slice(&self.cipher[..bs]);
            remain += bs;
        }

        self.out[remain..].zeroize();
        self.out_len = remain;
        self.out_used = 0;
        Ok(())
    }
}

impl<B: BlockCipher> StreamCipher for OfbCipher<B> {
    fn apply_keystream(&mut self, mut inout: &mut [u8]) -> CryptoResult<()> {
        if self.block_size == 0 {
            return Err(CryptoError::InvalidBlockSize(0));
        }
        while !inout.is_empty() {
            if self.out_used >= self.out_len.saturating_sub(self.block_size) {
                self.refill()?;
            }

            let n = xor_bytes(inout, &self.out[self.out_used..self.out_len]);
            inout = &mut inout[n..];
            self.out_used += n;
        }

        Ok(())
    }
}

#[cfg(test)]
mod zeroize_tests {
    use super::*;
    use crate::block::aes::Aes;

    #[test]
    fn ofb_zeroize_clears_feedback_and_keystream_buffer() {
        let key = [0x11u8; 16];
        let iv = [0x22u8; 16];
        let cipher = Aes::new(&key).unwrap();
        let mut ofb = OfbCipher::new(cipher, &iv).unwrap();

        let mut data = [0x55u8; 24];
        ofb.apply_keystream(&mut data).unwrap();
        assert!(ofb.cipher[..16].iter().any(|&b| b != 0));
        assert!(ofb.out_len > 0);
        assert!(ofb.out[..ofb.out_len].iter().any(|&b| b != 0));
        assert_eq!(ofb.out_used, 24);
        assert!(ofb.out_len < STREAM_BUFFER_SIZE);

        ofb.zeroize();
        assert!(ofb.b.is_zeroized());
        assert_eq!(ofb.cipher, [0u8; MAX_BLOCK_SIZE]);
        assert_eq!(ofb.out, [0u8; STREAM_BUFFER_SIZE]);
        assert_eq!(ofb.out_len, 0);
        assert_eq!(ofb.out_used, 0);
        assert_eq!(ofb.block_size, 0);
    }
}
