//! OFB (Output Feedback) Mode.

use crate::block::BlockCipher;
use crate::block::BlockCipherMarker;
use crate::error::{CryptoError, CryptoResult};
use crate::stream::StreamCipher;
use crate::utils::subtle::xor::xor_bytes;

use alloc::vec::Vec;
use zeroize::Zeroize;

#[cfg(test)]
mod tests;

const STREAM_BUFFER_SIZE: usize = 512;

pub trait Ofb {
    fn to_ofb(self, iv: &[u8]) -> CryptoResult<impl StreamCipher + 'static>;
}

pub trait OfbMarker {}
impl<T: BlockCipherMarker> OfbMarker for T {}

impl<T> Ofb for T
where
    T: BlockCipher + OfbMarker + 'static,
{
    fn to_ofb(self, iv: &[u8]) -> CryptoResult<impl StreamCipher + 'static> {
        let block_size = self.block_size();
        if iv.len() != block_size {
            return Err(CryptoError::InvalidIvSize(iv.len()));
        }

        let buf_size = STREAM_BUFFER_SIZE.max(block_size);

        Ok(OfbImpl {
            b: self,
            cipher: iv.to_vec(),
            out: Vec::with_capacity(buf_size),
            out_used: 0,
        })
    }
}

struct OfbImpl<B: BlockCipher> {
    b: B,
    cipher: Vec<u8>,
    out: Vec<u8>,
    out_used: usize,
}

impl<B: BlockCipher> Zeroize for OfbImpl<B> {
    fn zeroize(&mut self) {
        self.cipher.as_mut_slice().zeroize();
        let cap = self.out.capacity();
        self.out.resize(cap, 0);
        self.out.as_mut_slice().zeroize();
        self.out_used.zeroize();
    }
}

impl<B: BlockCipher> Drop for OfbImpl<B> {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl<B: BlockCipher> OfbImpl<B> {
    fn refill(&mut self) {
        let bs = self.b.block_size();
        let remain = self.out.len() - self.out_used;

        if remain > self.out_used {
            return;
        }

        // Move remaining data to the beginning
        self.out.copy_within(self.out_used.., 0);
        self.out.resize(self.out.capacity(), 0);

        let mut remain = remain;
        while remain < self.out.len() - bs {
            self.b.encrypt_block(&mut self.cipher);
            self.out[remain..remain + bs].copy_from_slice(&self.cipher);
            remain += bs;
        }

        self.out[remain..].zeroize();
        self.out.truncate(remain);
        self.out_used = 0;
    }
}

impl<B: BlockCipher> StreamCipher for OfbImpl<B> {
    fn apply_keystream(&mut self, mut inout: &mut [u8]) -> CryptoResult<()> {
        while !inout.is_empty() {
            if self.out_used >= self.out.len().saturating_sub(self.b.block_size()) {
                self.refill();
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
    use crate::block::aes::Aes;

    #[test]
    fn ofb_zeroize_clears_feedback_and_keystream_buffer() {
        let key = [0x11u8; 16];
        let iv = [0x22u8; 16];
        let cipher = Aes::new(&key).unwrap();
        let buf_size = STREAM_BUFFER_SIZE.max(cipher.block_size());
        let mut ofb = OfbImpl {
            b: cipher,
            cipher: iv.to_vec(),
            out: Vec::with_capacity(buf_size),
            out_used: 0,
        };

        let mut data = [0x55u8; 24];
        ofb.apply_keystream(&mut data).unwrap();
        assert!(ofb.cipher.iter().any(|&b| b != 0));
        assert!(!ofb.out.is_empty());
        assert!(ofb.out.iter().any(|&b| b != 0));
        assert_eq!(ofb.out_used, 24);
        let cap = ofb.out.capacity();
        assert!(ofb.out.len() < cap);

        ofb.zeroize();
        assert_eq!(ofb.cipher, alloc::vec![0u8; 16]);
        assert_eq!(ofb.out.len(), cap);
        assert!(ofb.out.iter().all(|&b| b == 0));
        assert_eq!(ofb.out_used, 0);
    }
}
