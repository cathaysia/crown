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

pub trait Ctr {
    fn to_ctr(self, iv: &[u8]) -> CryptoResult<impl StreamCipher + 'static>;
}

pub trait CtrMarker {}
impl<T: BlockCipherMarker> CtrMarker for T {}

impl Ctr for aes::Aes {
    fn to_ctr(self, iv: &[u8]) -> CryptoResult<impl StreamCipher + 'static> {
        Ok(AesCtrWrapper {
            c: aes::ctr::Ctr::new(self, iv)?,
        })
    }
}

impl<T> Ctr for T
where
    T: BlockCipher + CtrMarker + 'static,
{
    fn to_ctr(self, iv: &[u8]) -> CryptoResult<impl StreamCipher + 'static> {
        if iv.len() != self.block_size() {
            return Err(CryptoError::InvalidIvSize(iv.len()));
        }

        let buf_size = STREAM_BUFFER_SIZE.max(self.block_size());

        Ok(CtrImpl {
            b: self,
            ctr: iv.to_vec(),
            out: Vec::with_capacity(buf_size),
            out_used: 0,
        })
    }
}

struct CtrImpl<B: BlockCipher> {
    b: B,
    ctr: Vec<u8>,
    out: Vec<u8>,
    out_used: usize,
}

impl<B: BlockCipher> Zeroize for CtrImpl<B> {
    fn zeroize(&mut self) {
        self.ctr.as_mut_slice().zeroize();
        let cap = self.out.capacity();
        self.out.resize(cap, 0);
        self.out.as_mut_slice().zeroize();
        self.out_used.zeroize();
    }
}

impl<B: BlockCipher> Drop for CtrImpl<B> {
    fn drop(&mut self) {
        self.zeroize();
    }
}

struct AesCtrWrapper {
    c: aes::ctr::Ctr,
}

impl StreamCipher for AesCtrWrapper {
    fn apply_keystream(&mut self, inout: &mut [u8]) -> CryptoResult<()> {
        self.c.apply_keystream(inout)
    }
}

impl<B: BlockCipher> CtrImpl<B> {
    fn refill(&mut self) {
        let remain = self.out.len() - self.out_used;

        // Move remaining data to the beginning
        self.out.copy_within(self.out_used.., 0);
        self.out.resize(self.out.capacity(), 0);

        let bs = self.b.block_size();
        let mut remain = remain;

        while remain <= self.out.len() - bs {
            self.out[remain..remain + bs].copy_from_slice(&self.ctr);
            self.b.encrypt_block(&mut self.out[remain..remain + bs]);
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
    }
}

impl<B: BlockCipher> StreamCipher for CtrImpl<B> {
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
    use crate::block::sm4::Sm4;

    #[test]
    fn ctr_zeroize_clears_counter_and_keystream_buffer() {
        let key = [0x42u8; 16];
        let iv = [0x99u8; 16];
        let cipher = Sm4::new(&key).unwrap();
        let buf_size = STREAM_BUFFER_SIZE.max(cipher.block_size());
        let mut ctr = CtrImpl {
            b: cipher,
            ctr: iv.to_vec(),
            out: Vec::with_capacity(buf_size),
            out_used: 0,
        };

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
