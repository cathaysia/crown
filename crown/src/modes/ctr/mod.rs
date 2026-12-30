#[cfg(test)]
mod aes_tests;
#[cfg(test)]
mod tests;

use crate::block::aes;
use crate::block::{BlockCipher, BlockCipherMarker, MAX_BLOCK_SIZE};
use crate::error::{CryptoError, CryptoResult};
use crate::stream::StreamCipher;
use crate::utils::subtle::xor::xor_bytes;
use zeroize::Zeroize;

const STREAM_BUFFER_SIZE: usize = 512;
const _: () = assert!(STREAM_BUFFER_SIZE >= MAX_BLOCK_SIZE);

/// Conversion trait for turning a block cipher into CTR stream mode.
pub trait Ctr: Sized {
    /// Concrete CTR stream cipher type.
    type Cipher: StreamCipher + Send + Sync + 'static;

    /// Converts this block cipher into a CTR stream cipher initialized with `iv`.
    fn to_ctr(self, iv: &[u8]) -> CryptoResult<Self::Cipher>;
}

/// Marker trait selecting the portable [`CtrCipher`] driver for non-AES block ciphers.
pub trait CtrMarker {}
impl<T: BlockCipherMarker> CtrMarker for T {}

/// AES-CTR stream cipher backed by hardware-accelerated AES-CTR routines when available.
pub struct AesCtr {
    c: aes::ctr::Ctr,
}

impl core::fmt::Debug for AesCtr {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AesCtr").finish_non_exhaustive()
    }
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
    block_size: usize,
    ctr: [u8; MAX_BLOCK_SIZE],
    out: [u8; STREAM_BUFFER_SIZE],
    out_len: usize,
    out_used: usize,
}

impl<B: BlockCipher> core::fmt::Debug for CtrCipher<B> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CtrCipher").finish_non_exhaustive()
    }
}

impl<B: BlockCipher> CtrCipher<B> {
    /// Creates a new CTR stream cipher wrapping `cipher` with the given `iv`.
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

        let mut ctr = [0u8; MAX_BLOCK_SIZE];
        ctr[..block_size].copy_from_slice(iv);

        Ok(Self {
            b: cipher,
            block_size,
            ctr,
            out: [0u8; STREAM_BUFFER_SIZE],
            out_len: 0,
            out_used: 0,
        })
    }
}

impl<B: BlockCipher> CtrCipher<B> {
    fn zeroize_state(&mut self) {
        self.ctr.zeroize();
        self.out.zeroize();
        self.out_len.zeroize();
        self.out_used.zeroize();
        self.block_size.zeroize();
    }
}

impl<B: BlockCipher + Zeroize> Zeroize for CtrCipher<B> {
    fn zeroize(&mut self) {
        self.b.zeroize();
        self.zeroize_state();
    }
}

impl<B: BlockCipher> Drop for CtrCipher<B> {
    fn drop(&mut self) {
        self.zeroize_state();
    }
}

impl<B: BlockCipher> CtrCipher<B> {
    fn refill(&mut self) -> CryptoResult<()> {
        let bs = self.block_size;
        let mut remain = self.out_len - self.out_used;

        // Move remaining data to the beginning
        self.out.copy_within(self.out_used..self.out_len, 0);

        while remain <= STREAM_BUFFER_SIZE - bs {
            self.out[remain..remain + bs].copy_from_slice(&self.ctr[..bs]);
            if let Err(err) = self.b.encrypt_block(&mut self.out[remain..remain + bs]) {
                self.out[remain..].zeroize();
                self.out_len = remain;
                self.out_used = 0;
                return Err(err);
            }
            remain += bs;

            // Increment counter
            for i in (0..bs).rev() {
                self.ctr[i] = self.ctr[i].wrapping_add(1);
                if self.ctr[i] != 0 {
                    break;
                }
            }
        }

        self.out[remain..].zeroize();
        self.out_len = remain;
        self.out_used = 0;
        Ok(())
    }
}

impl<B: BlockCipher> StreamCipher for CtrCipher<B> {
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
    use crate::block::sm4::Sm4;

    #[test]
    fn ctr_zeroize_clears_counter_and_keystream_buffer() {
        let key = [0x42u8; 16];
        let iv = [0x99u8; 16];
        let cipher = Sm4::new(&key).unwrap();
        let mut ctr = CtrCipher::new(cipher, &iv).unwrap();

        let mut probe = [0x55u8; 1];
        ctr.apply_keystream(&mut probe).unwrap();
        // Drain to a non-block-aligned remainder in the final block, then request
        // 1 more byte to force a refill that leaves `out_len < STREAM_BUFFER_SIZE`.
        let to_drain = ctr.out_len - ctr.out_used - 11;
        let mut drain = [0x55u8; STREAM_BUFFER_SIZE];
        ctr.apply_keystream(&mut drain[..to_drain]).unwrap();
        ctr.apply_keystream(&mut probe).unwrap();

        assert!(ctr.ctr[..16].iter().any(|&b| b != 0));
        assert!(ctr.out_len > 0);
        assert!(ctr.out_len < STREAM_BUFFER_SIZE);
        assert!(ctr.out[..ctr.out_len].iter().any(|&b| b != 0));
        assert_eq!(ctr.out_used, 1);

        ctr.zeroize();
        assert_eq!(ctr.b.ek, [0u32; 32]);
        assert_eq!(ctr.b.dk, [0u32; 32]);
        assert_eq!(ctr.ctr, [0u8; MAX_BLOCK_SIZE]);
        assert_eq!(ctr.out, [0u8; STREAM_BUFFER_SIZE]);
        assert_eq!(ctr.out_len, 0);
        assert_eq!(ctr.out_used, 0);
        assert_eq!(ctr.block_size, 0);
    }
}
