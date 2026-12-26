#[cfg(feature = "marshal")]
use bytes::BufMut;
#[cfg(feature = "marshal")]
use crown_derive::Marshal;

use crate::hash::DynHash;

use super::*;

/// BLAKE2b hash implementation with variable-length output.
///
/// This struct provides a BLAKE2b hasher that can generate checksums of
/// variable length between 1 and 64 bytes. It implements the [`DynHash`]
/// trait and supports keying for MAC (Message Authentication Code) generation.
#[derive(Clone)]
#[cfg_attr(feature = "marshal", derive(Marshal))]
#[cfg_attr(feature = "marshal", marshal(magic = b"b2b"))]
pub struct Blake2bVariable {
    h: [u64; 8],
    c: [u64; 2],
    block: [u8; BLOCK_SIZE],
    offset: usize,
    hash_size: usize,
    key: [u8; BLOCK_SIZE],
    key_len: usize,
}

impl Blake2bVariable {
    /// Create a [`DynHash`] hasher generating digests between 1 and 64 bytes.
    ///
    /// # Arguments
    ///
    /// * `hash_size` - The size of the hash output in bytes, must be between 1 and 64 inclusive
    /// * `key` - Optional key for keyed hashing, if provided must not exceed 64 bytes
    pub fn new(key: Option<&[u8]>, hash_size: usize) -> CryptoResult<Blake2bVariable> {
        let key = key.unwrap_or(&[]);

        if !(1..=SIZE).contains(&hash_size) {
            return Err(CryptoError::InvalidHashSize(hash_size));
        }
        if key.len() > SIZE {
            return Err(CryptoError::InvalidKeySize {
                expected: "< 64",
                actual: key.len(),
            });
        }

        let mut d = Blake2bVariable {
            h: [0u64; 8],
            c: [0u64; 2],
            block: [0u8; BLOCK_SIZE],
            offset: 0,
            key: [0u8; BLOCK_SIZE],
            key_len: key.len(),
            hash_size,
        };

        d.key[..key.len()].copy_from_slice(key);
        d.reset();
        Ok(d)
    }

    fn finalize(&self, hash: &mut [u8; SIZE]) {
        let mut block = [0u8; BLOCK_SIZE];
        block[..self.offset].copy_from_slice(&self.block[..self.offset]);
        let remaining = (BLOCK_SIZE - self.offset) as u64;

        let mut c = self.c;
        if c[0] < remaining {
            c[1] = c[1].wrapping_sub(1);
        }
        c[0] = c[0].wrapping_sub(remaining);

        let mut h = self.h;
        hash_blocks(&mut h, &mut c, 0xFFFFFFFFFFFFFFFF, &block);

        for (i, &v) in h.iter().enumerate() {
            let bytes = v.to_le_bytes();
            let start = 8 * i;
            if start < hash.len() {
                let end = (start + 8).min(hash.len());
                hash[start..end].copy_from_slice(&bytes[..end - start]);
            }
        }
    }
}

impl DynHash for Blake2bVariable {
    fn finalize_into(&mut self, out: &mut [u8]) -> CryptoResult<usize> {
        if out.len() < self.hash_size {
            return Err(CryptoError::BufferTooSmall);
        }
        let mut hash = [0u8; SIZE];
        self.finalize(&mut hash);
        out[..self.hash_size].copy_from_slice(&hash[..self.hash_size]);
        Ok(self.hash_size)
    }
}

impl HashUser for Blake2bVariable {
    fn reset(&mut self) {
        self.h = IV;
        self.h[0] ^= self.hash_size as u64 | ((self.key_len as u64) << 8) | (1 << 16) | (1 << 24);
        self.offset = 0;
        self.c[0] = 0;
        self.c[1] = 0;
        if self.key_len > 0 {
            self.block = self.key;
            self.offset = BLOCK_SIZE;
        }
    }

    fn size(&self) -> usize {
        self.hash_size
    }

    fn block_size(&self) -> usize {
        BLOCK_SIZE
    }
}

impl Update for Blake2bVariable {
    fn update(&mut self, mut p: &[u8]) {
        if self.offset > 0 {
            let remaining = BLOCK_SIZE - self.offset;
            if p.len() <= remaining {
                let len = p.len();
                self.block[self.offset..self.offset + len].copy_from_slice(p);
                self.offset += len;
                return;
            }
            self.block[self.offset..].copy_from_slice(&p[..remaining]);
            hash_blocks(&mut self.h, &mut self.c, 0, &self.block);
            self.offset = 0;
            p = &p[remaining..];
        }

        if p.len() > BLOCK_SIZE {
            let mut nn = p.len() & !(BLOCK_SIZE - 1);
            if p.len() == nn {
                nn -= BLOCK_SIZE;
            }
            hash_blocks(&mut self.h, &mut self.c, 0, &p[..nn]);
            p = &p[nn..];
        }

        if !p.is_empty() {
            let len = p.len();
            self.block[..len].copy_from_slice(p);
            self.offset += len;
        }
    }
}
