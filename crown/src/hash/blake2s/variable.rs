#[cfg(feature = "marshal")]
use crate::hash::marshal_wire;
#[cfg(feature = "marshal")]
use crate::mac::hmac::Marshalable;
use zeroize::Zeroize;

use super::*;

#[cfg(feature = "marshal")]
const MAGIC: &[u8] = b"b2s";
#[cfg(feature = "marshal")]
const MARSHALED_SIZE: usize = 3 + 8 * 4 + 2 * 4 + 8 + BLOCK_SIZE + 8 + BLOCK_SIZE + 8;

/// Variable-output BLAKE2s hasher producing digests between 1 and 32 bytes.
#[derive(Clone)]
pub struct Blake2sVariable {
    h: [u32; 8],
    c: [u32; 2],
    size: usize,
    block: [u8; BLOCK_SIZE],
    offset: usize,
    key: [u8; BLOCK_SIZE],
    key_len: usize,
}

impl core::fmt::Debug for Blake2sVariable {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Blake2sVariable").finish_non_exhaustive()
    }
}

impl Blake2sVariable {
    fn zeroize_secrets(&mut self) {
        self.h.zeroize();
        self.c.zeroize();
        self.block.zeroize();
        self.offset.zeroize();
        self.key.zeroize();
        self.key_len.zeroize();
    }

    /// Creates a new variable-output BLAKE2s hasher with optional `key` (up to 32 bytes) and `hash_size` (1..=32).
    pub fn new(key: Option<&[u8]>, hash_size: usize) -> CryptoResult<Self> {
        let key_slice = key.unwrap_or(&[]);
        if !(1..=SIZE).contains(&hash_size) {
            return Err(CryptoError::InvalidHashSize(hash_size));
        }
        if key_slice.len() > SIZE {
            return Err(CryptoError::InvalidKeySize {
                expected: "<= 32",
                actual: key_slice.len(),
            });
        }
        let mut d = Self {
            h: [0; 8],
            c: [0; 2],
            size: hash_size,
            block: [0; BLOCK_SIZE],
            offset: 0,
            key: [0; BLOCK_SIZE],
            key_len: key_slice.len(),
        };

        d.key[..key_slice.len()].copy_from_slice(key_slice);
        d.reset_impl();

        Ok(d)
    }

    pub(crate) fn reset_impl(&mut self) {
        self.h = IV;
        self.h[0] ^= self.size as u32 | ((self.key_len as u32) << 8) | (1 << 16) | (1 << 24);
        self.offset = 0;
        self.c = [0; 2];

        if self.key_len > 0 {
            self.block = self.key;
            self.offset = BLOCK_SIZE;
        } else {
            self.block.zeroize();
        }
    }

    fn write_impl(&mut self, p: &[u8]) -> usize {
        let n = p.len();
        let mut p = p;

        if self.offset > 0 {
            let remaining = BLOCK_SIZE - self.offset;
            if n <= remaining {
                let copy_len = n.min(remaining);
                self.block[self.offset..self.offset + copy_len].copy_from_slice(&p[..copy_len]);
                self.offset += copy_len;
                return n;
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

        let copy_len = p.len().min(BLOCK_SIZE);
        self.block[..copy_len].copy_from_slice(&p[..copy_len]);
        self.offset += copy_len;

        n
    }

    fn sum_impl(&self) -> [u8; SIZE] {
        let mut hash = [0u8; SIZE];
        self.finalize(&mut hash);
        hash
    }

    fn finalize(&self, hash: &mut [u8; SIZE]) {
        let mut block = [0u8; BLOCK_SIZE];
        let mut h = self.h;
        let mut c = self.c;

        block[..self.offset].copy_from_slice(&self.block[..self.offset]);
        let remaining = (BLOCK_SIZE - self.offset) as u32;

        if c[0] < remaining {
            c[1] = c[1].wrapping_sub(1);
        }
        c[0] = c[0].wrapping_sub(remaining);

        hash_blocks(&mut h, &mut c, 0xFFFFFFFF, &block);

        for (i, &v) in h.iter().enumerate() {
            let bytes = v.to_le_bytes();
            hash[4 * i..4 * i + 4].copy_from_slice(&bytes);
        }
        block.zeroize();
        h.zeroize();
        c.zeroize();
    }
}

impl Drop for Blake2sVariable {
    fn drop(&mut self) {
        self.zeroize_secrets();
    }
}

#[cfg(feature = "marshal")]
#[cfg_attr(docsrs, doc(cfg(feature = "marshal")))]
impl Marshalable for Blake2sVariable {
    fn marshal_size(&self) -> usize {
        MARSHALED_SIZE
    }

    fn marshal_into(&self, out: &mut [u8]) -> CryptoResult<usize> {
        let mut w = marshal_wire::Writer::new(out, MARSHALED_SIZE)?;
        w.put_slice(MAGIC);
        w.put_u32_slice_be(&self.h);
        w.put_u32_slice_be(&self.c);
        w.put_u64_be(self.size as u64);
        w.put_slice(&self.block);
        w.put_u64_be(self.offset as u64);
        w.put_slice(&self.key);
        w.put_u64_be(self.key_len as u64);
        Ok(w.finish())
    }

    fn unmarshal_binary(&mut self, b: &[u8]) -> CryptoResult<()> {
        let mut r = marshal_wire::Reader::new(b, MAGIC, MARSHALED_SIZE)?;
        let mut h = [0u32; 8];
        let mut c = [0u32; 2];
        let mut block = [0u8; BLOCK_SIZE];
        let mut key = [0u8; BLOCK_SIZE];
        r.get_u32_slice_be(&mut h);
        r.get_u32_slice_be(&mut c);
        let size_u64 = r.get_u64_be();
        r.copy_into(&mut block);
        let offset_u64 = r.get_u64_be();
        r.copy_into(&mut key);
        let key_len_u64 = r.get_u64_be();

        if offset_u64 > BLOCK_SIZE as u64
            || !(1..=SIZE as u64).contains(&size_u64)
            || key_len_u64 > SIZE as u64
        {
            h.zeroize();
            c.zeroize();
            block.zeroize();
            key.zeroize();
            return Err(CryptoError::InvalidHashState);
        }

        self.h = h;
        self.c = c;
        self.size = size_u64 as usize;
        self.block = block;
        self.offset = offset_u64 as usize;
        self.key = key;
        self.key_len = key_len_u64 as usize;
        Ok(())
    }
}

impl Update for Blake2sVariable {
    fn update(&mut self, data: &[u8]) {
        self.write_impl(data);
    }
}

impl HashUser for Blake2sVariable {
    fn reset(&mut self) {
        self.reset_impl();
    }

    fn size(&self) -> usize {
        self.size
    }

    fn block_size(&self) -> usize {
        BLOCK_SIZE
    }
}

impl DynHash for Blake2sVariable {
    fn finalize_into(&mut self, out: &mut [u8]) -> CryptoResult<usize> {
        if out.len() < self.size {
            return Err(CryptoError::BufferTooSmall);
        }
        let mut v = self.sum_impl();
        out[..self.size].copy_from_slice(&v[..self.size]);
        v.zeroize();
        Ok(self.size)
    }
}

#[cfg(test)]
mod hygiene_tests {
    use super::*;

    #[test]
    fn blake2s_variable_zeroizes_and_validates_key_size() {
        assert_eq!(
            Blake2sVariable::new(Some(&[0u8; 33]), 16).err(),
            Some(CryptoError::InvalidKeySize {
                expected: "<= 32",
                actual: 33,
            })
        );
        let mut h = Blake2sVariable::new(Some(&[0xa5u8; 32]), 16).unwrap();
        h.update(b"secret blake2s payload");
        assert!(h.key.iter().any(|&b| b != 0));
        assert!(h.h.iter().any(|&w| w != 0));
        assert!(h.block.iter().any(|&b| b != 0));
        assert!(h.c.iter().any(|&w| w != 0));

        h.zeroize_secrets();
        assert_eq!(h.key, [0u8; BLOCK_SIZE]);
        assert_eq!(h.h, [0u32; 8]);
        assert_eq!(h.block, [0u8; BLOCK_SIZE]);
        assert_eq!(h.c, [0u32; 2]);
        assert_eq!(h.offset, 0);
        assert_eq!(h.key_len, 0);
    }
}
