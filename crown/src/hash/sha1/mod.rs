//! Module sha1 implements the SHA-1 hash algorithm as defined in RFC 3174.
//!
//! # WARNING
//!
//! SHA-1 is cryptographically broken and should not be used for secure
//! applications. You should try the [sha256](crate::hash::sha256),
//! [sha512](crate::hash::sha512) or the [sha3](crate::hash::sha3).
//!
mod block;
use block::block;

#[cfg(test)]
mod tests;

#[cfg(feature = "marshal")]
use crate::error::{CryptoError, CryptoResult};
#[cfg(feature = "marshal")]
use crate::hash::marshal_wire;
#[cfg(feature = "marshal")]
use crate::mac::hmac::Marshalable;
use crate::{
    core::Update,
    hash::{Hash, HashUser},
};
use zeroize::Zeroize;

const CHUNK: usize = 64;
const INIT0: u32 = 0x67452301;
const INIT1: u32 = 0xEFCDAB89;
const INIT2: u32 = 0x98BADCFE;
const INIT3: u32 = 0x10325476;
const INIT4: u32 = 0xC3D2E1F0;

/// [Sha1] is a SHA-1 hash implementation.
#[derive(Clone)]
pub struct Sha1 {
    h: [u32; 5],
    x: [u8; CHUNK],
    nx: usize,
    len: u64,
}

impl core::fmt::Debug for Sha1 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Sha1").finish_non_exhaustive()
    }
}

impl Sha1 {
    /// SHA-1 digest size in bytes (20).
    pub const SIZE: usize = 20;
    /// SHA-1 compression block size in bytes (64).
    pub const BLOCK_SIZE: usize = 64;

    /// Create a new SHA-1 hasher initialized to its standard IV.
    pub fn new() -> Self {
        let mut d = Self {
            h: [0; 5],
            x: [0; CHUNK],
            nx: 0,
            len: 0,
        };
        d.reset();
        d
    }

    fn check_sum(&mut self) -> [u8; Sha1::SIZE] {
        let len = self.len;

        // Padding. Add a 1 bit and 0 bits until 56 bytes mod 64.
        let mut tmp = [0u8; 64 + 8];
        tmp[0] = 0x80;

        let t = if len % 64 < 56 {
            56 - len % 64
        } else {
            64 + 56 - len % 64
        };

        // Length in bits.
        let len_bits = len << 3;
        let padlen = &mut tmp[..t as usize + 8];
        padlen[t as usize..].copy_from_slice(&len_bits.to_be_bytes());

        self.update(padlen);

        if self.nx != 0 {
            panic!("d.nx != 0");
        }

        let mut digest = [0u8; Sha1::SIZE];
        for (i, &w) in self.h.iter().enumerate() {
            digest[i * 4..i * 4 + 4].copy_from_slice(&w.to_be_bytes());
        }

        digest
    }

    /// Computes the same result as [`Hash::sum`] in constant time, appending the digest to `input`.
    #[cfg(feature = "alloc")]
    #[cfg_attr(docsrs, doc(cfg(feature = "alloc")))]
    #[must_use]
    pub fn constant_time_sum(&self, input: &[u8]) -> alloc::vec::Vec<u8> {
        let mut d0 = self.clone();
        let hash = d0.const_sum();
        let mut result = alloc::vec::Vec::from(input);
        result.extend_from_slice(&hash);
        result
    }

    #[cfg(feature = "alloc")]
    fn const_sum(&mut self) -> [u8; Sha1::SIZE] {
        let mut length = [0u8; 8];
        let l = self.len << 3;
        (0..8).for_each(|i| {
            length[i] = (l >> (56 - 8 * i)) as u8;
        });

        let nx = self.nx as u8;
        let t = nx.wrapping_sub(56);
        let mask1b = ((t as i8) >> 7) as u8;

        let mut separator = 0x80u8;
        for i in 0..CHUNK {
            let mask = (((i as u8).wrapping_sub(nx) as i8) >> 7) as u8;

            self.x[i] = (!mask & separator) | (mask & self.x[i]);
            separator &= mask;

            if i >= 56 {
                self.x[i] |= mask1b & length[i - 56];
            }
        }

        {
            let x = self.x;
            block(self, &x);
        }

        let mut digest = [0u8; Sha1::SIZE];
        for (i, &s) in self.h.iter().enumerate() {
            digest[i * 4] = mask1b & (s >> 24) as u8;
            digest[i * 4 + 1] = mask1b & (s >> 16) as u8;
            digest[i * 4 + 2] = mask1b & (s >> 8) as u8;
            digest[i * 4 + 3] = mask1b & s as u8;
        }

        for i in 0..CHUNK {
            if i < 56 {
                self.x[i] = separator;
                separator = 0;
            } else {
                self.x[i] = length[i - 56];
            }
        }

        {
            let x = self.x;
            block(self, &x);
        }
        for (i, &s) in self.h.iter().enumerate() {
            digest[i * 4] |= !mask1b & (s >> 24) as u8;
            digest[i * 4 + 1] |= !mask1b & (s >> 16) as u8;
            digest[i * 4 + 2] |= !mask1b & (s >> 8) as u8;
            digest[i * 4 + 3] |= !mask1b & s as u8;
        }

        digest
    }
}

impl Update for Sha1 {
    fn update(&mut self, mut p: &[u8]) {
        self.len = self.len.wrapping_add(p.len() as u64);

        if self.nx > 0 {
            let n = core::cmp::min(CHUNK - self.nx, p.len());
            self.x[self.nx..self.nx + n].copy_from_slice(&p[..n]);
            self.nx += n;
            if self.nx == CHUNK {
                {
                    let x = self.x;
                    block(self, &x);
                }
                self.nx = 0;
            }
            p = &p[n..];
        }

        if p.len() >= CHUNK {
            let n = p.len() & !(CHUNK - 1);
            block(self, &p[..n]);
            p = &p[n..];
        }

        if !p.is_empty() {
            self.nx = p.len();
            self.x[..self.nx].copy_from_slice(p);
        }
    }
}

impl HashUser for Sha1 {
    fn reset(&mut self) {
        self.h[0] = INIT0;
        self.h[1] = INIT1;
        self.h[2] = INIT2;
        self.h[3] = INIT3;
        self.h[4] = INIT4;
        self.x.zeroize();
        self.nx = 0;
        self.len = 0;
    }

    fn size(&self) -> usize {
        Sha1::SIZE
    }

    fn block_size(&self) -> usize {
        Sha1::BLOCK_SIZE
    }
}

impl Drop for Sha1 {
    fn drop(&mut self) {
        self.h.zeroize();
        self.x.zeroize();
        self.nx.zeroize();
        self.len.zeroize();
    }
}

impl Hash<20> for Sha1 {
    fn sum(&mut self) -> [u8; 20] {
        let mut d0 = self.clone();
        d0.check_sum()
    }

    fn finalize(mut self) -> [u8; 20] {
        self.check_sum()
    }
}

impl Default for Sha1 {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(feature = "marshal")]
const MAGIC: &[u8] = b"sha\x01";
#[cfg(feature = "marshal")]
const MARSHALED_SIZE: usize = 4 + 5 * 4 + CHUNK + 8 + 8;

#[cfg(feature = "marshal")]
#[cfg_attr(docsrs, doc(cfg(feature = "marshal")))]
impl Marshalable for Sha1 {
    fn marshal_size(&self) -> usize {
        MARSHALED_SIZE
    }

    fn marshal_into(&self, out: &mut [u8]) -> CryptoResult<usize> {
        let mut w = marshal_wire::Writer::new(out, MARSHALED_SIZE)?;
        w.put_slice(MAGIC);
        w.put_u32_slice_be(&self.h);
        w.put_slice(&self.x);
        w.put_u64_be(self.nx as u64);
        w.put_u64_be(self.len);
        Ok(w.finish())
    }

    fn unmarshal_binary(&mut self, b: &[u8]) -> CryptoResult<()> {
        let mut r = marshal_wire::Reader::new(b, MAGIC, MARSHALED_SIZE)?;
        let mut h = [0u32; 5];
        let mut x = [0u8; CHUNK];
        r.get_u32_slice_be(&mut h);
        r.copy_into(&mut x);
        let nx_u64 = r.get_u64_be();
        let len = r.get_u64_be();
        if nx_u64 >= CHUNK as u64 || nx_u64 != len % (CHUNK as u64) {
            return Err(CryptoError::InvalidHashState);
        }
        self.h = h;
        self.x = x;
        self.nx = nx_u64 as usize;
        self.len = len;
        Ok(())
    }
}

/// Create a new [Hash] computing the SHA1 checksum.
pub fn new() -> Sha1 {
    Sha1::new()
}

/// Compute the SHA-1 checksum of the data.
#[must_use]
pub fn sum(data: &[u8]) -> [u8; Sha1::SIZE] {
    let mut d = new();
    d.update(data);
    d.finalize()
}

#[cfg(all(test, feature = "marshal"))]
mod marshal_validation_tests {
    use super::*;

    #[test]
    fn unmarshal_rejects_mismatched_nx_and_len() {
        let mut d = Sha1::new();
        d.update(b"abc");
        let mut buf = [0u8; MARSHALED_SIZE];
        d.marshal_into(&mut buf).unwrap();

        // Corrupt `nx` so `nx != len % 64` (previously accepted, then panicked in `check_sum`).
        let nx_off = 4 + 5 * 4 + CHUNK;
        buf[nx_off..nx_off + 8].copy_from_slice(&5u64.to_be_bytes());
        let mut restored = Sha1::new();
        assert_eq!(
            restored.unmarshal_binary(&buf),
            Err(CryptoError::InvalidHashState)
        );

        // Also reject `nx >= 64` even with upper 32 bits set (32-bit truncation guard).
        buf[nx_off..nx_off + 8].copy_from_slice(&((1u64 << 32) | 3u64).to_be_bytes());
        assert_eq!(
            restored.unmarshal_binary(&buf),
            Err(CryptoError::InvalidHashState)
        );
    }
}
