//! Module md4 implements the MD4 hash algorithm as defined in RFC 1320.
//!
//! MD4 is a widely-used cryptographic hash algorithm that produces a
//! 128-bit hash value. It is commonly used for checksums, data
//! integrity verification, and fingerprinting non-critical data.
//!
//! # WARNING
//!
//! Deprecated: MD4 is cryptographically broken and should only be used
//! where compatibility with legacy systems, not security, is the goal. Instead,
//! use a secure hash like SHA-256 (from [sha256](crate::hash::sha256::Sha256)).

mod block;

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

/// MD4 legacy 128-bit message-digest algorithm (RFC 1320).
#[derive(Clone)]
pub struct Md4 {
    s: [u32; 4],
    x: [u8; CHUNK],
    nx: usize,
    len: u64,
}

impl core::fmt::Debug for Md4 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Md4").finish_non_exhaustive()
    }
}

impl Md4 {
    /// The blocksize of MD4 in bytes.
    const BLOCK_SIZE: usize = 64;
    /// The size of an MD4 checksum in bytes.
    const SIZE: usize = 16;

    /// Create a new MD4 hasher initialized to its standard IV.
    pub fn new() -> Self {
        let mut d = Self {
            s: [0; 4],
            x: [0; CHUNK],
            nx: 0,
            len: 0,
        };
        d.reset();
        d
    }
}

impl Default for Md4 {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(feature = "marshal")]
const MAGIC: &[u8] = b"md4";
#[cfg(feature = "marshal")]
const MARSHALED_SIZE: usize = 3 + 4 * 4 + CHUNK + 8 + 8;

#[cfg(feature = "marshal")]
#[cfg_attr(docsrs, doc(cfg(feature = "marshal")))]
impl Marshalable for Md4 {
    fn marshal_size(&self) -> usize {
        MARSHALED_SIZE
    }

    fn marshal_into(&self, out: &mut [u8]) -> CryptoResult<usize> {
        let mut w = marshal_wire::Writer::new(out, MARSHALED_SIZE)?;
        w.put_slice(MAGIC);
        w.put_u32_slice_be(&self.s);
        w.put_slice(&self.x);
        w.put_u64_be(self.nx as u64);
        w.put_u64_be(self.len);
        Ok(w.finish())
    }

    fn unmarshal_binary(&mut self, b: &[u8]) -> CryptoResult<()> {
        let mut r = marshal_wire::Reader::new(b, MAGIC, MARSHALED_SIZE)?;
        let mut s = [0u32; 4];
        let mut x = [0u8; CHUNK];
        r.get_u32_slice_be(&mut s);
        r.copy_into(&mut x);
        let nx_u64 = r.get_u64_be();
        let len = r.get_u64_be();
        if nx_u64 >= CHUNK as u64 || nx_u64 != len % (CHUNK as u64) {
            return Err(CryptoError::InvalidHashState);
        }
        self.s = s;
        self.x = x;
        self.nx = nx_u64 as usize;
        self.len = len;
        Ok(())
    }
}

impl Update for Md4 {
    fn update(&mut self, mut p: &[u8]) {
        self.len = self.len.wrapping_add(p.len() as u64);

        if self.nx > 0 {
            let n = core::cmp::min(p.len(), CHUNK - self.nx);
            self.x[self.nx..self.nx + n].copy_from_slice(&p[..n]);
            self.nx += n;
            if self.nx == CHUNK {
                let src = self.x;
                block::block(self, &src);
                self.nx = 0;
            }
            p = &p[n..];
        }

        let n = block::block(self, p);
        p = &p[n..];

        if !p.is_empty() {
            self.nx = p.len();
            self.x[..self.nx].copy_from_slice(p);
        }
    }
}

impl HashUser for Md4 {
    fn reset(&mut self) {
        self.s[0] = INIT0;
        self.s[1] = INIT1;
        self.s[2] = INIT2;
        self.s[3] = INIT3;
        self.x.zeroize();
        self.nx = 0;
        self.len = 0;
    }

    fn size(&self) -> usize {
        Self::SIZE
    }

    fn block_size(&self) -> usize {
        Self::BLOCK_SIZE
    }
}

impl Md4 {
    fn check_sum(&mut self) -> [u8; 16] {
        // Padding. Add a 1 bit and 0 bits until 56 bytes mod 64.
        let len = self.len;
        let mut tmp = [0u8; 64];
        tmp[0] = 0x80;

        if len % 64 < 56 {
            self.update(&tmp[0..(56 - (len % 64) as usize)]);
        } else {
            self.update(&tmp[0..(64 + 56 - (len % 64) as usize)]);
        }

        // Length in bits.
        let len_bits = len << 3;
        (0..8).for_each(|i| {
            tmp[i] = (len_bits >> (8 * i)) as u8;
        });
        self.update(&tmp[0..8]);

        if self.nx != 0 {
            panic!("d.nx != 0");
        }

        let mut result = [0u8; 16];
        for (i, &w) in self.s.iter().enumerate() {
            result[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
        }
        result
    }
}

impl Drop for Md4 {
    fn drop(&mut self) {
        self.s.zeroize();
        self.x.zeroize();
        self.nx.zeroize();
        self.len.zeroize();
    }
}

impl Hash<16> for Md4 {
    fn sum(&mut self) -> [u8; 16] {
        let mut d = self.clone();
        d.check_sum()
    }

    fn finalize(mut self) -> [u8; 16] {
        self.check_sum()
    }
}

/// Create a new [Hash] computing the Md4 checksum.
///
/// With the `marshal` feature, the hash also implements [crate::mac::hmac::Marshalable] to marshal and unmarshal
/// the internal state of the hash.
pub fn new_md4() -> Md4 {
    Md4::new()
}

/// Compute the Md4 checksum of the input.
#[must_use]
pub fn sum_md4(input: &[u8]) -> [u8; 16] {
    let mut h = new_md4();
    h.update(input);
    h.finalize()
}

#[cfg(all(test, feature = "marshal"))]
mod marshal_validation_tests {
    use super::*;

    #[test]
    fn unmarshal_rejects_mismatched_nx_and_len() {
        let mut d = Md4::new();
        d.update(b"abc");
        let mut buf = [0u8; MARSHALED_SIZE];
        d.marshal_into(&mut buf).unwrap();

        let mut restored = Md4::new();
        restored.unmarshal_binary(&buf).unwrap();
        assert_eq!(restored.sum(), d.sum());

        // Corrupt `nx` so `nx != len % 64` (previously accepted, then panicked in `check_sum`).
        let nx_off = 3 + 4 * 4 + CHUNK;
        buf[nx_off..nx_off + 8].copy_from_slice(&5u64.to_be_bytes());
        assert_eq!(
            restored.unmarshal_binary(&buf),
            Err(CryptoError::InvalidHashState)
        );

        // Also reject `nx >= 64` even with the upper 32 bits set (32-bit truncation guard).
        buf[nx_off..nx_off + 8].copy_from_slice(&((1u64 << 32) | 3u64).to_be_bytes());
        assert_eq!(
            restored.unmarshal_binary(&buf),
            Err(CryptoError::InvalidHashState)
        );
    }
}
