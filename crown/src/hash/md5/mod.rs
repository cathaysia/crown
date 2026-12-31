//! Module md5 implements the MD5 hash algorithm as defined in RFC 1321.
//!
//! MD5 is a widely-used cryptographic hash algorithm that produces a
//! 128-bit hash value. It is commonly used for checksums, data
//! integrity verification, and fingerprinting non-critical data.
//!
//! # WARNING
//!
//! MD5 is cryptographically broken and should **not be used for secure
//! applications**. Instead, use a secure hash like SHA-256
//! (from [sha256](crate::hash::sha256::Sha256))
//!

mod block;
use block::block;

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

#[cfg(test)]
mod tests;

const INIT0: u32 = 0x67452301;
const INIT1: u32 = 0xEFCDAB89;
const INIT2: u32 = 0x98BADCFE;
const INIT3: u32 = 0x10325476;

/// MD5 legacy 128-bit message-digest algorithm (RFC 1321).
#[derive(Clone)]
pub struct Md5 {
    s: [u32; 4],
    x: [u8; 64],
    nx: usize,
    len: u64,
}

impl core::fmt::Debug for Md5 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Md5").finish_non_exhaustive()
    }
}

impl Md5 {
    pub(crate) const SIZE: usize = 16;
    pub(crate) const BLOCK_SIZE: usize = 64;

    /// Create a new MD5 hasher initialized to its standard IV.
    pub fn new() -> Self {
        let mut d = Self {
            s: [0; 4],
            x: [0; Self::BLOCK_SIZE],
            nx: 0,
            len: 0,
        };
        d.reset();
        d
    }

    fn check_sum(&mut self) -> [u8; Md5::SIZE] {
        let mut tmp = [0u8; 1 + 63 + 8];
        tmp[0] = 0x80;

        let pad = (55u64.wrapping_sub(self.len)) % 64;
        le_put_u64(&mut tmp[1 + pad as usize..], self.len << 3);
        self.update(&tmp[..1 + pad as usize + 8]);

        if self.nx != 0 {
            panic!("d.nx != 0");
        }

        let mut digest = [0u8; Md5::SIZE];
        for (i, &w) in self.s.iter().enumerate() {
            digest[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
        }
        digest
    }
}

impl Default for Md5 {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(feature = "marshal")]
const MAGIC: &[u8] = b"md5";
#[cfg(feature = "marshal")]
const MARSHALED_SIZE: usize = 3 + 4 * 4 + Md5::BLOCK_SIZE + 8 + 8;

#[cfg(feature = "marshal")]
#[cfg_attr(docsrs, doc(cfg(feature = "marshal")))]
impl Marshalable for Md5 {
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
        let mut x = [0u8; Self::BLOCK_SIZE];
        r.get_u32_slice_be(&mut s);
        r.copy_into(&mut x);
        let nx_u64 = r.get_u64_be();
        let len = r.get_u64_be();
        if nx_u64 >= Self::BLOCK_SIZE as u64 || nx_u64 != len % (Self::BLOCK_SIZE as u64) {
            return Err(CryptoError::InvalidHashState);
        }
        self.s = s;
        self.x = x;
        self.nx = nx_u64 as usize;
        self.len = len;
        Ok(())
    }
}

impl Update for Md5 {
    fn update(&mut self, mut p: &[u8]) {
        self.len = self.len.wrapping_add(p.len() as u64);

        if self.nx > 0 {
            let n = (Md5::BLOCK_SIZE - self.nx).min(p.len());
            self.x[self.nx..self.nx + n].copy_from_slice(&p[..n]);
            self.nx += n;
            if self.nx == Md5::BLOCK_SIZE {
                let x = self.x;
                block(self, &x);
                self.nx = 0;
            }
            p = &p[n..];
        }

        if p.len() >= Md5::BLOCK_SIZE {
            let n = p.len() & !(Md5::BLOCK_SIZE - 1);
            block(self, &p[..n]);
            p = &p[n..];
        }

        if !p.is_empty() {
            self.nx = p.len();
            self.x[..self.nx].copy_from_slice(p);
        }
    }
}

impl HashUser for Md5 {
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
        Md5::SIZE
    }

    fn block_size(&self) -> usize {
        Md5::BLOCK_SIZE
    }
}

impl Drop for Md5 {
    fn drop(&mut self) {
        self.s.zeroize();
        self.x.zeroize();
        self.nx.zeroize();
        self.len.zeroize();
    }
}

impl Hash<16> for Md5 {
    fn sum(&mut self) -> [u8; 16] {
        let mut d0 = self.clone();
        d0.check_sum()
    }

    fn finalize(mut self) -> [u8; 16] {
        self.check_sum()
    }
}

fn le_put_u64(b: &mut [u8], v: u64) {
    let bytes = v.to_le_bytes();
    b[0..8].copy_from_slice(&bytes);
}

/// Create a new [Hash] computing the Md5 checksum.
///
/// With the `marshal` feature, the hash also implements [crate::mac::hmac::Marshalable] to marshal
/// and unmarshal the internal state of the hash.
pub fn new_md5() -> Md5 {
    Md5::new()
}

/// Compute the Md5 checksum of the input.
#[must_use]
pub fn sum_md5(data: &[u8]) -> [u8; Md5::SIZE] {
    let mut d = new_md5();
    d.update(data);
    d.finalize()
}

#[cfg(all(test, feature = "marshal"))]
mod marshal_validation_tests {
    use super::*;

    #[test]
    fn unmarshal_rejects_mismatched_nx_and_len() {
        let mut d = Md5::new();
        d.update(b"abc");
        let mut buf = [0u8; MARSHALED_SIZE];
        d.marshal_into(&mut buf).unwrap();

        // Corrupt `nx` so `nx != len % 64` (previously accepted, then panicked in `check_sum`).
        let nx_off = 3 + 4 * 4 + Md5::BLOCK_SIZE;
        buf[nx_off..nx_off + 8].copy_from_slice(&5u64.to_be_bytes());
        let mut restored = Md5::new();
        assert_eq!(
            restored.unmarshal_binary(&buf),
            Err(CryptoError::InvalidHashState)
        );

        // Also reject `nx >= 64` with upper 32 bits set.
        buf[nx_off..nx_off + 8].copy_from_slice(&((1u64 << 32) | 3u64).to_be_bytes());
        assert_eq!(
            restored.unmarshal_binary(&buf),
            Err(CryptoError::InvalidHashState)
        );
    }
}
