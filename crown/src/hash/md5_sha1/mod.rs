//! Module md5_sha1 implements the MD5+SHA1 composite hash used by legacy
//! TLS RSA/DSA signature schemes (e.g. the TLS 1.0/1.1
//! `MD5-SHA1` combination digest, OpenSSL `EVP_md5_sha1`).
//!
//! The digest of a message `M` is defined as `MD5(M) || SHA1(M)` — 16 bytes
//! of MD5 followed by 20 bytes of SHA-1, for a total of 32 bytes. Both
//! member hashes consume the full message independently.
//!
//! # WARNING
//!
//! MD5 is cryptographically broken and this combination only exists for
//! compatibility with legacy protocols. It MUST NOT be used outside of
//! verifying or producing legacy TLS signature inputs.

#[cfg(test)]
mod tests;

#[cfg(feature = "marshal")]
use crate::error::{CryptoError, CryptoResult};
#[cfg(feature = "marshal")]
use crate::mac::hmac::Marshalable;
use crate::{
    core::Update,
    hash::{md5::Md5, sha1::Sha1, Hash, HashUser},
};

/// The size of the combined MD5-SHA1 digest in bytes.
pub const SIZE: usize = 36;
/// The block size shared by both member hashes, in bytes.
pub const BLOCK_SIZE: usize = 64;

/// Composite MD5 + SHA-1 36-byte legacy TLS/SSLv3 digest.
#[derive(Clone)]
pub struct Md5Sha1 {
    md5: Md5,
    sha1: Sha1,
}

impl core::fmt::Debug for Md5Sha1 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Md5Sha1").finish_non_exhaustive()
    }
}

impl Md5Sha1 {
    /// Create a new MD5+SHA1 composite hasher.
    pub fn new() -> Self {
        Self {
            md5: Md5::new(),
            sha1: Sha1::new(),
        }
    }
}

impl Default for Md5Sha1 {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(feature = "marshal")]
const MAGIC: &[u8] = b"md5s";

#[cfg(feature = "marshal")]
#[cfg_attr(docsrs, doc(cfg(feature = "marshal")))]
impl Marshalable for Md5Sha1 {
    fn marshal_size(&self) -> usize {
        MAGIC.len() + self.md5.marshal_size() + self.sha1.marshal_size()
    }

    fn marshal_into(&self, out: &mut [u8]) -> CryptoResult<usize> {
        let total = self.marshal_size();
        if out.len() < total {
            return Err(CryptoError::BufferTooSmall);
        }
        out[..MAGIC.len()].copy_from_slice(MAGIC);
        let md5_len = self.md5.marshal_into(&mut out[MAGIC.len()..])?;
        let sha1_len = self.sha1.marshal_into(&mut out[MAGIC.len() + md5_len..])?;
        Ok(MAGIC.len() + md5_len + sha1_len)
    }

    fn unmarshal_binary(&mut self, b: &[u8]) -> CryptoResult<()> {
        if b.len() < MAGIC.len() || &b[..MAGIC.len()] != MAGIC {
            return Err(CryptoError::InvalidHashIdentifier);
        }
        let md5_size = self.md5.marshal_size();
        let sha1_size = self.sha1.marshal_size();
        if b.len() != MAGIC.len() + md5_size + sha1_size {
            return Err(CryptoError::InvalidHashState);
        }
        let mut md5 = self.md5.clone();
        let mut sha1 = self.sha1.clone();
        md5.unmarshal_binary(&b[MAGIC.len()..MAGIC.len() + md5_size])?;
        sha1.unmarshal_binary(&b[MAGIC.len() + md5_size..])?;
        self.md5 = md5;
        self.sha1 = sha1;
        Ok(())
    }
}

impl Update for Md5Sha1 {
    fn update(&mut self, p: &[u8]) {
        self.md5.update(p);
        self.sha1.update(p);
    }
}

impl HashUser for Md5Sha1 {
    fn reset(&mut self) {
        self.md5.reset();
        self.sha1.reset();
    }

    fn size(&self) -> usize {
        SIZE
    }

    fn block_size(&self) -> usize {
        BLOCK_SIZE
    }
}

impl Hash<36> for Md5Sha1 {
    fn sum(&mut self) -> [u8; 36] {
        let md5 = self.md5.sum();
        let sha1 = self.sha1.sum();

        let mut result = [0u8; 36];
        result[..16].copy_from_slice(&md5);
        result[16..].copy_from_slice(&sha1);
        result
    }

    fn finalize(self) -> [u8; 36] {
        let md5 = self.md5.finalize();
        let sha1 = self.sha1.finalize();

        let mut result = [0u8; 36];
        result[..16].copy_from_slice(&md5);
        result[16..].copy_from_slice(&sha1);
        result
    }
}

/// Create a new [Hash] computing the MD5+SHA1 composite digest.
pub fn new_md5_sha1() -> Md5Sha1 {
    Md5Sha1::new()
}

/// Compute the MD5+SHA1 composite digest of the input.
#[must_use]
pub fn sum_md5_sha1(input: &[u8]) -> [u8; 36] {
    let mut h = new_md5_sha1();
    h.update(input);
    h.finalize()
}
