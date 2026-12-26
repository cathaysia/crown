#![forbid(unsafe_code)]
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

use bytes::BufMut;
#[cfg(feature = "marshal")]
use crown_derive::Marshal;

#[cfg(feature = "marshal")]
use crate::error::CryptoResult;
use crate::{
    core::Update,
    hash::{Hash, HashUser},
};

const CHUNK: usize = 64;
const INIT0: u32 = 0x67452301;
const INIT1: u32 = 0xEFCDAB89;
const INIT2: u32 = 0x98BADCFE;
const INIT3: u32 = 0x10325476;

#[derive(Clone)]
#[cfg_attr(feature = "marshal", derive(Marshal))]
#[cfg_attr(feature = "marshal", marshal(magic = b"md4"))]
pub struct Md4 {
    s: [u32; 4],
    x: [u8; CHUNK],
    nx: usize,
    len: u64,
}

impl Md4 {
    /// The blocksize of MD4 in bytes.
    const BLOCK_SIZE: usize = 64;
    /// The size of an MD4 checksum in bytes.
    const SIZE: usize = 16;
}

impl Update for Md4 {
    fn update(&mut self, mut p: &[u8]) {
        self.len += p.len() as u64;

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
        {
            let mut result = result.as_mut_slice();
            result.put_u32_le(self.s[0]);
            result.put_u32_le(self.s[1]);
            result.put_u32_le(self.s[2]);
            result.put_u32_le(self.s[3]);
        }
        result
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
/// The Hash also implements [crate::mac::hmac::Marshalable] to marshal and unmarshal
/// the internal state of the hash.
pub fn new_md4() -> Md4 {
    let mut d = Md4 {
        s: [0; 4],
        x: [0; CHUNK],
        nx: 0,
        len: 0,
    };
    d.reset();
    d
}

/// Compute the Md4 checksum of the input.
pub fn sum_md4(input: &[u8]) -> [u8; 16] {
    let mut h = new_md4();
    h.update(input);
    h.finalize()
}
