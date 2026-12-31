//! Module ripemd160 implements the RIPEMD-160 hash algorithm as defined in
//! "RIPEMD-160: A Strengthened Version of RIPEMD" (Dobbertin, Bosselaers,
//! Preneel) and used in Bitcoin and other legacy applications.
//!
//! RIPEMD-160 produces a 160-bit (20-byte) digest with a 64-byte block size,
//! processing each block with two independent parallel compression lines.
//!
//! Reference: <https://homes.esat.kuleuven.be/~bosselae/ripemd160.html>
//!
//! # WARNING
//!
//! RIPEMD-160 offers only a 80-bit collision resistance and should be
//! considered legacy; prefer SHA-256 or SHA-3 for new designs.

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
const INIT4: u32 = 0xC3D2E1F0;

/// RIPEMD-160 160-bit message-digest algorithm.
#[derive(Clone)]
pub struct Ripemd160 {
    s: [u32; 5],
    x: [u8; CHUNK],
    nx: usize,
    len: u64,
}

impl core::fmt::Debug for Ripemd160 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Ripemd160").finish_non_exhaustive()
    }
}

impl Ripemd160 {
    /// The blocksize of RIPEMD-160 in bytes.
    const BLOCK_SIZE: usize = 64;
    /// The size of a RIPEMD-160 checksum in bytes.
    const SIZE: usize = 20;

    /// Create a new RIPEMD-160 hasher initialized to its standard IV.
    pub fn new() -> Self {
        let mut d = Self {
            s: [0; 5],
            x: [0; CHUNK],
            nx: 0,
            len: 0,
        };
        d.reset();
        d
    }
}

impl Default for Ripemd160 {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(feature = "marshal")]
const MAGIC: &[u8] = b"r160";
#[cfg(feature = "marshal")]
const MARSHALED_SIZE: usize = 4 + 5 * 4 + CHUNK + 8 + 8;

#[cfg(feature = "marshal")]
#[cfg_attr(docsrs, doc(cfg(feature = "marshal")))]
impl Marshalable for Ripemd160 {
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
        let mut s = [0u32; 5];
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

impl Update for Ripemd160 {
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

impl HashUser for Ripemd160 {
    fn reset(&mut self) {
        self.s[0] = INIT0;
        self.s[1] = INIT1;
        self.s[2] = INIT2;
        self.s[3] = INIT3;
        self.s[4] = INIT4;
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

impl Ripemd160 {
    fn check_sum(&mut self) -> [u8; 20] {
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

        let mut result = [0u8; 20];
        for (i, &w) in self.s.iter().enumerate() {
            result[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
        }
        result
    }
}

impl Drop for Ripemd160 {
    fn drop(&mut self) {
        self.s.zeroize();
        self.x.zeroize();
        self.nx.zeroize();
        self.len.zeroize();
    }
}

impl Hash<20> for Ripemd160 {
    fn sum(&mut self) -> [u8; 20] {
        let mut d = self.clone();
        d.check_sum()
    }

    fn finalize(mut self) -> [u8; 20] {
        self.check_sum()
    }
}

/// Create a new [Hash] computing the RIPEMD-160 checksum.
pub fn new_ripemd160() -> Ripemd160 {
    Ripemd160::new()
}

/// Compute the RIPEMD-160 checksum of the input.
#[must_use]
#[cfg_attr(not(any(feature = "legacy", feature = "asymmetric")), allow(dead_code))]
pub fn sum_ripemd160(input: &[u8]) -> [u8; 20] {
    let mut h = new_ripemd160();
    h.update(input);
    h.finalize()
}

#[cfg(all(test, feature = "marshal"))]
mod marshal_validation_tests {
    use super::*;

    #[test]
    fn unmarshal_rejects_mismatched_nx_and_len() {
        let mut d = Ripemd160::new();
        d.update(b"abc");
        let mut buf = [0u8; MARSHALED_SIZE];
        d.marshal_into(&mut buf).unwrap();

        let mut restored = Ripemd160::new();
        restored.unmarshal_binary(&buf).unwrap();
        assert_eq!(restored.sum(), d.sum());

        let nx_off = 4 + 5 * 4 + CHUNK;
        buf[nx_off..nx_off + 8].copy_from_slice(&5u64.to_be_bytes());
        assert_eq!(
            restored.unmarshal_binary(&buf),
            Err(CryptoError::InvalidHashState)
        );

        buf[nx_off..nx_off + 8].copy_from_slice(&((1u64 << 32) | 3u64).to_be_bytes());
        assert_eq!(
            restored.unmarshal_binary(&buf),
            Err(CryptoError::InvalidHashState)
        );
    }
}
