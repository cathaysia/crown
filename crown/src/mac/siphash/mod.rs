//! SipHash-2-4 implementation (the reference keyed hash by Aumasson and
//! Bernstein), with the 64-bit and 128-bit output variants.
//!
//! SipHash is a keyed pseudo-random function optimized for short messages;
//! it is used as a MAC and as a hash-table PRF resistant to
//! hash-flooding DoS.
//!
//! Reference: <https://131002.net/siphash/> (C reference implementation,
//! public domain / CC0).

#[cfg(test)]
mod tests;

use zeroize::Zeroize;

use crate::{
    core::Update,
    error::{CryptoError, CryptoResult},
    utils::subtle::constant_time_eq,
};

const BLOCK_SIZE: usize = 8;
const C_ROUNDS: u32 = 2;
const D_ROUNDS: u32 = 4;

/// SipHash-2-4 with an 8-byte output.
pub const TAG_SIZE: usize = 8;
/// SipHash-2-4 with a 16-byte (128-bit) output.
pub const TAG_SIZE_128: usize = 16;

#[inline(always)]
fn sip_round(v0: &mut u64, v1: &mut u64, v2: &mut u64, v3: &mut u64) {
    *v0 = v0.wrapping_add(*v1);
    *v1 = v1.rotate_left(13);
    *v1 ^= *v0;
    *v0 = v0.rotate_left(32);
    *v2 = v2.wrapping_add(*v3);
    *v3 = v3.rotate_left(16);
    *v3 ^= *v2;
    *v0 = v0.wrapping_add(*v3);
    *v3 = v3.rotate_left(21);
    *v3 ^= *v0;
    *v2 = v2.wrapping_add(*v1);
    *v1 = v1.rotate_left(17);
    *v1 ^= *v2;
    *v2 = v2.rotate_left(32);
}

/// Keyed SipHash-2-4 MAC / PRF state.
#[derive(Clone)]
pub struct SipHash {
    v0: u64,
    v1: u64,
    v2: u64,
    v3: u64,
    /// Total input length; only the low 8 bits reach the final block,
    /// which places `(len & 0xff) << 56` per the spec.
    total_inlen: usize,
    leavings: [u8; BLOCK_SIZE],
    len: usize,
    hash_size: usize,
}

impl core::fmt::Debug for SipHash {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SipHash")
            .field("tag_size", &self.hash_size)
            .finish_non_exhaustive()
    }
}

impl Drop for SipHash {
    fn drop(&mut self) {
        self.v0.zeroize();
        self.v1.zeroize();
        self.v2.zeroize();
        self.v3.zeroize();
        self.total_inlen.zeroize();
        self.leavings.zeroize();
        self.len.zeroize();
    }
}

impl zeroize::ZeroizeOnDrop for SipHash {}

impl SipHash {
    /// Create a new SipHash-2-4 instance with an 8-byte (`8`) or 16-byte
    /// (`16`) output size.
    pub const fn new(key: &[u8; 16], hash_size: usize) -> CryptoResult<Self> {
        if hash_size != TAG_SIZE && hash_size != TAG_SIZE_128 {
            return Err(CryptoError::InvalidLength);
        }

        let k0 = u64::from_le_bytes([
            key[0], key[1], key[2], key[3], key[4], key[5], key[6], key[7],
        ]);
        let k1 = u64::from_le_bytes([
            key[8], key[9], key[10], key[11], key[12], key[13], key[14], key[15],
        ]);

        let mut v1 = 0x646f72616e646f6d_u64 ^ k1;
        if hash_size == TAG_SIZE_128 {
            v1 ^= 0xee;
        }

        Ok(SipHash {
            v0: 0x736f6d6570736575_u64 ^ k0,
            v1,
            v2: 0x6c7967656e657261_u64 ^ k0,
            v3: 0x7465646279746573_u64 ^ k1,
            total_inlen: 0,
            leavings: [0u8; BLOCK_SIZE],
            len: 0,
            hash_size,
        })
    }

    /// Return the configured output tag size in bytes (`8` or `16`).
    pub const fn tag_size(&self) -> usize {
        self.hash_size
    }

    fn finish(&mut self) -> [u8; TAG_SIZE_128] {
        let mut b = ((self.total_inlen as u64) & 0xff) << 56;
        for i in 0..self.len {
            b |= (self.leavings[i] as u64) << (8 * i);
        }

        self.v3 ^= b;
        for _ in 0..C_ROUNDS {
            sip_round(&mut self.v0, &mut self.v1, &mut self.v2, &mut self.v3);
        }
        self.v0 ^= b;

        self.v2 ^= if self.hash_size == TAG_SIZE_128 {
            0xee
        } else {
            0xff
        };
        for _ in 0..D_ROUNDS {
            sip_round(&mut self.v0, &mut self.v1, &mut self.v2, &mut self.v3);
        }

        let mut out = [0u8; TAG_SIZE_128];
        out[..8].copy_from_slice(&(self.v0 ^ self.v1 ^ self.v2 ^ self.v3).to_le_bytes());
        if self.hash_size == TAG_SIZE {
            return out;
        }

        self.v1 ^= 0xdd;
        for _ in 0..D_ROUNDS {
            sip_round(&mut self.v0, &mut self.v1, &mut self.v2, &mut self.v3);
        }
        out[8..].copy_from_slice(&(self.v0 ^ self.v1 ^ self.v2 ^ self.v3).to_le_bytes());
        out
    }

    /// Consume the MAC state and write the authentication tag into `out`,
    /// returning the number of bytes written (`8` or `16`).
    ///
    /// Returns [`CryptoError::BufferTooSmall`] if `out.len() < self.tag_size()`.
    #[must_use = "result must be used"]
    pub fn finalize_into(mut self, out: &mut [u8]) -> CryptoResult<usize> {
        if out.len() < self.hash_size {
            return Err(CryptoError::BufferTooSmall);
        }
        let mut full = self.finish();
        out[..self.hash_size].copy_from_slice(&full[..self.hash_size]);
        full.zeroize();
        Ok(self.hash_size)
    }

    /// Consume the MAC state and return the authentication tag as a `Vec<u8>`
    /// of exact length [`Self::tag_size`].
    #[cfg(feature = "alloc")]
    #[cfg_attr(docsrs, doc(cfg(feature = "alloc")))]
    #[must_use]
    pub fn finalize_vec(self) -> alloc::vec::Vec<u8> {
        let mut out = alloc::vec![0u8; self.hash_size];
        let written = self
            .finalize_into(&mut out)
            .expect("output buffer sized to self.hash_size");
        debug_assert_eq!(written, out.len());
        out
    }

    /// Consume the MAC state and verify `expected` in constant time.
    ///
    /// Returns [`CryptoError::AuthenticationFailed`] if `expected` does not
    /// match or has the wrong length.
    pub fn verify(mut self, expected: &[u8]) -> CryptoResult<()> {
        let mut full = self.finish();
        let ok = constant_time_eq(&full[..self.hash_size], expected);
        full.zeroize();
        if ok {
            Ok(())
        } else {
            Err(CryptoError::AuthenticationFailed)
        }
    }
}

impl Update for SipHash {
    fn update(&mut self, mut p: &[u8]) {
        self.total_inlen = self.total_inlen.wrapping_add(p.len());

        if self.len > 0 {
            let available = BLOCK_SIZE - self.len;
            if p.len() < available {
                self.leavings[self.len..self.len + p.len()].copy_from_slice(p);
                self.len += p.len();
                return;
            }
            self.leavings[self.len..].copy_from_slice(&p[..available]);
            p = &p[available..];
            self.len = 0;

            let m = u64::from_le_bytes(self.leavings);
            self.v3 ^= m;
            for _ in 0..C_ROUNDS {
                sip_round(&mut self.v0, &mut self.v1, &mut self.v2, &mut self.v3);
            }
            self.v0 ^= m;
        }

        while p.len() >= BLOCK_SIZE {
            let m = u64::from_le_bytes([p[0], p[1], p[2], p[3], p[4], p[5], p[6], p[7]]);
            self.v3 ^= m;
            for _ in 0..C_ROUNDS {
                sip_round(&mut self.v0, &mut self.v1, &mut self.v2, &mut self.v3);
            }
            self.v0 ^= m;
            p = &p[BLOCK_SIZE..];
        }

        if !p.is_empty() {
            self.leavings[..p.len()].copy_from_slice(p);
            self.len = p.len();
        }
    }
}

/// Compute the SipHash-2-4 tag of `msg` (8-byte output).
pub fn sum(msg: &[u8], key: &[u8; 16]) -> [u8; TAG_SIZE] {
    let Ok(mut h) = SipHash::new(key, TAG_SIZE) else {
        unreachable!()
    };
    h.update(msg);
    let full = h.finish();
    [
        full[0], full[1], full[2], full[3], full[4], full[5], full[6], full[7],
    ]
}

/// Compute the SipHash-2-4 tag of `msg` (16-byte output).
pub fn sum128(msg: &[u8], key: &[u8; 16]) -> [u8; TAG_SIZE_128] {
    let Ok(mut h) = SipHash::new(key, TAG_SIZE_128) else {
        unreachable!()
    };
    h.update(msg);
    h.finish()
}
