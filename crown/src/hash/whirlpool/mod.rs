//! Module whirlpool implements the Whirlpool hash algorithm as specified in
//! ISO/IEC 10118-3 (the final "Whirlpool" version with the corrected S-box).
//!
//! Whirlpool produces a 512-bit (64-byte) digest with a 64-byte block size
//! and ten rounds of the Whirlpool permutation combined through the
//! Miyaguchi–Preneel construction. Internals follow the OpenSSL
//! byte/quadword union layout: message lanes are loaded little-endian, the
//! combined S-box/circulant table is indexed per byte with byte-position
//! rotations, and the digest is the little-endian byte view of the state
//! lanes — exactly reproducing `openssl dgst -whirlpool` output.
//!
//! Reference: OpenSSL `crypto/whrlpool`; ISO/IEC 10118-3 test vector set.
//!
//! # WARNING
//!
//! Whirlpool is not widely deployed; prefer SHA-256/SHA-3 for new designs.

mod consts;
#[cfg(test)]
mod tests;

use consts::{TABLE, TABLE_ROT};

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

const CHUNK: usize = 64;
const ROUNDS: usize = 10;
/// The 256-bit bit counter occupies the last 32 bytes of the final block.
const COUNTER: usize = 32;

/// Whirlpool 512-bit cryptographic hash function (ISO/IEC 10118-3).
#[derive(Clone)]
pub struct Whirlpool {
    h: [u64; 8],
    data: [u8; CHUNK],
    num: usize,
    /// Total input length in bytes.
    len: u64,
}

impl core::fmt::Debug for Whirlpool {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Whirlpool").finish_non_exhaustive()
    }
}

impl Whirlpool {
    /// The blocksize of Whirlpool in bytes.
    const BLOCK_SIZE: usize = CHUNK;
    /// The size of a Whirlpool checksum in bytes.
    const SIZE: usize = 64;

    /// Create a new Whirlpool hasher initialized to its all-zero IV.
    pub fn new() -> Self {
        let mut d = Self {
            h: [0; 8],
            data: [0; CHUNK],
            num: 0,
            len: 0,
        };
        d.reset();
        d
    }
}

impl Default for Whirlpool {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(feature = "marshal")]
const MAGIC: &[u8] = b"whpl";
#[cfg(feature = "marshal")]
const MARSHALED_SIZE: usize = 4 + 8 * 8 + CHUNK + 8 + 8;

#[cfg(feature = "marshal")]
#[cfg_attr(docsrs, doc(cfg(feature = "marshal")))]
impl Marshalable for Whirlpool {
    fn marshal_size(&self) -> usize {
        MARSHALED_SIZE
    }

    fn marshal_into(&self, out: &mut [u8]) -> CryptoResult<usize> {
        let mut w = marshal_wire::Writer::new(out, MARSHALED_SIZE)?;
        w.put_slice(MAGIC);
        w.put_u64_slice_be(&self.h);
        w.put_slice(&self.data);
        w.put_u64_be(self.num as u64);
        w.put_u64_be(self.len);
        Ok(w.finish())
    }

    fn unmarshal_binary(&mut self, b: &[u8]) -> CryptoResult<()> {
        let mut r = marshal_wire::Reader::new(b, MAGIC, MARSHALED_SIZE)?;
        let mut h = [0u64; 8];
        let mut data = [0u8; CHUNK];
        r.get_u64_slice_be(&mut h);
        r.copy_into(&mut data);
        let num_u64 = r.get_u64_be();
        let len = r.get_u64_be();
        if num_u64 >= CHUNK as u64 {
            return Err(CryptoError::InvalidHashState);
        }
        let num = num_u64 as usize;
        self.h = h;
        self.data = data;
        self.num = num;
        self.len = len;
        Ok(())
    }
}

/// One Whirlpool compression: Miyaguchi–Preneel over the ten-round
/// permutation of `H` and the 64-byte message block.
fn block(h: &mut [u64; 8], p: &[u8]) {
    block_soft(h, p);
}

fn block_soft(h: &mut [u64; 8], p: &[u8]) {
    let mut k = *h;
    let mut s = [0u64; 8];
    let mut m = [0u64; 8];

    for i in 0..8 {
        m[i] = u64::from_le_bytes(p[8 * i..8 * i + 8].try_into().unwrap());
        k[i] = h[i];
        s[i] = k[i] ^ m[i];
    }

    for r in 0..ROUNDS {
        // Round key update: theta-pi-gamma of K, plus the round constant in
        // lane 0.
        let mut l = [0u64; 8];
        for i in 0..8 {
            let mut v = 0u64;
            for n in 0..8 {
                let byte = (k[(i + 8 - n) & 7] >> (8 * n)) & 0xff;
                v ^= TABLE_ROT[n][byte as usize];
            }
            l[i] = v;
        }
        l[0] ^= TABLE[256 + r];
        k = l;

        // State update: theta-pi-gamma of S, masked with the new key. All
        // lanes read the *old* S (the reference overwrites S only after the
        // full round), so stage the result before assigning.
        let mut t = [0u64; 8];
        for i in 0..8 {
            let mut v = l[i];
            for n in 0..8 {
                let byte = (s[(i + 8 - n) & 7] >> (8 * n)) & 0xff;
                v ^= TABLE_ROT[n][byte as usize];
            }
            t[i] = v;
        }
        s = t;
    }

    for i in 0..8 {
        h[i] ^= s[i] ^ m[i];
    }
}

impl Update for Whirlpool {
    fn update(&mut self, mut p: &[u8]) {
        self.len = self.len.wrapping_add(p.len() as u64);

        if self.num > 0 {
            let n = core::cmp::min(p.len(), CHUNK - self.num);
            self.data[self.num..self.num + n].copy_from_slice(&p[..n]);
            self.num += n;
            p = &p[n..];
            if self.num == CHUNK {
                let buf = self.data;
                block(&mut self.h, &buf);
                self.num = 0;
            }
        }

        let full = p.len() / CHUNK * CHUNK;
        for chunk in p[..full].as_chunks::<CHUNK>().0 {
            block(&mut self.h, chunk);
        }
        p = &p[full..];

        if !p.is_empty() {
            self.data[..p.len()].copy_from_slice(p);
            self.num = p.len();
        }
    }
}

impl HashUser for Whirlpool {
    fn reset(&mut self) {
        self.h = [0; 8];
        self.data = [0; CHUNK];
        self.num = 0;
        self.len = 0;
    }

    fn size(&self) -> usize {
        Self::SIZE
    }

    fn block_size(&self) -> usize {
        Self::BLOCK_SIZE
    }
}

impl Whirlpool {
    fn check_sum(&mut self) -> [u8; 64] {
        // Append the 0x80 byte, zero-fill, and store the 256-bit big-endian
        // bit length in the last 32 bytes (only the low 128 bits are
        // representable through the byte-oriented API).
        let bits = (self.len as u128).wrapping_mul(8);

        self.data[self.num] = 0x80;
        let mut off = self.num + 1;

        if off > CHUNK - COUNTER {
            self.data[off..CHUNK].fill(0);
            let buf = self.data;
            block(&mut self.h, &buf);
            off = 0;
        }

        self.data[off..CHUNK - COUNTER].fill(0);
        self.data[CHUNK - COUNTER..CHUNK - 16].fill(0);
        self.data[CHUNK - 16..].copy_from_slice(&bits.to_be_bytes());

        let buf = self.data;
        block(&mut self.h, &buf);

        let mut out = [0u8; 64];
        for (i, w) in self.h.iter().enumerate() {
            out[i * 8..i * 8 + 8].copy_from_slice(&w.to_le_bytes());
        }
        out
    }
}

impl Hash<64> for Whirlpool {
    fn sum(&mut self) -> [u8; 64] {
        let mut d = self.clone();
        d.check_sum()
    }

    fn finalize(mut self) -> [u8; 64] {
        self.check_sum()
    }
}

/// Create a new [Hash] computing the Whirlpool checksum.
pub fn new_whirlpool() -> Whirlpool {
    Whirlpool::new()
}

/// Compute the Whirlpool checksum of the input.
#[must_use]
pub fn sum_whirlpool(input: &[u8]) -> [u8; 64] {
    let mut h = new_whirlpool();
    h.update(input);
    h.finalize()
}

#[cfg(test)]
mod debug_tests {
    use super::*;

    #[test]
    fn debug_empty_block() {
        let mut data = [0u8; 64];
        data[0] = 0x80;
        let mut h = [0u64; 8];
        block(&mut h, &data);
        println!("h after 1 block: {:016x?}", h);

        // round-by-round
        let mut k = [0u64; 8];
        let mut m = [0u64; 8];
        for i in 0..8 {
            m[i] = u64::from_le_bytes(data[8 * i..8 * i + 8].try_into().unwrap());
        }
        let mut s = [0u64; 8];
        for i in 0..8 {
            s[i] = k[i] ^ m[i];
        }
        for r in 0..3 {
            let mut l = [0u64; 8];
            for i in 0..8 {
                let mut v = 0u64;
                for n in 0..8 {
                    let byte = (k[(i + 8 - n) & 7] >> (8 * n)) & 0xff;
                    v ^= TABLE[byte as usize].rotate_left((8 * n) as u32);
                }
                l[i] = v;
            }
            l[0] ^= TABLE[256 + r];
            k = l;
            for i in 0..8 {
                let mut v = l[i];
                for n in 0..8 {
                    let byte = (s[(i + 8 - n) & 7] >> (8 * n)) & 0xff;
                    v ^= TABLE[byte as usize].rotate_left((8 * n) as u32);
                }
                s[i] = v;
            }
            println!("round {r}: k={k:016x?} s={s:016x?}");
        }
    }
}

#[cfg(all(test, feature = "marshal"))]
mod marshal_validation_tests {
    use super::*;

    #[test]
    fn unmarshal_rejects_num_with_high_bits() {
        let mut d = Whirlpool::new();
        d.update(b"abc");
        let mut buf = [0u8; MARSHALED_SIZE];
        d.marshal_into(&mut buf).unwrap();
        // layout: magic || h || data || num || len
        let num_off = MARSHALED_SIZE - 16;
        buf[num_off..num_off + 8].copy_from_slice(&((1u64 << 32) | 3).to_be_bytes());
        let mut restored = Whirlpool::new();
        assert_eq!(
            restored.unmarshal_binary(&buf),
            Err(CryptoError::InvalidHashState)
        );
    }
}
