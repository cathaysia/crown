//! SHA-384, SHA-512, SHA-512/224, and SHA-512/256 hash algorithms as defined in FIPS 180-4.
//!
//! [SHA-256](crate::hash::sha256) and [SHA-512](crate::hash::sha512) belongs to the
//! [SHA-2](https://en.wikipedia.org/wiki/SHA-2) family of hash functions.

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

pub(crate) mod block;
pub(crate) mod noasm;

#[cfg(test)]
mod tests;

const CHUNK: usize = 128;

// Initial hash values for SHA-512
const INIT_512: [u64; 8] = [
    0x6a09e667f3bcc908,
    0xbb67ae8584caa73b,
    0x3c6ef372fe94f82b,
    0xa54ff53a5f1d36f1,
    0x510e527fade682d1,
    0x9b05688c2b3e6c1f,
    0x1f83d9abfb41bd6b,
    0x5be0cd19137e2179,
];

// Initial hash values for SHA-512/224
const INIT_224: [u64; 8] = [
    0x8c3d37c819544da2,
    0x73e1996689dcd4d6,
    0x1dfab7ae32ff9c82,
    0x679dd514582f9fcf,
    0x0f6d2b697bd44da8,
    0x77e36f7304c48942,
    0x3f9d85a86a1d36c8,
    0x1112e6ad91d692a1,
];

// Initial hash values for SHA-512/256
const INIT_256: [u64; 8] = [
    0x22312194fc2bf72c,
    0x9f555fa3c84c64c2,
    0x2393b86b6f53b151,
    0x963877195940eabd,
    0x96283ee2a88effe3,
    0xbe5e1e2553863992,
    0x2b0199fc2c85b8aa,
    0x0eb72ddc81c52ca2,
];

// Initial hash values for SHA-384
const INIT_384: [u64; 8] = [
    0xcbbb9d5dc1059ed8,
    0x629a292a367cd507,
    0x9159015a3070dd17,
    0x152fecd8f70e5939,
    0x67332667ffc00b31,
    0x8eb44a8768581511,
    0xdb0c2e0d64f98fa7,
    0x47b5481dbefa4fa4,
];

// Magic constants for marshaling
#[cfg(feature = "marshal")]
const MAGIC_384: &[u8] = b"sha\x04";
#[cfg(feature = "marshal")]
const MAGIC_512_224: &[u8] = b"sha\x05";
#[cfg(feature = "marshal")]
const MAGIC_512_256: &[u8] = b"sha\x06";
#[cfg(feature = "marshal")]
const MAGIC_512: &[u8] = b"sha\x07";
#[cfg(feature = "marshal")]
const MARSHALED_SIZE: usize = 4 + 8 * 8 + CHUNK + 8;

/// Internal generic SHA-384 / SHA-512 / SHA-512/224 / SHA-512/256 engine.
#[derive(Clone)]
pub(crate) struct Sha512Core<const N: usize> {
    pub(super) h: [u64; 8],
    x: [u8; CHUNK],
    nx: usize,
    len: u64,
}

impl<const N: usize> Sha512Core<N> {
    const SIZE_512: usize = 64;
    const SIZE_224: usize = 28;
    const SIZE_256: usize = 32;
    const SIZE_384: usize = 48;
    const BLOCK_SIZE: usize = 128;

    fn new() -> Self {
        let mut d = Self {
            h: [0; 8],
            x: [0; CHUNK],
            nx: 0,
            len: 0,
        };
        d.reset();
        d
    }

    fn check_sum(&mut self) -> [u8; 64] {
        // Padding. Add a 1 bit and 0 bits until 112 bytes mod 128.
        let len = self.len;
        let mut tmp = [0u8; 128 + 16]; // padding + length buffer
        tmp[0] = 0x80;

        let t = if len % 128 < 112 {
            112 - len % 128
        } else {
            128 + 112 - len % 128
        };

        // Length in bits
        let len_bits = len << 3;
        let padlen = &mut tmp[..t as usize + 16];

        // Write length as big-endian u64 (upper 64 bits are zero)
        let len_bytes = len_bits.to_be_bytes();
        padlen[t as usize + 8..t as usize + 16].copy_from_slice(&len_bytes);

        self.update(padlen);

        if self.nx != 0 {
            panic!("d.nx != 0");
        }

        let mut digest = [0u8; 64];
        for (i, &h) in self.h.iter().enumerate() {
            let bytes = h.to_be_bytes();
            digest[i * 8..(i + 1) * 8].copy_from_slice(&bytes);
        }

        digest
    }
}

#[cfg(feature = "marshal")]
#[cfg_attr(docsrs, doc(cfg(feature = "marshal")))]
impl<const N: usize> Marshalable for Sha512Core<N> {
    fn marshal_size(&self) -> usize {
        MARSHALED_SIZE
    }

    /// Marshal the digest state to binary format
    fn marshal_into(&self, out: &mut [u8]) -> CryptoResult<usize> {
        let magic = match N {
            Self::SIZE_384 => MAGIC_384,
            Self::SIZE_224 => MAGIC_512_224,
            Self::SIZE_256 => MAGIC_512_256,
            Self::SIZE_512 => MAGIC_512,
            _ => panic!("unknown size"),
        };

        let mut w = marshal_wire::Writer::new(out, MARSHALED_SIZE)?;
        w.put_slice(magic);
        w.put_u64_slice_be(&self.h);
        w.put_slice(&self.x[..self.nx]);
        w.put_zeros(CHUNK - self.nx);
        w.put_u64_be(self.len);
        Ok(w.finish())
    }

    /// Unmarshal digest state from binary format
    fn unmarshal_binary(&mut self, b: &[u8]) -> CryptoResult<()> {
        let magic = match N {
            Self::SIZE_384 => MAGIC_384,
            Self::SIZE_224 => MAGIC_512_224,
            Self::SIZE_256 => MAGIC_512_256,
            Self::SIZE_512 => MAGIC_512,
            _ => return Err(CryptoError::InvalidHashIdentifier),
        };

        let mut r = marshal_wire::Reader::new(b, magic, MARSHALED_SIZE)?;
        r.get_u64_slice_be(&mut self.h);
        r.copy_into(&mut self.x);
        self.len = r.get_u64_be();
        self.nx = (self.len % CHUNK as u64) as usize;
        Ok(())
    }
}

impl<const N: usize> Update for Sha512Core<N> {
    fn update(&mut self, mut p: &[u8]) {
        self.len = self.len.wrapping_add(p.len() as u64);

        if self.nx > 0 {
            let n = core::cmp::min(CHUNK - self.nx, p.len());
            self.x[self.nx..self.nx + n].copy_from_slice(&p[..n]);
            self.nx += n;
            if self.nx == CHUNK {
                let src = self.x;

                self.block(&src).unwrap();
                self.nx = 0;
            }
            p = &p[n..];
        }

        if p.len() >= CHUNK {
            let n = p.len() & !(CHUNK - 1);
            self.block(&p[..n]).unwrap();

            p = &p[n..];
        }

        if !p.is_empty() {
            self.nx = p.len();
            self.x[..self.nx].copy_from_slice(p);
        }
    }
}

impl<const N: usize> HashUser for Sha512Core<N> {
    /// Get the output size of this digest
    fn size(&self) -> usize {
        N
    }

    /// Get the block size
    fn block_size(&self) -> usize {
        Self::BLOCK_SIZE
    }

    /// Reset the digest to its initial state
    fn reset(&mut self) {
        match N {
            Self::SIZE_384 => self.h = INIT_384,
            Self::SIZE_224 => self.h = INIT_224,
            Self::SIZE_256 => self.h = INIT_256,
            Self::SIZE_512 => self.h = INIT_512,
            _ => panic!("unknown size"),
        }
        self.x.zeroize();
        self.nx = 0;
        self.len = 0;
    }
}

impl<const N: usize> Drop for Sha512Core<N> {
    fn drop(&mut self) {
        self.h.zeroize();
        self.x.zeroize();
        self.nx.zeroize();
        self.len.zeroize();
    }
}

impl<const N: usize> Hash<N> for Sha512Core<N> {
    /// Compute the final hash and append it to the input
    fn sum(&mut self) -> [u8; N] {
        // Make a copy so caller can keep writing and summing
        let mut d0 = self.clone();
        let hash = d0.check_sum();

        let mut ret = [0u8; N];
        ret.copy_from_slice(&hash[..N]);
        ret
    }

    fn finalize(mut self) -> [u8; N] {
        let hash = self.check_sum();
        let mut ret = [0u8; N];
        ret.copy_from_slice(&hash[..N]);
        ret
    }
}

macro_rules! define_sha512_wrapper {
    (
        $(#[$meta:meta])*
        pub struct $name:ident($len:expr);
    ) => {
        $(#[$meta])*
        #[repr(transparent)]
        #[derive(Clone)]
        pub struct $name(Sha512Core<$len>);

        impl core::fmt::Debug for $name {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.debug_struct(stringify!($name)).finish_non_exhaustive()
            }
        }

        impl $name {
            /// Create a new hasher initialized to its standard IV.
            pub fn new() -> Self {
                Self(Sha512Core::new())
            }
        }

        impl Default for $name {
            fn default() -> Self {
                Self::new()
            }
        }

        impl Update for $name {
            fn update(&mut self, p: &[u8]) {
                self.0.update(p);
            }
        }

        impl HashUser for $name {
            fn reset(&mut self) {
                self.0.reset();
            }

            fn size(&self) -> usize {
                self.0.size()
            }

            fn block_size(&self) -> usize {
                self.0.block_size()
            }
        }

        impl Hash<$len> for $name {
            fn sum(&mut self) -> [u8; $len] {
                self.0.sum()
            }

            fn finalize(self) -> [u8; $len] {
                self.0.finalize()
            }
        }

        #[cfg(feature = "marshal")]
        #[cfg_attr(docsrs, doc(cfg(feature = "marshal")))]
        impl Marshalable for $name {
            fn marshal_size(&self) -> usize {
                self.0.marshal_size()
            }

            fn marshal_into(&self, out: &mut [u8]) -> CryptoResult<usize> {
                self.0.marshal_into(out)
            }

            fn unmarshal_binary(&mut self, b: &[u8]) -> CryptoResult<()> {
                self.0.unmarshal_binary(b)
            }
        }
    };
}

define_sha512_wrapper! {
    /// FIPS 180-4 SHA-512 hash implementation (64-byte digest).
    pub struct Sha512(64);
}

define_sha512_wrapper! {
    /// FIPS 180-4 SHA-384 hash implementation (48-byte digest).
    pub struct Sha384(48);
}

define_sha512_wrapper! {
    /// FIPS 180-4 SHA-512/224 hash implementation (28-byte digest).
    pub struct Sha512_224(28);
}

define_sha512_wrapper! {
    /// FIPS 180-4 SHA-512/256 hash implementation (32-byte digest).
    pub struct Sha512_256(32);
}

/// Create a new [Hash] computing the SHA-512 checksum.
///
/// With the `marshal` feature, the hash also implements [`crate::mac::hmac::Marshalable`]
/// to marshal and unmarshal the internal state of the hash.
pub fn new512() -> Sha512 {
    Sha512::new()
}

/// Create a new [Hash] computing the SHA-384 checksum.
///
/// With the `marshal` feature, the hash also implements [`crate::mac::hmac::Marshalable`]
/// to marshal and unmarshal the internal state of the hash.
pub fn new384() -> Sha384 {
    Sha384::new()
}

/// Create a new [Hash] computing the SHA-512/224 checksum.
///
/// With the `marshal` feature, the hash also implements [`crate::mac::hmac::Marshalable`]
/// to marshal and unmarshal the internal state of the hash.
pub fn new512_224() -> Sha512_224 {
    Sha512_224::new()
}

/// Create a new [Hash] computing the SHA-512/256 checksum.
///
/// With the `marshal` feature, the hash also implements [`crate::mac::hmac::Marshalable`]
/// to marshal and unmarshal the internal state of the hash.
pub fn new512_256() -> Sha512_256 {
    Sha512_256::new()
}

/// Compute the SHA-512 checksum of the input.
#[must_use]
pub fn sum512(input: &[u8]) -> [u8; 64] {
    let mut d = Sha512::new();
    d.update(input);
    d.finalize()
}

/// Compute the SHA-384 checksum of the input.
#[must_use]
pub fn sum384(input: &[u8]) -> [u8; 48] {
    let mut d = Sha384::new();
    d.update(input);
    d.finalize()
}

/// Compute the SHA-512/224 checksum of the input.
#[must_use]
pub fn sum512_224(input: &[u8]) -> [u8; 28] {
    let mut d = Sha512_224::new();
    d.update(input);
    d.finalize()
}

/// Compute the SHA-512/256 checksum of the input.
#[must_use]
pub fn sum512_256(input: &[u8]) -> [u8; 32] {
    let mut d = Sha512_256::new();
    d.update(input);
    d.finalize()
}
