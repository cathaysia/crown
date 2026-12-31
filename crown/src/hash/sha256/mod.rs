//! Module sha256 implements the SHA224 and SHA256 hash algorithms as defined
//! in FIPS 180-4.
//!
//! [SHA-256](crate::hash::sha256) and [SHA-512](crate::hash::sha512) belongs to the
//! [SHA-2](https://en.wikipedia.org/wiki/SHA-2) family of hash functions.

use crate::core::Update;
#[cfg(feature = "marshal")]
use crate::error::CryptoResult;
#[cfg(feature = "marshal")]
use crate::hash::marshal_wire;
use crate::hash::{Hash, HashUser};
#[cfg(feature = "marshal")]
use crate::mac::hmac::Marshalable;
use zeroize::Zeroize;

#[cfg(test)]
mod tests;

mod block;
mod generic;

// The size of a SHA-256 checksum in bytes.
const SIZE: usize = 32;

// The size of a SHA-224 checksum in bytes.
const SIZE224: usize = 28;

// The size of a SHA2-256-192 checksum in bytes (SHA-256 truncated to its
// leftmost 192 bits, the SHA-256/192 of RFC 8554).
const SIZE_256_192: usize = 24;

// The block size of SHA-256 and SHA-224 in bytes.
const BLOCK_SIZE: usize = 64;

// The maximum number of bytes that can be passed to block(). The limit exists
// because implementations that rely on assembly routines are not preemptible.
const MAX_ASM_ITERS: usize = 1024;
const MAX_ASM_SIZE: usize = BLOCK_SIZE * MAX_ASM_ITERS; // 64KiB

const CHUNK: usize = 64;
const INIT0: u32 = 0x6A09E667;
const INIT1: u32 = 0xBB67AE85;
const INIT2: u32 = 0x3C6EF372;
const INIT3: u32 = 0xA54FF53A;
const INIT4: u32 = 0x510E527F;
const INIT5: u32 = 0x9B05688C;
const INIT6: u32 = 0x1F83D9AB;
const INIT7: u32 = 0x5BE0CD19;
const INIT0_224: u32 = 0xC1059ED8;
const INIT1_224: u32 = 0x367CD507;
const INIT2_224: u32 = 0x3070DD17;
const INIT3_224: u32 = 0xF70E5939;
const INIT4_224: u32 = 0xFFC00B31;
const INIT5_224: u32 = 0x68581511;
const INIT6_224: u32 = 0x64F98FA7;
const INIT7_224: u32 = 0xBEFA4FA4;

/// Internal generic SHA-224 / SHA-256 engine.
#[derive(Clone)]
pub(crate) struct Sha256Core<const N: usize, const IS_224: bool> {
    pub(super) h: [u32; 8],
    x: [u8; CHUNK],
    nx: usize,
    len: u64,
}

#[cfg(feature = "marshal")]
const MAGIC224: &[u8] = b"sha\x02";
#[cfg(feature = "marshal")]
const MAGIC256: &[u8] = b"sha\x03";
#[cfg(feature = "marshal")]
const MARSHALED_SIZE: usize = 4 + 8 * 4 + CHUNK + 8;

impl<const N: usize, const IS_224: bool> Sha256Core<N, IS_224> {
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

    fn check_sum(&mut self) -> [u8; SIZE] {
        let len = self.len;
        // Padding. Add a 1 bit and 0 bits until 56 bytes mod 64.
        let mut tmp = [0u8; 64 + 8]; // padding + length buffer
        tmp[0] = 0x80;
        let t = if len % 64 < 56 {
            56 - len % 64
        } else {
            64 + 56 - len % 64
        };

        // Length in bits.
        let len_bits = len << 3;
        let padlen = &mut tmp[..t as usize + 8];
        padlen[t as usize..t as usize + 8].copy_from_slice(&len_bits.to_be_bytes());
        self.update(padlen);

        if self.nx != 0 {
            panic!("nx != 0");
        }

        let mut digest = [0u8; SIZE];
        for i in 0..7 {
            digest[i * 4..i * 4 + 4].copy_from_slice(&self.h[i].to_be_bytes());
        }
        if !IS_224 {
            digest[28..32].copy_from_slice(&self.h[7].to_be_bytes());
        }

        digest
    }
}

#[cfg(feature = "marshal")]
#[cfg_attr(docsrs, doc(cfg(feature = "marshal")))]
impl<const N: usize, const IS_224: bool> Marshalable for Sha256Core<N, IS_224> {
    fn marshal_size(&self) -> usize {
        MARSHALED_SIZE
    }

    fn marshal_into(&self, out: &mut [u8]) -> CryptoResult<usize> {
        let mut w = marshal_wire::Writer::new(out, MARSHALED_SIZE)?;
        w.put_slice(if IS_224 { MAGIC224 } else { MAGIC256 });
        w.put_u32_slice_be(&self.h);
        w.put_slice(&self.x[..self.nx]);
        w.put_zeros(CHUNK - self.nx);
        w.put_u64_be(self.len);
        Ok(w.finish())
    }

    fn unmarshal_binary(&mut self, b: &[u8]) -> CryptoResult<()> {
        let magic = if IS_224 { MAGIC224 } else { MAGIC256 };
        let mut r = marshal_wire::Reader::new(b, magic, MARSHALED_SIZE)?;
        r.get_u32_slice_be(&mut self.h);
        r.copy_into(&mut self.x);
        self.len = r.get_u64_be();
        self.nx = (self.len % CHUNK as u64) as usize;
        Ok(())
    }
}

impl<const N: usize, const IS_224: bool> Update for Sha256Core<N, IS_224> {
    fn update(&mut self, mut p: &[u8]) {
        self.len = self.len.wrapping_add(p.len() as u64);

        if self.nx > 0 {
            let n = core::cmp::min(CHUNK - self.nx, p.len());
            self.x[self.nx..self.nx + n].copy_from_slice(&p[..n]);
            self.nx += n;
            if self.nx == CHUNK {
                let x_copy = self.x;
                block(self, &x_copy);
                self.nx = 0;
            }
            p = &p[n..];
        }

        if p.len() >= CHUNK {
            let mut n = p.len() & !(CHUNK - 1);
            while n > MAX_ASM_SIZE {
                block(self, &p[..MAX_ASM_SIZE]);
                p = &p[MAX_ASM_SIZE..];
                n -= MAX_ASM_SIZE;
            }
            block(self, &p[..n]);
            p = &p[n..];
        }

        if !p.is_empty() {
            self.nx = p.len();
            self.x[..self.nx].copy_from_slice(p);
        }
    }
}

impl<const N: usize, const IS_224: bool> HashUser for Sha256Core<N, IS_224> {
    fn size(&self) -> usize {
        N
    }

    fn block_size(&self) -> usize {
        BLOCK_SIZE
    }

    fn reset(&mut self) {
        if !IS_224 {
            self.h = [INIT0, INIT1, INIT2, INIT3, INIT4, INIT5, INIT6, INIT7];
        } else {
            self.h = [
                INIT0_224, INIT1_224, INIT2_224, INIT3_224, INIT4_224, INIT5_224, INIT6_224,
                INIT7_224,
            ];
        }
        self.x.zeroize();
        self.nx = 0;
        self.len = 0;
    }
}

impl<const N: usize, const IS_224: bool> Drop for Sha256Core<N, IS_224> {
    fn drop(&mut self) {
        self.h.zeroize();
        self.x.zeroize();
        self.nx.zeroize();
        self.len.zeroize();
    }
}

impl<const N: usize, const IS_224: bool> Hash<N> for Sha256Core<N, IS_224> {
    fn sum(&mut self) -> [u8; N] {
        // Make a copy of self so that caller can keep writing and summing.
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

fn block<const N: usize, const IS_224: bool>(d: &mut Sha256Core<N, IS_224>, p: &[u8]) {
    block::block(d, p);
}

macro_rules! define_sha256_wrapper {
    (
        $(#[$meta:meta])*
        pub struct $name:ident($len:expr, $is_224:expr);
    ) => {
        $(#[$meta])*
        #[repr(transparent)]
        #[derive(Clone)]
        pub struct $name(Sha256Core<$len, $is_224>);

        impl core::fmt::Debug for $name {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.debug_struct(stringify!($name)).finish_non_exhaustive()
            }
        }

        impl $name {
            /// Create a new hasher initialized to its standard IV.
            pub fn new() -> Self {
                Self(Sha256Core::new())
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

define_sha256_wrapper! {
    /// FIPS 180-4 SHA-256 hash implementation (32-byte digest).
    pub struct Sha256(SIZE, false);
}

define_sha256_wrapper! {
    /// FIPS 180-4 SHA-224 hash implementation (28-byte digest).
    pub struct Sha224(SIZE224, true);
}

define_sha256_wrapper! {
    /// SHA-256 truncated to its leftmost 192 bits (24-byte digest, RFC 8554 / OpenSSL `SHA2-256-192`).
    pub struct Sha256_192(SIZE_256_192, false);
}

/// Create a new [Hash] computing the SHA-256 checksum.
///
/// With the `marshal` feature, the hash also implements [`crate::mac::hmac::Marshalable`]
/// to marshal and unmarshal the internal state of the hash.
pub fn new256() -> Sha256 {
    Sha256::new()
}

#[cfg(test)]
impl Sha256 {
    pub(crate) fn block_buffer_is_zero(&self) -> bool {
        self.0.x == [0u8; CHUNK]
    }
}

/// Create a new [Hash] computing the SHA-224 checksum.
///
/// With the `marshal` feature, the hash also implements [`crate::mac::hmac::Marshalable`]
/// to marshal and unmarshal the internal state of the hash.
pub fn new224() -> Sha224 {
    Sha224::new()
}

/// Create a new [Hash] computing the SHA2-256-192 checksum.
///
/// This is FIPS 180-4 SHA-256 with the output truncated to its leftmost
/// 192 bits (the SHA-256/192 of RFC 8554), matching OpenSSL's
/// `SHA2-256-192`.
///
/// With the `marshal` feature, the hash also implements [`crate::mac::hmac::Marshalable`]
/// to marshal and unmarshal the internal state of the hash.
pub fn new256_192() -> Sha256_192 {
    Sha256_192::new()
}

/// Compute the SHA-256 checksum of the input.
#[must_use]
pub fn sum256(data: &[u8]) -> [u8; SIZE] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize()
}

/// Compute the SHA-224 checksum of the input.
#[must_use]
pub fn sum224(data: &[u8]) -> [u8; SIZE224] {
    let mut h = Sha224::new();
    h.update(data);
    h.finalize()
}

/// Compute the SHA2-256-192 checksum of the input.
#[must_use]
pub fn sum256_192(data: &[u8]) -> [u8; SIZE_256_192] {
    let mut h = Sha256_192::new();
    h.update(data);
    h.finalize()
}
