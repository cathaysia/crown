//! # Cryptographic Hash Functions
//!
//! Modern, collision-resistant hash functions and extendable-output functions
//! (XOFs). Fixed-length hashes implement [`Hash`] and return `[u8; N]`, dynamic
//! or variable-length hashes implement [`DynHash`], and XOFs implement
//! [`ExtendableOutput`](crate::core::ExtendableOutput).
//!
//! Recommended entry points are re-exported directly at this module root:
//! [`Sha256`], [`Sha224`], [`Sha384`], [`Sha512`], [`Sha3`], [`Sha3_256`],
//! [`Sha3_512`], [`Shake`], [`Blake2b`], [`Blake2s`], and [`Sm3`].
//!
//! Weak-collision `sha1` lives in [`crate::hazmat::hash`]; broken and legacy
//! digests (`md2`, `md4`, `md5`, `md5_sha1`, `mdc2`, `ripemd160`, `whirlpool`)
//! live in `crown::legacy::hash` *(feature `legacy`)*.

/// BLAKE2b cryptographic hash function (RFC 7693).
pub mod blake2b;
/// BLAKE2s cryptographic hash function (RFC 7693).
pub mod blake2s;
pub mod sha256;
pub mod sha3;
pub mod sha512;
/// ShangMi SM3 cryptographic hash function (GB/T 32905-2016).
pub mod sm3;

#[path = "."]
pub(crate) mod hidden {
    #[cfg(feature = "legacy")]
    pub mod md2;
    #[cfg(feature = "legacy")]
    pub mod md4;
    #[cfg(feature = "legacy")]
    pub mod md5;
    #[cfg(feature = "legacy")]
    pub mod md5_sha1;
    #[cfg(feature = "legacy")]
    pub mod mdc2;
    #[cfg(any(feature = "legacy", feature = "alloc", feature = "asymmetric", test))]
    pub mod ripemd160;
    pub mod sha1;
    #[cfg(feature = "legacy")]
    pub mod whirlpool;
}

#[cfg(any(feature = "legacy", feature = "alloc", feature = "asymmetric", test))]
#[allow(unused_imports)]
pub(crate) use hidden::ripemd160;
#[allow(unused_imports)]
pub(crate) use hidden::sha1;
#[cfg(feature = "legacy")]
#[allow(unused_imports)]
pub(crate) use hidden::{md2, md4, md5, md5_sha1, mdc2, whirlpool};

pub use blake2b::{Blake2b, Blake2b256, Blake2b384, Blake2b512};
pub use blake2s::{Blake2s, Blake2s128, Blake2s192, Blake2s256};
pub use sha256::{Sha224, Sha256, Sha256_192};
#[cfg(feature = "alloc")]
#[cfg_attr(docsrs, doc(cfg(feature = "alloc")))]
pub use sha3::{CShake128, CShake256};
pub use sha3::{
    Sha3, Sha3_224, Sha3_256, Sha3_384, Sha3_512, Shake, Shake128, Shake256, ShakeReader,
};
pub use sha512::{Sha384, Sha512, Sha512_224, Sha512_256};
pub use sm3::Sm3;

pub use crate::mac::hmac::Marshalable;

use crate::core::Update;
use crate::error::CryptoResult;

/// Common metadata and reset interface for all hash algorithms.
pub trait HashUser {
    /// Reset the hash state to its initial value.
    fn reset(&mut self);

    /// Return the digest output length in bytes.
    fn size(&self) -> usize;

    /// Return the hash's underlying block size in bytes.
    fn block_size(&self) -> usize;
}

/// A trait for hash algorithms with compile-time fixed output length `N`.
pub trait Hash<const N: usize>: Update + HashUser {
    /// Compute the digest of the data absorbed so far without destroying the
    /// running state (subsequent [`Update::update`] calls continue from the
    /// same absorbed prefix).
    #[must_use]
    fn sum(&mut self) -> [u8; N];

    /// Consume the hasher and return the final digest.
    #[must_use]
    fn finalize(mut self) -> [u8; N]
    where
        Self: Sized,
    {
        self.sum()
    }

    /// Compute the digest and reset the hasher for reuse without reallocation.
    #[must_use]
    fn finalize_reset(&mut self) -> [u8; N] {
        let out = self.sum();
        self.reset();
        out
    }
}

/// Object-safe trait for hash algorithms whose output length is known at
/// runtime (such as variable-length BLAKE2 and [`EvpHash`](crate::envelope::EvpHash)).
pub trait DynHash: Update + HashUser {
    /// Compute the digest into `out`, returning the number of bytes written.
    ///
    /// Returns [`CryptoError::BufferTooSmall`](crate::error::CryptoError::BufferTooSmall)
    /// when `out.len() < self.size()`.
    fn finalize_into(&mut self, out: &mut [u8]) -> CryptoResult<usize>;

    /// Compute the digest and return it in a freshly allocated `Vec<u8>`.
    #[cfg(feature = "alloc")]
    #[cfg_attr(docsrs, doc(cfg(feature = "alloc")))]
    fn finalize_vec(&mut self) -> alloc::vec::Vec<u8> {
        let mut ret = alloc::vec![0u8; self.size()];
        let len = self
            .finalize_into(&mut ret)
            .expect("output buffer sized to self.size()");
        ret.truncate(len);
        ret
    }
}

#[cfg(feature = "marshal")]
#[allow(dead_code)]
pub(crate) mod marshal_wire {
    use crate::error::{CryptoError, CryptoResult};

    pub(crate) struct Writer<'a> {
        buf: &'a mut [u8],
        pos: usize,
    }

    impl<'a> Writer<'a> {
        pub(crate) fn new(buf: &'a mut [u8], required: usize) -> CryptoResult<Self> {
            if buf.len() < required {
                return Err(CryptoError::BufferTooSmall);
            }
            Ok(Self { buf, pos: 0 })
        }

        pub(crate) fn put_slice(&mut self, src: &[u8]) {
            let end = self.pos + src.len();
            self.buf[self.pos..end].copy_from_slice(src);
            self.pos = end;
        }

        pub(crate) fn put_zeros(&mut self, count: usize) {
            let end = self.pos + count;
            self.buf[self.pos..end].fill(0);
            self.pos = end;
        }

        pub(crate) fn put_u8(&mut self, v: u8) {
            self.buf[self.pos] = v;
            self.pos += 1;
        }

        pub(crate) fn put_u32_be(&mut self, v: u32) {
            self.put_slice(&v.to_be_bytes());
        }

        pub(crate) fn put_u64_be(&mut self, v: u64) {
            self.put_slice(&v.to_be_bytes());
        }

        pub(crate) fn put_u32_slice_be(&mut self, src: &[u32]) {
            for &v in src {
                self.put_u32_be(v);
            }
        }

        pub(crate) fn put_u64_slice_be(&mut self, src: &[u64]) {
            for &v in src {
                self.put_u64_be(v);
            }
        }

        pub(crate) fn finish(self) -> usize {
            self.pos
        }
    }

    pub(crate) struct Reader<'a> {
        buf: &'a [u8],
        pos: usize,
    }

    impl<'a> Reader<'a> {
        pub(crate) fn new(buf: &'a [u8], magic: &[u8], expected_len: usize) -> CryptoResult<Self> {
            if buf.len() < magic.len() || &buf[..magic.len()] != magic {
                return Err(CryptoError::InvalidHashIdentifier);
            }
            if buf.len() != expected_len {
                return Err(CryptoError::InvalidHashState);
            }
            Ok(Self {
                buf,
                pos: magic.len(),
            })
        }

        pub(crate) fn copy_into(&mut self, dst: &mut [u8]) {
            let end = self.pos + dst.len();
            dst.copy_from_slice(&self.buf[self.pos..end]);
            self.pos = end;
        }

        pub(crate) fn get_u8(&mut self) -> u8 {
            let v = self.buf[self.pos];
            self.pos += 1;
            v
        }

        pub(crate) fn get_u32_be(&mut self) -> u32 {
            let end = self.pos + 4;
            let v = u32::from_be_bytes([
                self.buf[self.pos],
                self.buf[self.pos + 1],
                self.buf[self.pos + 2],
                self.buf[self.pos + 3],
            ]);
            self.pos = end;
            v
        }

        pub(crate) fn get_u64_be(&mut self) -> u64 {
            let end = self.pos + 8;
            let v = u64::from_be_bytes([
                self.buf[self.pos],
                self.buf[self.pos + 1],
                self.buf[self.pos + 2],
                self.buf[self.pos + 3],
                self.buf[self.pos + 4],
                self.buf[self.pos + 5],
                self.buf[self.pos + 6],
                self.buf[self.pos + 7],
            ]);
            self.pos = end;
            v
        }

        pub(crate) fn get_u32_slice_be(&mut self, dst: &mut [u32]) {
            for slot in dst.iter_mut() {
                *slot = self.get_u32_be();
            }
        }

        pub(crate) fn get_u64_slice_be(&mut self, dst: &mut [u64]) {
            for slot in dst.iter_mut() {
                *slot = self.get_u64_be();
            }
        }
    }
}
