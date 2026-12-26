//! # Hash Function Implementations
//!
//! This module provides implementations of various cryptographic hash functions,
//! including both fixed-length and variable-length output algorithms.
//!
//! Fixed-length hash functions implement [`Hash`] and return `[u8; N]`, dynamic
//! or variable-length digest functions implement [`DynHash`], and extendable-output
//! functions (SHAKE, cSHAKE, KECCAK-KMAC) implement
//! [`ExtendableOutput`](crate::core::ExtendableOutput).

pub mod blake2b;
pub mod blake2s;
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
pub mod ripemd160;
pub mod sha1;
pub mod sha256;
pub mod sha3;
pub mod sha512;
pub mod sm3;
#[cfg(feature = "legacy")]
pub mod whirlpool;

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
    fn sum(&mut self) -> [u8; N];

    /// Consume the hasher and return the final digest.
    fn finalize(mut self) -> [u8; N]
    where
        Self: Sized,
    {
        self.sum()
    }

    /// Compute the digest and reset the hasher for reuse without reallocation.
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
    fn finalize_vec(&mut self) -> alloc::vec::Vec<u8> {
        let mut ret = alloc::vec![0u8; self.size()];
        let len = self
            .finalize_into(&mut ret)
            .expect("output buffer sized to self.size()");
        ret.truncate(len);
        ret
    }
}
