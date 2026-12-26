#![forbid(unsafe_code)]
//! # Cipher Modes of Operation
//!
//! This module provides various modes of operation for block ciphers, including both
//! block modes and stream modes. These modes transform block ciphers into different
//! operational forms, enabling block ciphers to work as stream ciphers or enhanced block ciphers.

#[cfg(feature = "alloc")]
pub mod cbc;
#[cfg(all(feature = "alloc", feature = "legacy"))]
pub mod cfb;
#[cfg(feature = "alloc")]
pub mod ctr;
#[cfg(all(feature = "alloc", feature = "legacy"))]
pub mod ecb;

#[cfg(all(feature = "alloc", feature = "legacy"))]
pub mod ofb;

#[cfg(feature = "alloc")]
pub mod kw;

#[cfg(feature = "alloc")]
pub mod cts;

pub mod xts;

/// FF1 format-preserving encryption (NIST SP 800-38G).
#[cfg(feature = "alloc")]
pub mod ff1;

#[cfg(test)]
pub mod common_test;

/// A block cipher running in a block-based mode of operation (CBC, ECB, etc.).
pub trait BlockMode {
    /// Return the mode's block size in bytes.
    fn block_size(&self) -> usize;

    /// Encrypt whole blocks in place. `inout.len()` must be a multiple of
    /// [`BlockMode::block_size`].
    ///
    /// Multiple calls behave as if the concatenated slices were encrypted in a
    /// single run: the mode retains chaining state between calls.
    fn encrypt(&mut self, inout: &mut [u8]);

    /// Decrypt whole blocks in place. `inout.len()` must be a multiple of
    /// [`BlockMode::block_size`].
    ///
    /// Multiple calls behave as if the concatenated slices were decrypted in a
    /// single run: the mode retains chaining state between calls.
    fn decrypt(&mut self, inout: &mut [u8]);
}
