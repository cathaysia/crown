//! # Cipher Modes of Operation
//!
//! This module provides various modes of operation for block ciphers, including both
//! block modes and stream modes. These modes transform block ciphers into different
//! operational forms, enabling block ciphers to work as stream ciphers or enhanced block ciphers.

pub mod cbc;
#[cfg(feature = "legacy")]
#[cfg_attr(docsrs, doc(cfg(feature = "legacy")))]
pub mod cfb;
/// Counter (CTR) stream cipher mode (NIST SP 800-38A).
pub mod ctr;
#[cfg(feature = "legacy")]
#[cfg_attr(docsrs, doc(cfg(feature = "legacy")))]
pub mod ecb;

#[cfg(feature = "legacy")]
#[cfg_attr(docsrs, doc(cfg(feature = "legacy")))]
pub mod ofb;

#[cfg(feature = "alloc")]
#[cfg_attr(docsrs, doc(cfg(feature = "alloc")))]
pub mod kw;

#[cfg(feature = "alloc")]
#[cfg_attr(docsrs, doc(cfg(feature = "alloc")))]
pub mod cts;

pub mod xts;

/// FF1 format-preserving encryption (NIST SP 800-38G).
#[cfg(feature = "alloc")]
#[cfg_attr(docsrs, doc(cfg(feature = "alloc")))]
pub mod ff1;

#[cfg(test)]
pub(crate) mod common_test;

use crate::error::CryptoResult;

/// Common metadata for block-based cipher modes (CBC, ECB, etc.).
pub trait BlockModeUser {
    /// Return the mode's block size in bytes.
    fn block_size(&self) -> usize;
}

/// A block cipher running in an encrypting block mode (such as CBC encryptor
/// or ECB).
pub trait BlockEncryptor: BlockModeUser {
    /// Encrypt whole blocks in place.
    ///
    /// Returns [`CryptoError::InvalidBlockSize`](crate::error::CryptoError::InvalidBlockSize)
    /// when `inout.len()` is not a multiple of [`BlockModeUser::block_size`].
    ///
    /// Multiple calls behave as if the concatenated slices were encrypted in a
    /// single run: stateful modes retain chaining state between calls.
    fn encrypt(&mut self, inout: &mut [u8]) -> CryptoResult<()>;
}

/// A block cipher running in a decrypting block mode (such as CBC decryptor
/// or ECB).
pub trait BlockDecryptor: BlockModeUser {
    /// Decrypt whole blocks in place.
    ///
    /// Returns [`CryptoError::InvalidBlockSize`](crate::error::CryptoError::InvalidBlockSize)
    /// when `inout.len()` is not a multiple of [`BlockModeUser::block_size`].
    ///
    /// Multiple calls behave as if the concatenated slices were decrypted in a
    /// single run: stateful modes retain chaining state between calls.
    fn decrypt(&mut self, inout: &mut [u8]) -> CryptoResult<()>;
}

/// A bidirectional block mode supporting both encryption and decryption
/// (such as ECB).
pub trait BlockMode: BlockEncryptor + BlockDecryptor {}

impl<T: BlockEncryptor + BlockDecryptor + ?Sized> BlockMode for T {}
