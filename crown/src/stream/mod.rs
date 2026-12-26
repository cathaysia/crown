//! # Stream Cipher Implementations
//!
//! This module provides implementations of stream ciphers that encrypt data
//! continuously by XORing plaintext with a pseudorandom key stream.

use crate::error::CryptoResult;

pub mod chacha20;
#[cfg(feature = "legacy")]
pub mod rabbit;
#[cfg(feature = "legacy")]
pub mod rc4;
#[cfg(all(not(feature = "legacy"), feature = "alloc"))]
pub(crate) mod rc4;
pub mod salsa20;
#[cfg(feature = "legacy")]
pub mod sober128;
#[cfg(feature = "legacy")]
pub mod sosemanuk;

/// A streaming symmetric cipher that XORs data in place with a generated keystream.
pub trait StreamCipher {
    /// XOR each byte of `inout` in place with the next bytes of the keystream.
    ///
    /// Multiple calls behave as if the concatenated slices were processed in a
    /// single call: the cipher retains its internal state and does not reset
    /// between calls.
    fn apply_keystream(&mut self, inout: &mut [u8]) -> CryptoResult<()>;
}
