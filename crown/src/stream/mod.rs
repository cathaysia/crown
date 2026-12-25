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

/// A Stream represents a stream cipher.
pub trait StreamCipher {
    /// XORKeyStream XORs each byte in the given slice with a byte from the
    /// cipher's key stream. Dst and src must overlap entirely or not at all.
    ///
    /// If len(dst) < len(src), XORKeyStream should panic. It is acceptable
    /// to pass a dst bigger than src, and in that case, XORKeyStream will
    /// only update dst[:len(src)] and will not touch the rest of dst.
    ///
    /// Multiple calls to XORKeyStream behave as if the concatenation of
    /// the src buffers was passed in a single run. That is, Stream
    /// maintains state and does not reset at each XORKeyStream call.
    fn xor_key_stream(&mut self, inout: &mut [u8]) -> CryptoResult<()>;
}
