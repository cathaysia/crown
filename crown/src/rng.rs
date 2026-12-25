#![forbid(unsafe_code)]
//! Random byte source traits and OS CSPRNG support.

#[cfg(feature = "getrandom")]
use crate::error::{CryptoError, CryptoResult};

/// Random byte source used by key generation and randomized padding.
pub trait Rng {
    /// Fill `out` with random bytes.
    fn fill_bytes(&mut self, out: &mut [u8]);
}

/// Fill `out` with cryptographically secure bytes from the operating system CSPRNG.
#[cfg(feature = "getrandom")]
pub fn fill_os_random(out: &mut [u8]) -> CryptoResult<()> {
    getrandom::fill(out).map_err(|_| CryptoError::RngError)
}
