//! # Message Authentication Code (MAC)
//!
//! This module provides implementations of message authentication codes that ensure
//! data integrity and authenticity using cryptographic keys.

pub mod cmac;
pub mod gmac;
pub mod hmac;
#[cfg(feature = "alloc")]
pub mod kmac;
pub mod poly1305;
pub mod siphash;

use crate::core::Update;
use crate::error::{CryptoError, CryptoResult};
use crate::utils::subtle::constant_time_eq;

/// Message authentication code with compile-time fixed tag length `N`.
///
/// Finalization consumes `self` so one-time MACs (such as Poly1305 and GMAC)
/// cannot be accidentally updated or finalized twice.
pub trait Mac<const N: usize>: Update + Sized {
    /// Consume the MAC state and return the authentication tag.
    fn finalize(self) -> [u8; N];

    /// Consume the MAC state and verify `expected` in constant time.
    fn verify(self, expected: &[u8]) -> CryptoResult<()> {
        let tag = self.finalize();
        if constant_time_eq(&tag, expected) {
            Ok(())
        } else {
            Err(CryptoError::AuthenticationFailed)
        }
    }
}
