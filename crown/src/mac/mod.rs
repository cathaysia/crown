//! # Message Authentication Codes (MAC)
//!
//! Multi-use, key-reusable message authentication codes for general-purpose
//! integrity and authenticity verification: [`HMAC`], `Kmac128` / `Kmac256`
//! *(feature `alloc`)*, and [`Cmac`].
//!
//! One-time authenticators (`poly1305`, `gmac`) and hash-table PRFs (`siphash`)
//! live under [`crate::hazmat::mac`].

pub mod cmac;
pub mod hmac;
#[cfg(feature = "alloc")]
#[cfg_attr(docsrs, doc(cfg(feature = "alloc")))]
pub mod kmac;

#[path = "."]
pub(crate) mod hidden {
    pub mod gmac;
    pub mod poly1305;
    pub mod siphash;
}

#[allow(unused_imports)]
pub(crate) use hidden::{gmac, poly1305, siphash};

pub use cmac::Cmac;
pub use hmac::HMAC;
#[cfg(feature = "alloc")]
#[cfg_attr(docsrs, doc(cfg(feature = "alloc")))]
pub use kmac::{Kmac128, Kmac256};

use crate::core::Update;
use crate::error::{CryptoError, CryptoResult};
use crate::utils::subtle::constant_time_eq;

/// Message authentication code with compile-time fixed tag length `N`.
///
/// Finalization consumes `self` so one-time MACs (such as Poly1305 and GMAC)
/// cannot be accidentally updated or finalized twice.
pub trait Mac<const N: usize>: Update + Sized {
    /// Consume the MAC state and return the authentication tag.
    #[must_use]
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
