//! HMAC implementation according to FIPS 198-1.
//!
//! FIPS 198-1: <https://doi.org/10.6028/NIST.FIPS.198-1>

#[cfg(test)]
mod tests;

use crate::error::CryptoResult;

mod imp;
pub use imp::*;

/// Trait for types that can be marshaled and unmarshaled to/from binary format.
pub trait Marshalable {
    /// Exact byte length of the serialized binary state.
    fn marshal_size(&self) -> usize;

    /// Marshal the state to binary format.
    fn marshal_into(&self, out: &mut [u8]) -> CryptoResult<usize>;

    /// Unmarshal the state from binary format.
    fn unmarshal_binary(&mut self, data: &[u8]) -> CryptoResult<()>;

    /// Allocates and returns a newly serialized binary snapshot of the current state.
    #[cfg(feature = "alloc")]
    #[cfg_attr(docsrs, doc(cfg(feature = "alloc")))]
    fn marshal_binary(&self) -> CryptoResult<alloc::vec::Vec<u8>> {
        use alloc::vec;
        let mut out = vec![0u8; self.marshal_size()];
        self.marshal_into(&mut out)?;
        Ok(out)
    }
}

/// Helper trait to conditionally require [Marshalable] based on the `marshal` feature.
#[cfg(feature = "marshal")]
pub trait MaybeMarshalable: Marshalable {}
#[cfg(feature = "marshal")]
impl<T: Marshalable> MaybeMarshalable for T {}

/// Helper trait to conditionally require [Marshalable] based on the `marshal` feature.
#[cfg(not(feature = "marshal"))]
pub trait MaybeMarshalable {}
#[cfg(not(feature = "marshal"))]
impl<T> MaybeMarshalable for T {}
