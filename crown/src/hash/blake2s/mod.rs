mod generic;
mod noasm;

mod variable;
pub use variable::Blake2sVariable;

#[cfg(test)]
mod tests;

use crate::core::Update;
use crate::error::{CryptoError, CryptoResult};
use crate::hash::{DynHash, Hash, HashUser};

use noasm::hash_blocks;

/// BLAKE2s compression block size in bytes (64).
pub const BLOCK_SIZE: usize = 64;
/// BLAKE2s-256 digest size in bytes (32).
pub const SIZE: usize = 32;
/// BLAKE2s-128 digest size in bytes (16).
pub const SIZE_128: usize = 16;

// Initialization vector
const IV: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

/// Fixed-output BLAKE2s hasher producing an `N`-byte digest (1..=32).
#[derive(Clone)]
pub struct Blake2s<const N: usize>(Blake2sVariable);

impl<const N: usize> core::fmt::Debug for Blake2s<N> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Blake2s").finish_non_exhaustive()
    }
}

impl<const N: usize> Blake2s<N> {
    /// Creates a new fixed-output BLAKE2s hasher with an optional MAC key (up to 32 bytes).
    pub fn new(key: Option<&[u8]>) -> CryptoResult<Blake2s<N>> {
        Ok(Blake2s(Blake2sVariable::new(key, N)?))
    }
}

#[cfg(feature = "marshal")]
#[cfg_attr(docsrs, doc(cfg(feature = "marshal")))]
impl<const N: usize> crate::mac::hmac::Marshalable for Blake2s<N> {
    fn marshal_size(&self) -> usize {
        self.0.marshal_size()
    }

    fn marshal_into(&self, out: &mut [u8]) -> CryptoResult<usize> {
        self.0.marshal_into(out)
    }

    fn unmarshal_binary(&mut self, b: &[u8]) -> CryptoResult<()> {
        self.0.unmarshal_binary(b)
    }
}

impl<const N: usize> HashUser for Blake2s<N> {
    fn reset(&mut self) {
        self.0.reset_impl();
    }

    fn size(&self) -> usize {
        N
    }

    fn block_size(&self) -> usize {
        self.0.block_size()
    }
}

impl<const N: usize> Update for Blake2s<N> {
    fn update(&mut self, p: &[u8]) {
        self.0.update(p);
    }
}

impl<const N: usize> Hash<N> for Blake2s<N> {
    fn sum(&mut self) -> [u8; N] {
        let mut v = [0u8; N];
        self.0
            .finalize_into(&mut v)
            .expect("N-byte buffer matches Blake2s<N> output size");
        v
    }
}

macro_rules! define_blake2s_wrapper {
    (
        $(#[$meta:meta])*
        pub struct $name:ident($len:expr);
    ) => {
        $(#[$meta])*
        #[repr(transparent)]
        #[derive(Clone)]
        pub struct $name(Blake2s<$len>);

        impl core::fmt::Debug for $name {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.debug_struct(stringify!($name)).finish_non_exhaustive()
            }
        }

        impl $name {
            /// Create a new unkeyed BLAKE2s hasher.
            pub fn new() -> Self {
                Self(Blake2s::new(None).expect("fixed BLAKE2s output size is valid"))
            }

            /// Create a new keyed BLAKE2s hasher (key length up to 32 bytes).
            pub fn new_keyed(key: &[u8]) -> CryptoResult<Self> {
                Ok(Self(Blake2s::new(Some(key))?))
            }
        }

        impl Default for $name {
            fn default() -> Self {
                Self::new()
            }
        }

        impl Update for $name {
            fn update(&mut self, p: &[u8]) {
                self.0.update(p);
            }
        }

        impl HashUser for $name {
            fn reset(&mut self) {
                self.0.reset();
            }

            fn size(&self) -> usize {
                self.0.size()
            }

            fn block_size(&self) -> usize {
                self.0.block_size()
            }
        }

        impl Hash<$len> for $name {
            fn sum(&mut self) -> [u8; $len] {
                self.0.sum()
            }
        }

        #[cfg(feature = "marshal")]
        #[cfg_attr(docsrs, doc(cfg(feature = "marshal")))]
        impl crate::mac::hmac::Marshalable for $name {
            fn marshal_size(&self) -> usize {
                self.0.marshal_size()
            }

            fn marshal_into(&self, out: &mut [u8]) -> CryptoResult<usize> {
                self.0.marshal_into(out)
            }

            fn unmarshal_binary(&mut self, b: &[u8]) -> CryptoResult<()> {
                self.0.unmarshal_binary(b)
            }
        }
    };
}

define_blake2s_wrapper! {
    /// RFC 7693 BLAKE2s-128 hash implementation (16-byte digest).
    pub struct Blake2s128(16);
}

define_blake2s_wrapper! {
    /// RFC 7693 BLAKE2s-192 hash implementation (24-byte digest).
    pub struct Blake2s192(24);
}

define_blake2s_wrapper! {
    /// RFC 7693 BLAKE2s-256 hash implementation (32-byte digest).
    pub struct Blake2s256(32);
}

/// Create a new [Hash] computing the BLAKE2s-128 checksum.
///
/// With the `marshal` feature, the hash also implements [Marshalable](crate::mac::hmac::Marshalable)
/// to marshal and unmarshal the internal state of the hash.
pub fn new128(key: Option<&[u8]>) -> CryptoResult<Blake2s<16>> {
    Blake2s::new(key)
}

/// Create a new [Hash] computing the BLAKE2s-192 checksum.
///
/// With the `marshal` feature, the hash also implements [Marshalable](crate::mac::hmac::Marshalable)
/// to marshal and unmarshal the internal state of the hash.
pub fn new192(key: Option<&[u8]>) -> CryptoResult<Blake2s<24>> {
    Blake2s::new(key)
}

/// Create a new [Hash] computing the BLAKE2s-256 checksum.
///
/// With the `marshal` feature, the hash also implements [Marshalable](crate::mac::hmac::Marshalable)
/// to marshal and unmarshal the internal state of the hash.
pub fn new256(key: Option<&[u8]>) -> CryptoResult<Blake2s<32>> {
    Blake2s::new(key)
}

/// Compute the BLAKE2s-128 checksum of the input.
#[must_use]
pub fn sum128(data: &[u8]) -> [u8; 16] {
    let mut digest = Blake2s128::new();
    digest.update(data);
    digest.finalize()
}

/// Compute the BLAKE2s-192 checksum of the input.
#[must_use]
pub fn sum192(data: &[u8]) -> [u8; 24] {
    let mut digest = Blake2s192::new();
    digest.update(data);
    digest.finalize()
}

/// Compute the BLAKE2s-256 checksum of the input.
#[must_use]
pub fn sum256(data: &[u8]) -> [u8; 32] {
    let mut digest = Blake2s256::new();
    digest.update(data);
    digest.finalize()
}
