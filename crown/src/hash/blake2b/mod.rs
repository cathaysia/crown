mod generic;
mod noasm;

mod variable;
pub use variable::*;

#[cfg(test)]
mod tests;

use crate::core::Update;
use crate::error::{CryptoError, CryptoResult};
use crate::hash::{DynHash, Hash, HashUser};
use noasm::hash_blocks;

const IV: [u64; 8] = [
    0x6a09e667f3bcc908,
    0xbb67ae8584caa73b,
    0x3c6ef372fe94f82b,
    0xa54ff53a5f1d36f1,
    0x510e527fade682d1,
    0x9b05688c2b3e6c1f,
    0x1f83d9abfb41bd6b,
    0x5be0cd19137e2179,
];

pub(crate) const BLOCK_SIZE: usize = 128;
pub(crate) const SIZE: usize = 64;
pub(crate) const SIZE384: usize = 48;
pub(crate) const SIZE256: usize = 32;

/// Fixed-output BLAKE2b hasher producing an `N`-byte digest (1..=64).
#[derive(Clone)]
pub struct Blake2b<const N: usize>(Blake2bVariable);

impl<const N: usize> core::fmt::Debug for Blake2b<N> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Blake2b").finish_non_exhaustive()
    }
}

impl<const N: usize> Blake2b<N> {
    /// Creates a new fixed-output BLAKE2b hasher with an optional MAC key (up to 64 bytes).
    pub fn new(key: Option<&[u8]>) -> CryptoResult<Blake2b<N>> {
        Ok(Self(Blake2bVariable::new(key, N)?))
    }
}

#[cfg(feature = "marshal")]
#[cfg_attr(docsrs, doc(cfg(feature = "marshal")))]
impl<const N: usize> crate::mac::hmac::Marshalable for Blake2b<N> {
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

impl<const N: usize> HashUser for Blake2b<N> {
    fn reset(&mut self) {
        self.0.reset()
    }

    fn size(&self) -> usize {
        N
    }

    fn block_size(&self) -> usize {
        BLOCK_SIZE
    }
}

impl<const N: usize> Update for Blake2b<N> {
    fn update(&mut self, p: &[u8]) {
        self.0.update(p);
    }
}

impl<const N: usize> Hash<N> for Blake2b<N> {
    fn sum(&mut self) -> [u8; N] {
        let mut hash = [0u8; SIZE];
        let s = self
            .0
            .finalize_into(&mut hash)
            .expect("SIZE buffer always fits Blake2b digest");
        debug_assert_eq!(s, N);

        let mut ret = [0u8; N];
        ret.copy_from_slice(&hash[..N]);
        ret
    }
}

macro_rules! define_blake2b_wrapper {
    (
        $(#[$meta:meta])*
        pub struct $name:ident($len:expr);
    ) => {
        $(#[$meta])*
        #[repr(transparent)]
        #[derive(Clone)]
        pub struct $name(Blake2b<$len>);

        impl core::fmt::Debug for $name {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.debug_struct(stringify!($name)).finish_non_exhaustive()
            }
        }

        impl $name {
            /// Create a new unkeyed BLAKE2b hasher.
            pub fn new() -> Self {
                Self(Blake2b::new(None).expect("fixed BLAKE2b output size is valid"))
            }

            /// Create a new keyed BLAKE2b hasher (key length up to 64 bytes).
            pub fn new_keyed(key: &[u8]) -> CryptoResult<Self> {
                Ok(Self(Blake2b::new(Some(key))?))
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

define_blake2b_wrapper! {
    /// RFC 7693 BLAKE2b-256 hash implementation (32-byte digest).
    pub struct Blake2b256(SIZE256);
}

define_blake2b_wrapper! {
    /// RFC 7693 BLAKE2b-384 hash implementation (48-byte digest).
    pub struct Blake2b384(SIZE384);
}

define_blake2b_wrapper! {
    /// RFC 7693 BLAKE2b-512 hash implementation (64-byte digest).
    pub struct Blake2b512(SIZE);
}

/// Create a new [Hash] computing the BLAKE2b-512 checksum.
///
/// With the `marshal` feature, the hash also implements [Marshalable](crate::mac::hmac::Marshalable)
/// to marshal and unmarshal the internal state of the hash.
pub fn new512(key: Option<&[u8]>) -> CryptoResult<Blake2b<64>> {
    Blake2b::new(key)
}

/// Create a new [Hash] computing the BLAKE2b-384 checksum.
///
/// With the `marshal` feature, the hash also implements [Marshalable](crate::mac::hmac::Marshalable)
/// to marshal and unmarshal the internal state of the hash.
pub fn new384(key: Option<&[u8]>) -> CryptoResult<Blake2b<48>> {
    Blake2b::new(key)
}

/// Create a new [Hash] computing the BLAKE2b-256 checksum.
///
/// With the `marshal` feature, the hash also implements [Marshalable](crate::mac::hmac::Marshalable)
/// to marshal and unmarshal the internal state of the hash.
pub fn new256(key: Option<&[u8]>) -> CryptoResult<Blake2b<32>> {
    Blake2b::new(key)
}

/// Compute the BLAKE2b-512 checksum of the input.
#[must_use]
pub fn sum512(data: &[u8]) -> [u8; SIZE] {
    let mut digest = Blake2b512::new();
    digest.update(data);
    digest.finalize()
}

/// Compute the BLAKE2b-384 checksum of the input.
#[must_use]
pub fn sum384(data: &[u8]) -> [u8; SIZE384] {
    let mut digest = Blake2b384::new();
    digest.update(data);
    digest.finalize()
}

/// Compute the BLAKE2b-256 checksum of the input.
#[must_use]
pub fn sum256(data: &[u8]) -> [u8; SIZE256] {
    let mut digest = Blake2b256::new();
    digest.update(data);
    digest.finalize()
}
