#![allow(dead_code)]
//! [SHA-3](https://en.wikipedia.org/wiki/SHA-3)
//! fixed-output-length hash functions and the SHAKE variable-output-length functions
//! defined by [FIPS 202], as well as the cSHAKE extendable-output-length
//! functions defined by [SP 800-185].
//!
//! The original pre-standard Keccak digests (`new_legacy_keccak*` / `Keccak*`) and the
//! KECCAK-KMAC XOF digests used by KMAC (`new_keccak_kmac*`) are provided for
//! interoperability with OpenSSL.
//!
//! [FIPS 202]: https://doi.org/10.6028/NIST.FIPS.202
//! [SP 800-185]: https://doi.org/10.6028/NIST.SP.800-185

mod digest;
mod keccakf;
mod shake;
pub use shake::*;

#[cfg(all(feature = "asm", target_arch = "aarch64", not(crown_aarch64_asm)))]
mod intrinsics;

mod noasm;

#[cfg(any(crown_x86_64_asm, crown_aarch64_asm))]
mod asm;

use crate::core::Update;
#[cfg(feature = "marshal")]
use crate::error::CryptoResult;
use crate::hash::{Hash, HashUser};
#[cfg(feature = "marshal")]
use crate::mac::hmac::Marshalable;

use noasm::*;

#[cfg(test)]
mod tests;

pub use digest::{Sha3, ShakeReader};

// Domain separation bytes
const DSBYTE_SHA3: u8 = 0b00000110;
const DSBYTE_KECCAK: u8 = 0b00000001;
const DSBYTE_SHAKE: u8 = 0b00011111;
const DSBYTE_CSHAKE: u8 = 0b00000100;

// rateK[c] is the rate in bytes for Keccak[c] where c is the capacity in
// bits. Given the sponge size is 1600 bits, the rate is 1600 - c bits.
const RATE_K256: usize = (1600 - 256) / 8;
const RATE_K448: usize = (1600 - 448) / 8;
const RATE_K512: usize = (1600 - 512) / 8;
const RATE_K768: usize = (1600 - 768) / 8;
const RATE_K1024: usize = (1600 - 1024) / 8;

fn new_sponge<const N: usize>(rate: usize, dsbyte: u8) -> Sha3<N> {
    Sha3 {
        a: [0; 1600 / 8],
        n: 0,
        rate,
        dsbyte,
    }
}

macro_rules! define_sha3_wrapper {
    (
        $(#[$meta:meta])*
        pub struct $name:ident($len:expr, $rate:expr, $dsbyte:expr);
    ) => {
        $(#[$meta])*
        #[repr(transparent)]
        #[derive(Clone)]
        pub struct $name(Sha3<$len>);

        impl core::fmt::Debug for $name {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.debug_struct(stringify!($name)).finish_non_exhaustive()
            }
        }

        impl $name {
            /// Create a new hasher initialized to an empty sponge state.
            pub fn new() -> Self {
                Self(new_sponge($rate, $dsbyte))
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

            fn finalize(self) -> [u8; $len] {
                self.0.finalize()
            }
        }

        #[cfg(feature = "marshal")]
        #[cfg_attr(docsrs, doc(cfg(feature = "marshal")))]
        impl Marshalable for $name {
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

define_sha3_wrapper! {
    /// FIPS 202 SHA3-224 hash implementation (28-byte digest).
    pub struct Sha3_224(28, RATE_K448, DSBYTE_SHA3);
}

define_sha3_wrapper! {
    /// FIPS 202 SHA3-256 hash implementation (32-byte digest).
    pub struct Sha3_256(32, RATE_K512, DSBYTE_SHA3);
}

define_sha3_wrapper! {
    /// FIPS 202 SHA3-384 hash implementation (48-byte digest).
    pub struct Sha3_384(48, RATE_K768, DSBYTE_SHA3);
}

define_sha3_wrapper! {
    /// FIPS 202 SHA3-512 hash implementation (64-byte digest).
    pub struct Sha3_512(64, RATE_K1024, DSBYTE_SHA3);
}

define_sha3_wrapper! {
    /// Pre-standard legacy Keccak-224 hash implementation (28-byte digest).
    pub struct Keccak224(28, RATE_K448, DSBYTE_KECCAK);
}

define_sha3_wrapper! {
    /// Pre-standard legacy Keccak-256 hash implementation (32-byte digest).
    pub struct Keccak256(32, RATE_K512, DSBYTE_KECCAK);
}

define_sha3_wrapper! {
    /// Pre-standard legacy Keccak-384 hash implementation (48-byte digest).
    pub struct Keccak384(48, RATE_K768, DSBYTE_KECCAK);
}

define_sha3_wrapper! {
    /// Pre-standard legacy Keccak-512 hash implementation (64-byte digest).
    pub struct Keccak512(64, RATE_K1024, DSBYTE_KECCAK);
}

/// Create a new [Hash] computing the SHA3-224 checksum.
///
/// With the `marshal` feature, the hash also implements [`crate::mac::hmac::Marshalable`]
/// to marshal and unmarshal the internal state of the hash.
pub fn new224() -> Sha3<28> {
    new_sponge(RATE_K448, DSBYTE_SHA3)
}

/// Compute the SHA3-224 checksum of the input.
#[must_use]
pub fn sum224(data: &[u8]) -> [u8; 28] {
    let mut h = Sha3_224::new();
    h.update(data);
    h.finalize()
}

/// Create a new [Hash] computing the SHA3-256 checksum.
///
/// With the `marshal` feature, the hash also implements [`crate::mac::hmac::Marshalable`]
/// to marshal and unmarshal the internal state of the hash.
pub fn new256() -> Sha3<32> {
    new_sponge(RATE_K512, DSBYTE_SHA3)
}

/// Compute the SHA3-256 checksum of the input.
#[must_use]
pub fn sum256(data: &[u8]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(data);
    h.finalize()
}

/// Create a new [Hash] computing the SHA3-384 checksum.
///
/// With the `marshal` feature, the hash also implements [`crate::mac::hmac::Marshalable`]
/// to marshal and unmarshal the internal state of the hash.
pub fn new384() -> Sha3<48> {
    new_sponge(RATE_K768, DSBYTE_SHA3)
}

/// Compute the SHA3-384 checksum of the input.
#[must_use]
pub fn sum384(data: &[u8]) -> [u8; 48] {
    let mut h = Sha3_384::new();
    h.update(data);
    h.finalize()
}

/// Create a new [Hash] computing the SHA3-512 checksum.
///
/// With the `marshal` feature, the hash also implements [`crate::mac::hmac::Marshalable`]
/// to marshal and unmarshal the internal state of the hash.
pub fn new512() -> Sha3<64> {
    new_sponge(RATE_K1024, DSBYTE_SHA3)
}

/// Compute the SHA3-512 checksum of the input.
#[must_use]
pub fn sum512(data: &[u8]) -> [u8; 64] {
    let mut h = Sha3_512::new();
    h.update(data);
    h.finalize()
}

/// Create a new [Hash] computing the legacy, non-standard
/// Keccak-224 hash.
pub fn new_legacy_keccak224() -> Sha3<28> {
    new_sponge(RATE_K448, DSBYTE_KECCAK)
}

/// Create a new [Hash] computing the legacy, non-standard
/// Keccak-256 hash.
pub fn new_legacy_keccak256() -> Sha3<32> {
    new_sponge(RATE_K512, DSBYTE_KECCAK)
}

/// Create a new [Hash] computing the legacy, non-standard
/// Keccak-384 hash.
pub fn new_legacy_keccak384() -> Sha3<48> {
    new_sponge(RATE_K768, DSBYTE_KECCAK)
}

/// Create a new [Hash] computing the legacy, non-standard
/// Keccak-512 hash.
pub fn new_legacy_keccak512() -> Sha3<64> {
    new_sponge(RATE_K1024, DSBYTE_KECCAK)
}

/// Create a new [Hash] computing the SHAKE128 XOF checksum.
///
/// With the `marshal` feature, the hash also implements [`crate::mac::hmac::Marshalable`]
/// to marshal and unmarshal the internal state of the hash.
pub fn new_shake128() -> Shake<32> {
    Shake {
        d: new_sponge(RATE_K256, DSBYTE_SHAKE),
        #[cfg(feature = "alloc")]
        init_block: alloc::vec::Vec::new(),
    }
}

/// Create a new [Hash] computing the SHAKE256 XOF checksum.
///
/// With the `marshal` feature, the hash also implements [`crate::mac::hmac::Marshalable`]
/// to marshal and unmarshal the internal state of the hash.
pub fn new_shake256() -> Shake<64> {
    Shake {
        d: new_sponge(RATE_K512, DSBYTE_SHAKE),
        #[cfg(feature = "alloc")]
        init_block: alloc::vec::Vec::new(),
    }
}

/// Create a new [Hash] computing the KECCAK-KMAC-128 XOF checksum.
///
/// This is the plain Keccak sponge carrying KMAC's 0x04 domain-separation
/// byte (no SP 800-185 function-name prefix), matching OpenSSL's
/// `KECCAK-KMAC-128`. It differs from [`new_shake128`] (0x1f) and from an
/// empty-N/empty-S cSHAKE, which SP 800-185 defines to be SHAKE128.
///
/// The default output length is 32 bytes; arbitrary lengths are available
/// through [`ExtendableOutput`](crate::core::ExtendableOutput) / [`XofReader`](crate::core::XofReader).
pub fn new_keccak_kmac128() -> Shake<32> {
    Shake {
        d: new_sponge(RATE_K256, DSBYTE_CSHAKE),
        #[cfg(feature = "alloc")]
        init_block: alloc::vec::Vec::new(),
    }
}

/// Create a new [Hash] computing the KECCAK-KMAC-256 XOF checksum.
///
/// This is the plain Keccak sponge carrying KMAC's 0x04 domain-separation
/// byte (no SP 800-185 function-name prefix), matching OpenSSL's
/// `KECCAK-KMAC-256`. It differs from [`new_shake256`] (0x1f) and from an
/// empty-N/empty-S cSHAKE, which SP 800-185 defines to be SHAKE256.
///
/// The default output length is 64 bytes; arbitrary lengths are available
/// through [`ExtendableOutput`](crate::core::ExtendableOutput) / [`XofReader`](crate::core::XofReader).
pub fn new_keccak_kmac256() -> Shake<64> {
    Shake {
        d: new_sponge(RATE_K512, DSBYTE_CSHAKE),
        #[cfg(feature = "alloc")]
        init_block: alloc::vec::Vec::new(),
    }
}

/// Creates a [Hash] computing the cSHAKE128 XOF checksum.
///
/// N is used to define functions based on cSHAKE, it can be empty when plain
/// cSHAKE is desired. S is a customization byte string used for domain
/// separation. When N and S are both empty, this is equivalent to NewShake128.
#[cfg(feature = "alloc")]
#[cfg_attr(docsrs, doc(cfg(feature = "alloc")))]
pub fn new_cshake128(n: &[u8], s: &[u8]) -> Shake<32> {
    if n.is_empty() && s.is_empty() {
        return new_shake128();
    }
    new_cshake(n, s, RATE_K256, DSBYTE_CSHAKE)
}

/// Creates a [Hash] computing the cSHAKE256 XOF checksum.
///
/// N is used to define functions based on cSHAKE, it can be empty when plain
/// cSHAKE is desired. S is a customization byte string used for domain
/// separation. When N and S are both empty, this is equivalent to NewShake256.
#[cfg(feature = "alloc")]
#[cfg_attr(docsrs, doc(cfg(feature = "alloc")))]
pub fn new_cshake256(n: &[u8], s: &[u8]) -> Shake<64> {
    if n.is_empty() && s.is_empty() {
        return new_shake256();
    }
    new_cshake(n, s, RATE_K512, DSBYTE_CSHAKE)
}

/// Compute the SHAKE128 32-byte checksum of the input.
#[must_use]
pub fn sum_shake128(data: &[u8]) -> [u8; 32] {
    let mut h = Shake128::new();
    h.update(data);
    h.finalize()
}

/// Compute the SHAKE256 64-byte checksum of the input.
#[must_use]
pub fn sum_shake256(data: &[u8]) -> [u8; 64] {
    let mut h = Shake256::new();
    h.update(data);
    h.finalize()
}

#[cfg(test)]
mod hygiene_tests {
    use super::*;

    #[test]
    fn sha3_and_wrappers_redact_debug_and_zeroize_on_reset() {
        let mut h = new256();
        h.update(b"top-secret sponge input");
        assert!(h.a.iter().any(|&b| b != 0));
        #[cfg(feature = "alloc")]
        {
            let dbg = alloc::format!("{h:?}");
            assert_eq!(dbg, "Sha3 { .. }");
            let w = Sha3_256::new();
            assert_eq!(alloc::format!("{w:?}"), "Sha3_256 { .. }");
            let k = Keccak256::new();
            assert_eq!(alloc::format!("{k:?}"), "Keccak256 { .. }");
        }
        h.reset();
        assert_eq!(h.a, [0u8; 200]);
        assert_eq!(h.n, 0);
    }
}
