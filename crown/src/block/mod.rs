//! # Block Cipher Implementations
//!
//! This module provides low-level implementations of various block cipher algorithms.
//! Block ciphers encrypt data in fixed-size blocks and form the foundation for
//! higher-level cryptographic operations.
//!
//! These are primitive cryptographic building blocks that require careful handling.
//! For most use cases, consider using the high-level interfaces in the `crate::envelope` module
//! instead (requires the `alloc` feature).

/// AES (Advanced Encryption Standard) block cipher (FIPS 197).
pub mod aes;
/// Anubis 128-bit block cipher.
#[cfg(feature = "legacy")]
#[cfg_attr(docsrs, doc(cfg(feature = "legacy")))]
pub mod anubis;
/// ARIA 128-bit block cipher (RFC 5794).
pub mod aria;
#[cfg(feature = "legacy")]
#[cfg_attr(docsrs, doc(cfg(feature = "legacy")))]
pub mod blowfish;
#[cfg(all(not(feature = "legacy"), feature = "password", feature = "getrandom"))]
pub(crate) mod blowfish;
pub mod camellia;
#[cfg(feature = "legacy")]
#[cfg_attr(docsrs, doc(cfg(feature = "legacy")))]
pub mod cast5;
/// DES, 3DES (Triple-DEA), and DES-X block ciphers.
#[cfg(feature = "legacy")]
#[cfg_attr(docsrs, doc(cfg(feature = "legacy")))]
pub mod des;
#[cfg(all(
    not(feature = "legacy"),
    any(feature = "password", feature = "pki", test)
))]
pub(crate) mod des;
/// IDEA 64-bit block cipher.
#[cfg(feature = "legacy")]
#[cfg_attr(docsrs, doc(cfg(feature = "legacy")))]
pub mod idea;
/// KASUMI 64-bit block cipher (3GPP TS 35.202).
#[cfg(feature = "legacy")]
#[cfg_attr(docsrs, doc(cfg(feature = "legacy")))]
pub mod kasumi;
/// KHAZAD 64-bit block cipher.
#[cfg(feature = "legacy")]
#[cfg_attr(docsrs, doc(cfg(feature = "legacy")))]
pub mod khazad;
/// SEED (KSEED) 128-bit block cipher (RFC 4269).
#[cfg(feature = "legacy")]
#[cfg_attr(docsrs, doc(cfg(feature = "legacy")))]
pub mod kseed;
/// MULTI2 64-bit block cipher (ISO/IEC 9979).
#[cfg(feature = "legacy")]
#[cfg_attr(docsrs, doc(cfg(feature = "legacy")))]
pub mod multi2;
/// NOEKEON 128-bit block cipher.
#[cfg(feature = "legacy")]
#[cfg_attr(docsrs, doc(cfg(feature = "legacy")))]
pub mod noekeon;
#[cfg(feature = "legacy")]
#[cfg_attr(docsrs, doc(cfg(feature = "legacy")))]
pub mod rc2;
#[cfg(all(not(feature = "legacy"), feature = "pki"))]
pub(crate) mod rc2;
#[cfg(feature = "legacy")]
#[cfg_attr(docsrs, doc(cfg(feature = "legacy")))]
pub mod rc5;
#[cfg(feature = "legacy")]
#[cfg_attr(docsrs, doc(cfg(feature = "legacy")))]
pub mod rc6;
/// SAFER / SAFER-SK 64-bit block cipher family.
#[cfg(feature = "legacy")]
#[cfg_attr(docsrs, doc(cfg(feature = "legacy")))]
pub mod safer;
/// Serpent 128-bit block cipher.
pub mod serpent;
/// Skipjack 64-bit block cipher.
#[cfg(feature = "legacy")]
#[cfg_attr(docsrs, doc(cfg(feature = "legacy")))]
pub mod skipjack;
/// ShangMi SM4 128-bit block cipher (GB/T 32907-2016).
pub mod sm4;
#[cfg(feature = "legacy")]
#[cfg_attr(docsrs, doc(cfg(feature = "legacy")))]
pub mod tea;
pub mod twofish;
#[cfg(feature = "legacy")]
#[cfg_attr(docsrs, doc(cfg(feature = "legacy")))]
pub mod xtea;

use crate::error::CryptoResult;

/// Maximum block size (in bytes) across all supported block and sponge constructions.
pub const MAX_BLOCK_SIZE: usize = 144;

/// A block cipher keyed with a fixed key, operating on single fixed-size blocks.
///
/// Higher-level modes ([`crate::hazmat::modes`]) and AEADs ([`crate::aead`]) build on
/// top of this trait.
pub trait BlockCipher {
    /// The cipher's block size in bytes.
    fn block_size(&self) -> usize;

    /// Encrypt a single block in place.
    ///
    /// Returns [`CryptoError::InvalidBlockSize`](crate::error::CryptoError::InvalidBlockSize)
    /// when `inout.len() != self.block_size()`.
    fn encrypt_block(&self, inout: &mut [u8]) -> CryptoResult<()>;

    /// Decrypt a single block in place.
    ///
    /// Returns [`CryptoError::InvalidBlockSize`](crate::error::CryptoError::InvalidBlockSize)
    /// when `inout.len() != self.block_size()`.
    fn decrypt_block(&self, inout: &mut [u8]) -> CryptoResult<()>;
}

/// Internal crate-only multi-block ECB fast-path dispatch.
///
/// Kept outside [`BlockCipher`] so the public trait does not expose internal
/// assembly hooks. Monomorphization folds the `TypeId` check at compile time.
#[cfg(feature = "legacy")]
pub(crate) fn try_bulk_crypt<B: BlockCipher + 'static>(
    cipher: &B,
    inout: &mut [u8],
    enc: bool,
) -> bool {
    if let Some(aes) = (cipher as &dyn core::any::Any).downcast_ref::<aes::Aes>() {
        aes.bulk_crypt(inout, enc)
    } else {
        false
    }
}

/// Marker trait selecting portable generic mode adapters for non-AES block ciphers.
pub trait BlockCipherMarker {}
