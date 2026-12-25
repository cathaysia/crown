//! # Block Cipher Implementations
//!
//! This module provides low-level implementations of various block cipher algorithms.
//! Block ciphers encrypt data in fixed-size blocks and form the foundation for
//! higher-level cryptographic operations.
//!
//! These are primitive cryptographic building blocks that require careful handling.
//! For most use cases, consider using the high-level interfaces in the `crate::envelope` module
//! instead (requires the `alloc` feature).

pub mod aes;
#[cfg(feature = "legacy")]
pub mod anubis;
pub mod aria;
#[cfg(feature = "legacy")]
pub mod blowfish;
#[cfg(all(not(feature = "legacy"), feature = "password", feature = "getrandom"))]
pub(crate) mod blowfish;
pub mod camellia;
#[cfg(feature = "legacy")]
pub mod cast5;
#[cfg(feature = "legacy")]
pub mod des;
#[cfg(all(
    not(feature = "legacy"),
    any(feature = "password", feature = "pki", all(test, feature = "alloc"))
))]
pub(crate) mod des;
#[cfg(feature = "legacy")]
pub mod idea;
#[cfg(feature = "legacy")]
pub mod kasumi;
#[cfg(feature = "legacy")]
pub mod khazad;
#[cfg(feature = "legacy")]
pub mod kseed;
#[cfg(feature = "legacy")]
pub mod multi2;
#[cfg(feature = "legacy")]
pub mod noekeon;
#[cfg(feature = "legacy")]
pub mod rc2;
#[cfg(all(not(feature = "legacy"), feature = "pki"))]
pub(crate) mod rc2;
#[cfg(feature = "legacy")]
pub mod rc5;
#[cfg(feature = "legacy")]
pub mod rc6;
#[cfg(feature = "legacy")]
pub mod safer;
pub mod serpent;
#[cfg(feature = "legacy")]
pub mod skipjack;
pub mod sm4;
#[cfg(feature = "legacy")]
pub mod tea;
pub mod twofish;
#[cfg(feature = "legacy")]
pub mod xtea;

pub const MAX_BLOCK_SIZE: usize = 144;

/// A Block represents an implementation of block cipher
/// using a given key. It provides the capability to encrypt
/// or decrypt individual blocks. The mode implementations
/// extend that capability to streams of blocks.
pub trait BlockCipher {
    /// the cipher's block size(bytes).
    fn block_size(&self) -> usize;

    /// encrypt a block.
    fn encrypt_block(&self, inout: &mut [u8]);

    /// decrypt a block.
    fn decrypt_block(&self, inout: &mut [u8]);

    /// Optional fused hook over a whole multiple of the block size, in place
    /// (ECB uses it to reach the assembly routines that interleave blocks).
    /// Returning `false` tells the caller to fall back to the per-block
    /// methods.
    fn bulk_crypt(&self, _inout: &mut [u8], _enc: bool) -> bool {
        false
    }
}

pub trait BlockCipherMarker {}
