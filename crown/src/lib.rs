#![allow(clippy::needless_range_loop)]
#![cfg_attr(not(any(feature = "asm", feature = "unstable")), forbid(unsafe_code))]
//! # crown Cryptographic Library
//!
//! A comprehensive cryptographic library designed to provide first-class documentation,
//! easy-to-use APIs, and wide deployment compatibility across different environments.
//!
//! ## 🚀 Quick Start
//!
//! Use the zero-cost, typed algorithm modules directly for compile-time safety
//! and zero heap overhead:
//!
//! ```rust
//! use crown::aead::gcm::AesGcm;
//! use crown::aead::Aead;
//! use crown::core::Update;
//! use crown::hash::sha256::Sha256;
//! use crown::hash::Hash;
//!
//! // Streaming SHA-256
//! let mut hasher = Sha256::new();
//! hasher.update(b"hello world");
//! let digest: [u8; 32] = hasher.finalize();
//!
//! // AES-GCM authenticated encryption
//! # let key = [0u8; 16];
//! # let nonce = [0u8; 12];
//! # let mut data = [0u8; 64];
//! let cipher = AesGcm::new(&key)?;
//! let tag = cipher.seal_in_place_separate_tag(&mut data, &nonce, &[])?;
//! cipher.open_in_place_separate_tag(&mut data, &tag, &nonce, &[])?;
//! # Ok::<(), crown::error::CryptoError>(())
//! ```
//!
//! When algorithm selection is determined at runtime (for example from OIDs or
//! configuration), the [`envelope`] module *(feature `alloc`)* provides
//! type-erased dispatch wrappers (`EvpHash`, `EvpMac`, `EvpAeadCipher`, etc.).
//!
//! ## 📚 Library Structure
//!
//! ### Core Symmetric & Foundation Modules (always available)
//!
//! - **[`aead`]** - Authenticated encryption with associated data implementations
//! - **[`block`]** - Low-level block cipher implementations
//! - **[`stream`]** - Stream cipher implementations
//! - **[`hash`]** - Cryptographic hash functions (fixed and variable length)
//! - **[`mac`]** - Message authentication codes
//! - **[`modes`]** - Cipher modes of operation for block ciphers
//! - **[`padding`]** - Padding schemes for block alignment
//! - **[`kdf`]** - Key derivation functions
//! - **[`otp`]** - One-time password algorithms (HOTP / TOTP)
//! - **[`rng`]** - Cryptographically secure RNG traits and OS CSPRNG integration
//!
//! ### Feature-Gated Modules
//!
//! - **`envelope`** *(feature `alloc`)* - Type-erased runtime algorithm dispatch
//! - **`drbg`** *(feature `alloc`)* - Deterministic random bit generators
//! - **`password_hash`** *(feature `password`)* - Specialized password hashing functions
//! - **Asymmetric cryptography** *(feature `asymmetric`)* - `ecdh`, `ecdsa`,
//!   `ed25519`, `sm2`, `x25519`, `x448` (all zero-`alloc`), plus `dh`, `ed448`,
//!   `hpke`, and `rsa` (with `alloc`) and `dsa` (with `alloc` + `legacy`)
//! - **Post-quantum cryptography** *(feature `pqc`)* - `ml_kem`, `ml_dsa`, `slh_dsa`
//! - **PKI & ASN.1** *(feature `pki`)* - `asn1`, `cmp`, `cms`, `crmf`, `ocsp`, `pkcs12`, `pkcs7`,
//!   `ts`, `x509`
//!
//! ## 🔒 Security Recommendations
//!
//! Users should understand which algorithms are secure and which are not. For beginners,
//! we recommend the following modern, secure algorithms:
//!
//! - **Encryption**: Always use ChaCha20-Poly1305 or AES-GCM for authenticated encryption
//! - **Hashing**: Use SHA-256, SHA-3, or BLAKE2 for general purposes
//! - **Password Hashing**: Use Argon2, scrypt, or bcrypt for password storage
//! <div class="warning">
//! Avoid legacy algorithms like MD5, SHA-1, DES, and RC4 which are cryptographically broken.
//! </div>
//!
//! ## Design Goals
//!
//! - **Ease of Use**: Simple, intuitive APIs with comprehensive documentation
//! - **Performance**: Optimized implementations with platform-specific acceleration
//! - **Security**: Constant-time operations and secure defaults
//! - **Compatibility**: Support for `no_std` environments and various platforms
//!
//! ## Feature flags
#![cfg_attr(
    feature = "document-features",
    doc = document_features::document_features!()
)]
#![cfg_attr(not(feature = "std"), no_std)]

#[cfg(any(feature = "alloc", test))]
extern crate alloc;

pub mod aead;
#[cfg(feature = "pki")]
pub mod asn1;
pub mod block;
#[cfg(feature = "pki")]
pub mod cmp;
#[cfg(feature = "pki")]
pub mod cms;
#[cfg(all(feature = "asymmetric", feature = "alloc"))]
pub mod dh;
#[cfg(all(feature = "asymmetric", feature = "alloc", feature = "legacy"))]
pub mod dsa;
#[cfg(feature = "asymmetric")]
pub mod ecdh;
#[cfg(feature = "asymmetric")]
pub mod ecdsa;
#[cfg(feature = "asymmetric")]
pub mod ed25519;
#[cfg(all(feature = "asymmetric", feature = "alloc"))]
pub mod ed448;
pub mod envelope;
pub mod hash;
#[cfg(all(feature = "asymmetric", feature = "alloc"))]
pub mod hpke;
#[cfg(all(feature = "asymmetric", not(feature = "unstable")))]
pub(crate) mod internal;
#[cfg(all(feature = "asymmetric", feature = "unstable"))]
#[doc(hidden)]
pub mod internal;
pub mod kdf;
pub mod mac;
#[cfg(feature = "pqc")]
pub mod ml_dsa;
#[cfg(feature = "pqc")]
pub mod ml_kem;
pub mod modes;
#[cfg(feature = "pki")]
pub mod ocsp;
pub mod otp;
pub mod padding;
#[cfg(feature = "password")]
pub mod password_hash;
#[cfg(feature = "pki")]
pub mod pkcs12;
#[cfg(feature = "pki")]
pub mod pkcs7;
#[cfg(all(feature = "asymmetric", feature = "alloc"))]
pub mod rsa;
#[cfg(feature = "pqc")]
pub mod slh_dsa;
#[cfg(feature = "asymmetric")]
pub mod sm2;
pub mod stream;
#[cfg(feature = "pki")]
pub mod ts;
#[cfg(feature = "asymmetric")]
pub mod x25519;
#[cfg(feature = "asymmetric")]
pub mod x448;
#[cfg(feature = "pki")]
pub mod x509;

pub mod core;
#[cfg(feature = "pki")]
pub mod crmf;

#[cfg(feature = "alloc")]
pub mod drbg;
pub mod error;
pub mod rng;

#[cfg(not(feature = "unstable"))]
mod utils;
#[cfg(feature = "unstable")]
pub mod utils;

#[cfg(feature = "unstable")]
mod simd;
