#![allow(clippy::needless_range_loop)]
#![deny(unsafe_op_in_unsafe_fn)]
#![warn(missing_debug_implementations, missing_docs, rust_2018_idioms)]
#![cfg_attr(docsrs, feature(doc_cfg))]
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
//! configuration), the `envelope` module *(feature `alloc`)* provides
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

#[cfg(not(any(target_pointer_width = "32", target_pointer_width = "64")))]
compile_error!("crown supports only 32-bit and 64-bit targets");

#[cfg(any(feature = "alloc", test))]
extern crate alloc;

pub mod aead;
#[cfg(feature = "pki")]
#[cfg_attr(docsrs, doc(cfg(feature = "pki")))]
pub mod asn1;
pub mod block;
#[cfg(feature = "pki")]
#[cfg_attr(docsrs, doc(cfg(feature = "pki")))]
pub mod cmp;
#[cfg(feature = "pki")]
#[cfg_attr(docsrs, doc(cfg(feature = "pki")))]
pub mod cms;
#[cfg(all(feature = "asymmetric", feature = "alloc"))]
#[cfg_attr(docsrs, doc(cfg(all(feature = "asymmetric", feature = "alloc"))))]
pub mod dh;
#[cfg(all(feature = "asymmetric", feature = "alloc", feature = "legacy"))]
#[cfg_attr(
    docsrs,
    doc(cfg(all(feature = "asymmetric", feature = "alloc", feature = "legacy")))
)]
pub mod dsa;
#[cfg(feature = "asymmetric")]
#[cfg_attr(docsrs, doc(cfg(feature = "asymmetric")))]
pub mod ecdh;
#[cfg(feature = "asymmetric")]
#[cfg_attr(docsrs, doc(cfg(feature = "asymmetric")))]
pub mod ecdsa;
#[cfg(feature = "asymmetric")]
#[cfg_attr(docsrs, doc(cfg(feature = "asymmetric")))]
pub mod ed25519;
#[cfg(all(feature = "asymmetric", feature = "alloc"))]
#[cfg_attr(docsrs, doc(cfg(all(feature = "asymmetric", feature = "alloc"))))]
pub mod ed448;
#[cfg(feature = "alloc")]
#[cfg_attr(docsrs, doc(cfg(feature = "alloc")))]
pub mod envelope;
pub mod hash;
#[cfg(all(feature = "asymmetric", feature = "alloc"))]
#[cfg_attr(docsrs, doc(cfg(all(feature = "asymmetric", feature = "alloc"))))]
pub mod hpke;
#[cfg(all(feature = "asymmetric", not(feature = "unstable")))]
pub(crate) mod internal;
#[cfg(all(feature = "asymmetric", feature = "unstable"))]
#[doc(hidden)]
pub mod internal;
pub mod kdf;
pub mod mac;
#[cfg(feature = "pqc")]
#[cfg_attr(docsrs, doc(cfg(feature = "pqc")))]
pub mod ml_dsa;
#[cfg(feature = "pqc")]
#[cfg_attr(docsrs, doc(cfg(feature = "pqc")))]
pub mod ml_kem;
pub mod modes;
#[cfg(feature = "pki")]
#[cfg_attr(docsrs, doc(cfg(feature = "pki")))]
pub mod ocsp;
pub mod otp;
pub mod padding;
#[cfg(feature = "password")]
#[cfg_attr(docsrs, doc(cfg(feature = "password")))]
pub mod password_hash;
#[cfg(feature = "pki")]
#[cfg_attr(docsrs, doc(cfg(feature = "pki")))]
pub mod pkcs12;
#[cfg(feature = "pki")]
#[cfg_attr(docsrs, doc(cfg(feature = "pki")))]
pub mod pkcs7;
#[cfg(all(feature = "asymmetric", feature = "alloc"))]
#[cfg_attr(docsrs, doc(cfg(all(feature = "asymmetric", feature = "alloc"))))]
pub mod rsa;
#[cfg(feature = "pqc")]
#[cfg_attr(docsrs, doc(cfg(feature = "pqc")))]
pub mod slh_dsa;
#[cfg(feature = "asymmetric")]
#[cfg_attr(docsrs, doc(cfg(feature = "asymmetric")))]
pub mod sm2;
pub mod stream;
#[cfg(feature = "pki")]
#[cfg_attr(docsrs, doc(cfg(feature = "pki")))]
pub mod ts;
#[cfg(feature = "asymmetric")]
#[cfg_attr(docsrs, doc(cfg(feature = "asymmetric")))]
pub mod x25519;
#[cfg(feature = "asymmetric")]
#[cfg_attr(docsrs, doc(cfg(feature = "asymmetric")))]
pub mod x448;
#[cfg(feature = "pki")]
#[cfg_attr(docsrs, doc(cfg(feature = "pki")))]
pub mod x509;

pub mod core;
#[cfg(feature = "pki")]
#[cfg_attr(docsrs, doc(cfg(feature = "pki")))]
pub mod crmf;

#[cfg(feature = "alloc")]
#[cfg_attr(docsrs, doc(cfg(feature = "alloc")))]
pub mod drbg;
/// Unified zero-allocation error type ([`CryptoError`](error::CryptoError)) and [`CryptoResult`](error::CryptoResult) alias.
pub mod error;
pub mod rng;

#[cfg(not(feature = "unstable"))]
mod utils;
#[cfg(feature = "unstable")]
#[doc(hidden)]
pub mod utils;

#[cfg(all(feature = "unstable", target_arch = "x86_64"))]
mod simd;

#[cfg(test)]
mod auto_trait_tests {
    fn assert_auto_traits<
        T: Send + Sync + Unpin + ::core::panic::RefUnwindSafe + ::core::panic::UnwindSafe,
    >() {
    }

    fn assert_send_sync_unpin<T: Send + Sync + Unpin>() {}

    #[test]
    fn public_types_satisfy_std_auto_traits() {
        assert_auto_traits::<crate::error::CryptoError>();
        assert_auto_traits::<crate::core::SharedSecret<32>>();
        assert_auto_traits::<crate::block::aes::Aes>();
        assert_auto_traits::<crate::block::aria::Aria>();
        assert_auto_traits::<crate::block::camellia::Camellia>();
        assert_auto_traits::<crate::block::serpent::Serpent>();
        assert_auto_traits::<crate::block::sm4::Sm4>();
        assert_auto_traits::<crate::block::twofish::Twofish>();
        assert_auto_traits::<crate::stream::chacha20::Chacha20>();
        assert_auto_traits::<crate::stream::salsa20::Salsa20>();
        assert_auto_traits::<crate::aead::chacha20poly1305::ChaCha20Poly1305>();
        assert_auto_traits::<crate::aead::chacha20poly1305::XChaCha20Poly1305>();
        assert_auto_traits::<crate::aead::gcm::AesGcm>();
        assert_auto_traits::<crate::aead::gcm_siv::AesGcmSiv>();
        assert_auto_traits::<crate::aead::siv::AesSiv>();
        assert_auto_traits::<crate::aead::ascon::AsconAead128>();
        assert_auto_traits::<crate::hash::sha1::Sha1>();
        assert_auto_traits::<crate::hash::sha256::Sha256>();
        assert_auto_traits::<crate::hash::sha512::Sha512>();
        assert_auto_traits::<crate::hash::sha3::Sha3<32>>();
        assert_auto_traits::<crate::hash::blake2b::Blake2b<64>>();
        assert_auto_traits::<crate::hash::blake2s::Blake2s<32>>();
        assert_auto_traits::<crate::hash::sm3::Sm3>();
        assert_auto_traits::<crate::hash::ripemd160::Ripemd160>();
        assert_auto_traits::<crate::mac::poly1305::Poly1305>();
        assert_auto_traits::<crate::mac::siphash::SipHash>();
        assert_auto_traits::<crate::padding::Pkcs7>();
        assert_auto_traits::<crate::padding::AnsiX923>();
        assert_auto_traits::<crate::padding::Iso10126>();
        assert_auto_traits::<crate::padding::Iso7816>();
        assert_auto_traits::<crate::padding::NoPadding>();
        assert_auto_traits::<crate::padding::ZeroPadding>();

        #[cfg(feature = "getrandom")]
        assert_auto_traits::<crate::rng::OsRng>();

        #[cfg(feature = "alloc")]
        {
            assert_send_sync_unpin::<crate::envelope::EvpHash>();
            assert_send_sync_unpin::<crate::envelope::EvpMac>();
            assert_send_sync_unpin::<crate::envelope::EvpXof>();
            assert_send_sync_unpin::<crate::envelope::EvpXofReader>();
            assert_send_sync_unpin::<crate::envelope::EvpBlockCipher>();
            assert_send_sync_unpin::<crate::envelope::EvpStreamCipher>();
            assert_send_sync_unpin::<crate::envelope::EvpAeadCipher>();
            assert_auto_traits::<crate::envelope::EvpXts>();
            assert_auto_traits::<crate::drbg::HashDrbg>();
            assert_auto_traits::<crate::drbg::HmacDrbg>();
        }

        #[cfg(feature = "asymmetric")]
        {
            assert_auto_traits::<crate::ed25519::Ed25519PrivateKey>();
            assert_auto_traits::<crate::ed25519::Ed25519PublicKey>();
            assert_auto_traits::<crate::ed25519::Ed25519Signature>();
            assert_auto_traits::<crate::x25519::X25519PrivateKey>();
            assert_auto_traits::<crate::x25519::X25519PublicKey>();
            assert_auto_traits::<crate::x448::X448PrivateKey>();
            assert_auto_traits::<crate::x448::X448PublicKey>();
            assert_auto_traits::<crate::ecdsa::EcdsaPrivateKey>();
            assert_auto_traits::<crate::ecdsa::EcdsaPublicKey>();
            assert_auto_traits::<crate::ecdsa::EcdsaSignature>();
            assert_auto_traits::<crate::ecdh::EcdhPrivateKey>();
            assert_auto_traits::<crate::ecdh::EcdhPublicKey>();
            assert_auto_traits::<crate::ecdh::EcdhSharedSecret>();
        }

        #[cfg(all(feature = "asymmetric", feature = "alloc"))]
        {
            assert_auto_traits::<crate::ed448::Ed448PrivateKey>();
            assert_auto_traits::<crate::ed448::Ed448PublicKey>();
            assert_auto_traits::<crate::ed448::Ed448Signature>();
            assert_auto_traits::<crate::rsa::RsaPrivateKey>();
            assert_auto_traits::<crate::rsa::RsaPublicKey>();
        }

        #[cfg(feature = "pqc")]
        {
            assert_auto_traits::<crate::ml_kem::MlKemPrivateKey>();
            assert_auto_traits::<crate::ml_kem::MlKemPublicKey>();
            assert_auto_traits::<crate::ml_dsa::MlDsaPrivateKey>();
            assert_auto_traits::<crate::ml_dsa::MlDsaPublicKey>();
            assert_auto_traits::<crate::slh_dsa::SlhDsaPrivateKey>();
            assert_auto_traits::<crate::slh_dsa::SlhDsaPublicKey>();
        }

        #[cfg(feature = "pki")]
        {
            assert_auto_traits::<crate::x509::Certificate>();
            assert_auto_traits::<crate::x509::Store>();
            assert_auto_traits::<crate::x509::VerifyError>();
            assert_auto_traits::<crate::x509::VerifyOptions>();
            assert_auto_traits::<crate::x509::VerifyResult>();
        }
    }
}
