#![allow(clippy::needless_range_loop)]
#![deny(unsafe_op_in_unsafe_fn)]
#![warn(missing_debug_implementations, missing_docs, rust_2018_idioms)]
#![warn(rustdoc::broken_intra_doc_links)]
#![cfg_attr(docsrs, feature(doc_cfg))]
//! # crown Cryptographic Library
//!
//! A comprehensive, pure-Rust and hardware-accelerated cryptographic library
//! structured in three clear security tiers (modeled after Go's `crypto/*` and
//! Python `cryptography`'s `hazmat` separation):
//!
//! 1. **Top-level (`crown::*`)** — Modern, safe-by-default algorithms and
//!    protocols recommended for general-purpose applications.
//! 2. **[`hazmat`]** — Low-level, unauthenticated, one-time, or protocol-specific
//!    building blocks that are easy to misuse.
//! 3. **`legacy`** *(opt-in feature `legacy`)* — Cryptographically weak, broken,
//!    or obsolete algorithms isolated in their own namespace strictly for legacy
//!    format interoperability.
//!
//! ## 🚀 Quick Start
//!
//! Use the zero-cost, typed algorithm modules directly for compile-time safety
//! and zero heap overhead:
//!
//! ```rust
//! use crown::aead::{Aead, AesGcm};
//! use crown::core::Update;
//! use crown::hash::{Hash, Sha256};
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
//! type-erased dispatch wrappers (`EvpHash`, `EvpXof`, `EvpMac`, `EvpAeadCipher`).
//!
//! Default features are `std` and `asm` (the fast symmetric, hash, AEAD, MAC,
//! KDF, and RNG core). Enable `full` for passwords, marshaling, classical
//! asymmetric cryptography, post-quantum algorithms, and PKI together.
//!
//! ## 📚 Library Structure
//!
//! ### Core Foundations & Recommended Symmetric Modules (always available)
//!
//! - **[`aead`]** — Modern authenticated encryption (`AesGcm`, `ChaCha20Poly1305`, `XChaCha20Poly1305`, `AesGcmSiv`, `AesSiv`, `AsconAead128`)
//! - **[`hash`]** — Modern collision-resistant hashes (`Sha256`, `Sha512`, `Sha3`, `Shake`, `Blake2b`, `Blake2s`, `Sm3`)
//! - **[`mac`]** — Multi-use keyed MACs (`HMAC`, `Kmac128`, `Kmac256`, `Cmac`)
//! - **[`kdf`]** — General-purpose key derivation (`Hkdf`)
//! - **[`otp`]** — One-time passwords (`HOTP` / `TOTP`)
//! - **[`rng`]** — CSPRNG traits, OS randomness (`OsRng`), and NIST SP 800-90A DRBGs (`rng::drbg`)
//! - **[`core`]** & **[`error`]** — Streaming traits (`Update`, `ExtendableOutput`, `XofReader`), `SharedSecret`, `Zeroizing`, and `CryptoError`
//!
//! ### Recommended Feature-Gated Modules
//!
//! - **`envelope`** *(feature `alloc`)* — Type-erased runtime dispatch for modern algorithms (`EvpHash`, `EvpXof`, `EvpMac`, `EvpAeadCipher`)
//! - **`password`** *(feature `password`)* — Password hashing (`argon2`, `scrypt`, `pbkdf2`, `bcrypt`)
//! - **Asymmetric cryptography** *(feature `asymmetric`)* — `ed25519`, `x25519`, `ed448`, `ecdsa`, `ecdh`, `sm2`, `x448` (zero-`alloc`), plus `rsa`, `hpke` (with `alloc`)
//! - **Post-quantum cryptography** *(feature `pqc`)* — `ml_kem`, `ml_dsa`, `slh_dsa`
//! - **PKI & Certificates** *(feature `pki`; does not enable `pqc`)* — `x509` at the crate root, plus `pki` (`asn1`, `pkcs7`, `pkcs12`, `cms`, `ocsp`, `cmp`, `crmf`, `ts`). ML-DSA and SLH-DSA certificates also need `pqc`
//!
//! ### Hazardous & Legacy Tiers
//!
//! - **[`hazmat`]** — Raw block/stream ciphers, unauthenticated modes (`cbc`, `ctr`, `xts`, `kw`, `cts`, `ff1`), padding, one-time MACs (`poly1305`, `gmac`, `siphash`), specialized AEADs (`ccm`, `eax`, `ocb3`), `sha1`, protocol-specific KDFs, `pbes2`, `dh`, and unauthenticated `Evp*` wrappers
//! - **`legacy`** *(feature `legacy`)* — Broken/obsolete algorithms (`md2`/`md4`/`md5`/`ripemd160`/`whirlpool`, `des`/`3des`/`blowfish`/`rc2`/…, `rc4`, `ecb`/`cfb`/`ofb`, `cbc_hmac`, `pbkdf1`, `dsa`)
//!
//! ## 🔒 Security Recommendations
//!
//! - **Encryption**: Always use `crown::aead` (`AesGcm`, `ChaCha20Poly1305`, `XChaCha20Poly1305`, or `AesGcmSiv`)
//! - **Hashing**: Use `crown::hash` (`Sha256`, `Sha512`, `Sha3_256`, `Blake2b`, `Blake2s`, or `Sm3`)
//! - **Password Hashing**: Use `crown::password` (`argon2`, `scrypt`, or `bcrypt`)
//! <div class="warning">
//! Avoid importing from <code>crown::hazmat</code> unless implementing a specific protocol primitive,
//! and never use <code>crown::legacy</code> for new systems or security-sensitive data.
//! </div>
//!
//! ## Design Goals
//!
//! - **Pit of Success**: Safe, recommended algorithms sit at the shortest top-level paths
//! - **Performance**: Optimized implementations with platform-specific acceleration
//! - **Security**: Constant-time operations, zeroization on drop, and explicit hazard boundaries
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

// ---------------------------------------------------------------------------
// Top-level recommended modules
// ---------------------------------------------------------------------------

pub mod aead;
pub mod core;
#[cfg(feature = "asymmetric")]
#[cfg_attr(docsrs, doc(cfg(feature = "asymmetric")))]
pub mod ecdh;
#[cfg(feature = "asymmetric")]
#[cfg_attr(docsrs, doc(cfg(feature = "asymmetric")))]
pub mod ecdsa;
#[cfg(feature = "asymmetric")]
#[cfg_attr(docsrs, doc(cfg(feature = "asymmetric")))]
pub mod ed25519;
#[cfg(feature = "asymmetric")]
#[cfg_attr(docsrs, doc(cfg(feature = "asymmetric")))]
pub mod ed448;
#[cfg(feature = "alloc")]
#[cfg_attr(docsrs, doc(cfg(feature = "alloc")))]
pub mod envelope;
/// Unified zero-allocation error type ([`CryptoError`](error::CryptoError)) and [`CryptoResult`](error::CryptoResult) alias.
pub mod error;
pub mod hash;
#[cfg(all(feature = "asymmetric", feature = "alloc"))]
#[cfg_attr(docsrs, doc(cfg(all(feature = "asymmetric", feature = "alloc"))))]
pub mod hpke;
pub mod kdf;
pub mod mac;
#[cfg(feature = "pqc")]
#[cfg_attr(docsrs, doc(cfg(feature = "pqc")))]
pub mod ml_dsa;
#[cfg(feature = "pqc")]
#[cfg_attr(docsrs, doc(cfg(feature = "pqc")))]
pub mod ml_kem;
pub mod otp;
#[cfg(feature = "password")]
#[cfg_attr(docsrs, doc(cfg(feature = "password")))]
#[path = "password_hash/mod.rs"]
pub mod password;
#[cfg(feature = "pki")]
#[cfg_attr(docsrs, doc(cfg(feature = "pki")))]
pub mod pki;
pub mod rng;
#[cfg(all(feature = "asymmetric", feature = "alloc"))]
#[cfg_attr(docsrs, doc(cfg(all(feature = "asymmetric", feature = "alloc"))))]
pub mod rsa;
#[cfg(feature = "pqc")]
#[cfg_attr(docsrs, doc(cfg(feature = "pqc")))]
pub mod slh_dsa;
#[cfg(feature = "asymmetric")]
#[cfg_attr(docsrs, doc(cfg(feature = "asymmetric")))]
pub mod sm2;
#[cfg(feature = "asymmetric")]
#[cfg_attr(docsrs, doc(cfg(feature = "asymmetric")))]
pub mod x25519;
#[cfg(feature = "asymmetric")]
#[cfg_attr(docsrs, doc(cfg(feature = "asymmetric")))]
pub mod x448;
#[cfg(feature = "pki")]
#[cfg_attr(docsrs, doc(cfg(feature = "pki")))]
pub mod x509;

// ---------------------------------------------------------------------------
// Explicit security-boundary tiers
// ---------------------------------------------------------------------------

pub mod hazmat;
#[cfg(feature = "legacy")]
#[cfg_attr(docsrs, doc(cfg(feature = "legacy")))]
pub mod legacy;

// ---------------------------------------------------------------------------
// Crate-internal backing modules and path aliases
// ---------------------------------------------------------------------------

pub(crate) mod block;
pub(crate) mod modes;
pub(crate) mod padding;
pub(crate) mod stream;

#[cfg(all(feature = "asymmetric", feature = "alloc"))]
#[allow(unused_imports)]
pub(crate) use hazmat::dh;
#[cfg(all(feature = "asymmetric", feature = "alloc", feature = "legacy"))]
#[allow(unused_imports)]
pub(crate) use legacy::dsa;
#[cfg(feature = "password")]
#[allow(unused_imports)]
pub(crate) use password as password_hash;
#[cfg(feature = "pki")]
#[allow(unused_imports)]
pub(crate) use pki::{asn1, cmp, cms, crmf, ocsp, pkcs12, pkcs7, ts};
#[cfg(feature = "alloc")]
#[allow(unused_imports)]
pub(crate) use rng::drbg;

#[cfg(all(feature = "asymmetric", not(feature = "unstable")))]
pub(crate) mod internal;
#[cfg(all(feature = "asymmetric", feature = "unstable"))]
#[doc(hidden)]
pub mod internal;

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
        assert_auto_traits::<crate::error::ErrorKind>();
        assert_auto_traits::<crate::error::KeyError>();
        assert_auto_traits::<crate::error::SignatureError>();
        assert_auto_traits::<crate::error::ParameterError>();
        assert_auto_traits::<crate::error::Asn1Error>();
        assert_auto_traits::<crate::error::PkiError>();
        assert_auto_traits::<crate::core::SharedSecret<32>>();
        assert_auto_traits::<crate::core::Zeroizing<[u8; 32]>>();
        assert_auto_traits::<crate::hazmat::block::aes::Aes>();
        assert_auto_traits::<crate::hazmat::block::aria::Aria>();
        assert_auto_traits::<crate::hazmat::block::camellia::Camellia>();
        assert_auto_traits::<crate::hazmat::block::serpent::Serpent>();
        assert_auto_traits::<crate::hazmat::block::sm4::Sm4>();
        assert_auto_traits::<crate::hazmat::block::twofish::Twofish>();
        assert_auto_traits::<crate::hazmat::stream::chacha20::Chacha20>();
        assert_auto_traits::<crate::hazmat::stream::salsa20::Salsa20>();
        assert_auto_traits::<crate::aead::ChaCha20Poly1305>();
        assert_auto_traits::<crate::aead::XChaCha20Poly1305>();
        assert_auto_traits::<crate::aead::AesGcm>();
        assert_auto_traits::<crate::aead::AesGcmSiv>();
        assert_auto_traits::<crate::aead::AesSiv>();
        assert_auto_traits::<crate::aead::AsconAead128>();
        assert_auto_traits::<crate::hazmat::hash::Sha1>();
        assert_auto_traits::<crate::hash::Sha256>();
        assert_auto_traits::<crate::hash::Sha512>();
        assert_auto_traits::<crate::hash::Sha3<32>>();
        assert_auto_traits::<crate::hash::Blake2b<64>>();
        assert_auto_traits::<crate::hash::Blake2s<32>>();
        assert_auto_traits::<crate::hash::Sm3>();
        #[cfg(any(feature = "legacy", feature = "alloc", feature = "asymmetric"))]
        assert_auto_traits::<crate::hash::ripemd160::Ripemd160>();
        assert_auto_traits::<crate::hazmat::mac::Poly1305>();
        assert_auto_traits::<crate::hazmat::mac::SipHash>();
        assert_auto_traits::<crate::hazmat::padding::Pkcs7>();
        assert_auto_traits::<crate::hazmat::padding::AnsiX923>();
        assert_auto_traits::<crate::hazmat::padding::Iso10126>();
        assert_auto_traits::<crate::hazmat::padding::Iso7816>();
        assert_auto_traits::<crate::hazmat::padding::NoPadding>();
        assert_auto_traits::<crate::hazmat::padding::ZeroPadding>();

        #[cfg(feature = "getrandom")]
        assert_auto_traits::<crate::rng::OsRng>();

        #[cfg(feature = "alloc")]
        {
            assert_send_sync_unpin::<crate::envelope::EvpHash>();
            assert_send_sync_unpin::<crate::envelope::EvpMac>();
            assert_send_sync_unpin::<crate::envelope::EvpXof>();
            assert_send_sync_unpin::<crate::envelope::EvpXofReader>();
            assert_send_sync_unpin::<crate::envelope::EvpAeadCipher>();
            assert_send_sync_unpin::<crate::hazmat::envelope::EvpBlockCipher>();
            assert_send_sync_unpin::<crate::hazmat::envelope::EvpStreamCipher>();
            assert_auto_traits::<crate::hazmat::envelope::EvpXts>();
            assert_auto_traits::<crate::rng::HashDrbg>();
            assert_auto_traits::<crate::rng::HmacDrbg>();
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

        #[cfg(feature = "asymmetric")]
        {
            assert_auto_traits::<crate::ed448::Ed448PrivateKey>();
            assert_auto_traits::<crate::ed448::Ed448PublicKey>();
            assert_auto_traits::<crate::ed448::Ed448Signature>();
            assert_auto_traits::<crate::x25519::X25519EphemeralSecret>();
            assert_auto_traits::<crate::x448::X448EphemeralSecret>();
            assert_auto_traits::<crate::ecdh::EcdhEphemeralSecret>();
        }

        #[cfg(all(feature = "asymmetric", feature = "alloc"))]
        {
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
