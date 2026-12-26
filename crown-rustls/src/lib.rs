#![forbid(unsafe_code)]
#![cfg_attr(not(feature = "std"), no_std)]
//! `rustls` 0.23 [`CryptoProvider`] and `crown::x509`-backed certificate verifiers.
//!
//! # Features
//!
//! - **TLS 1.3** cipher suites: `TLS13_AES_256_GCM_SHA384`, `TLS13_AES_128_GCM_SHA256`,
//!   `TLS13_CHACHA20_POLY1305_SHA256` (with QUIC packet & header protection support).
//! - **TLS 1.2** cipher suites *(feature `tls12`)*: ECDHE-ECDSA and ECDHE-RSA with
//!   AES-256-GCM, AES-128-GCM, and ChaCha20-Poly1305.
//! - **Post-quantum hybrid & classical key exchange**: `X25519MLKEM768` (preferred default),
//!   `SECP256R1MLKEM768`, `SECP384R1MLKEM1024`, `X25519`, `SECP256R1`, `SECP384R1`,
//!   `MLKEM768`, and `MLKEM1024`.
//! - **Signing & verification**: Ed25519, ECDSA (P-256/P-384/P-521), RSA (PSS & PKCS#1 v1.5,
//!   2048–8192 bits), and ML-DSA (44/65/87) from PKCS#8, SEC1, and PKCS#1 DER keys.
//! - **HPKE (RFC 9180 / ECH)**: [`hpke`] module implementing `rustls::crypto::hpke::Hpke`
//!   over DHKEM(P-256/P-384/P-521/X25519) with AES-128-GCM, AES-256-GCM, and ChaCha20-Poly1305.
//! - **Session resumption tickets** *(feature `std`)*: [`Ticketer`] backed by `crown` AEAD
//!   and `rustls::ticketer::TicketRotator`.
//! - **X.509 certificate verifiers**: [`CrownServerCertVerifier`] (including OCSP stapling
//!   verification) and [`CrownClientCertVerifier`] backed by [`crown::x509::verify`].

extern crate alloc;

use alloc::sync::Arc;

use crown::rng::fill_os_random;
use rustls::crypto::{
    CryptoProvider, GetRandomFailed, KeyProvider, SecureRandom, SupportedKxGroup,
};
use rustls::sign::SigningKey;
use rustls::{Error, SupportedCipherSuite};
use rustls_pki_types::PrivateKeyDer;
use zeroize::Zeroizing;

mod hash;
mod hmac;
pub mod hpke;
mod kx;
mod pq;
mod quic;
pub mod sign;
#[cfg(feature = "std")]
mod ticketer;
#[cfg(feature = "tls12")]
mod tls12;
mod tls13;
pub mod verifier;
mod verify_alg;

#[cfg(feature = "std")]
pub use ticketer::Ticketer;
pub use verifier::{CrownClientCertVerifier, CrownServerCertVerifier};
pub use verify_alg::SUPPORTED_SIG_ALGS;

/// Return the default `crown`-backed [`CryptoProvider`].
///
/// Post-quantum hybrid [`kx_group::X25519MLKEM768`] is configured as the first
/// key exchange group, followed by classical and additional hybrid groups.
pub fn default_provider() -> CryptoProvider {
    CryptoProvider {
        cipher_suites: DEFAULT_CIPHER_SUITES.to_vec(),
        kx_groups: DEFAULT_KX_GROUPS.to_vec(),
        signature_verification_algorithms: SUPPORTED_SIG_ALGS,
        secure_random: &Crown,
        key_provider: &Crown,
    }
}

/// Alias for [`default_provider`].
pub fn provider() -> CryptoProvider {
    default_provider()
}

/// Default cipher suites enabled by [`default_provider`].
pub static DEFAULT_CIPHER_SUITES: &[SupportedCipherSuite] = ALL_CIPHER_SUITES;

/// All cipher suites supported by `crown-rustls`.
pub static ALL_CIPHER_SUITES: &[SupportedCipherSuite] = &[
    // TLS 1.3 suites
    tls13::TLS13_AES_256_GCM_SHA384,
    tls13::TLS13_AES_128_GCM_SHA256,
    tls13::TLS13_CHACHA20_POLY1305_SHA256,
    // TLS 1.2 suites
    #[cfg(feature = "tls12")]
    tls12::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
    #[cfg(feature = "tls12")]
    tls12::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
    #[cfg(feature = "tls12")]
    tls12::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
    #[cfg(feature = "tls12")]
    tls12::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
    #[cfg(feature = "tls12")]
    tls12::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
    #[cfg(feature = "tls12")]
    tls12::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
];

/// All cipher suites supported by `crown-rustls`.
pub mod cipher_suite {
    #[cfg(feature = "tls12")]
    pub use crate::tls12::{
        TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
        TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256, TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384, TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
    };
    pub use crate::tls13::{
        TLS13_AES_128_GCM_SHA256, TLS13_AES_256_GCM_SHA384, TLS13_CHACHA20_POLY1305_SHA256,
    };
}

/// All key exchange groups supported by `crown-rustls`.
pub mod kx_group {
    pub use crate::kx::{SECP256R1, SECP384R1, X25519};
    pub use crate::pq::{
        MLKEM1024, MLKEM768, SECP256R1MLKEM768, SECP384R1MLKEM1024, X25519MLKEM768,
    };
}

/// Default key exchange groups enabled by [`default_provider`], in preference order.
///
/// [`kx_group::X25519MLKEM768`] is placed first for post-quantum hybrid key exchange,
/// and [`kx_group::X25519`] is placed before [`kx_group::SECP384R1MLKEM1024`] so
/// rustls's default `PostQuantumAndClassical` selector picks `X25519` as the classical
/// share and reuses the hybrid X25519 component without an extra round trip (in rustls
/// 0.23.49, `NamedGroup::secp384r1MLKEM1024.post_quantum_secure()` returns `false`,
/// while server-side `NamedGroup::rank()` still prefers it over classical groups).
pub static DEFAULT_KX_GROUPS: &[&dyn SupportedKxGroup] = &[
    kx_group::X25519MLKEM768,
    kx_group::SECP256R1MLKEM768,
    kx_group::X25519,
    kx_group::SECP256R1,
    kx_group::SECP384R1,
    kx_group::SECP384R1MLKEM1024,
];

/// All key exchange groups supported by `crown-rustls`, including standalone ML-KEM groups.
pub static ALL_KX_GROUPS: &[&dyn SupportedKxGroup] = &[
    kx_group::X25519MLKEM768,
    kx_group::SECP256R1MLKEM768,
    kx_group::SECP384R1MLKEM1024,
    kx_group::X25519,
    kx_group::SECP256R1,
    kx_group::SECP384R1,
    kx_group::MLKEM768,
    kx_group::MLKEM1024,
];

#[derive(Debug)]
struct Crown;

/// RNG adapter that records OS RNG failures instead of panicking inside
/// `crown::rng::Rng::fill_bytes`.
pub(crate) struct CheckedOsRng {
    failed: bool,
}

impl CheckedOsRng {
    pub(crate) const fn new() -> Self {
        Self { failed: false }
    }

    pub(crate) fn check(&self) -> Result<(), Error> {
        if self.failed {
            Err(GetRandomFailed.into())
        } else {
            Ok(())
        }
    }
}

impl crown::rng::Rng for CheckedOsRng {
    fn fill_bytes(&mut self, out: &mut [u8]) {
        if self.failed || fill_os_random(out).is_err() {
            self.failed = true;
            out.fill(0);
        }
    }
}

impl SecureRandom for Crown {
    fn fill(&self, buf: &mut [u8]) -> Result<(), GetRandomFailed> {
        fill_os_random(buf).map_err(|_| GetRandomFailed)
    }
}

impl KeyProvider for Crown {
    fn load_private_key(
        &self,
        key_der: PrivateKeyDer<'static>,
    ) -> Result<Arc<dyn SigningKey>, Error> {
        sign::any_supported_type(&Zeroizing::new(key_der))
    }
}
