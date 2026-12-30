//! # Hazardous Materials — Low-Level & Misuse-Prone Primitives
//!
//! <div class="warning">
//! <strong>Use with extreme care.</strong> The primitives in this module are not
//! cryptographically broken by themselves, but they lack built-in authentication,
//! impose strict single-use key/nonce invariants, or are tailored to specific wire
//! protocols. Misuse commonly leads to catastrophic confidentiality or integrity
//! failure (padding oracles, malleable ciphertexts, key-stream reuse, forgery).
//! </div>
//!
//! For general-purpose application cryptography, prefer the top-level modules:
//! - [`crate::aead`] (`AesGcm`, `ChaCha20Poly1305`, `XChaCha20Poly1305`, `AesGcmSiv`)
//! - [`crate::hash`] (`Sha256`, `Sha512`, `Sha3`, `Blake2b`, `Blake2s`, `Sm3`)
//! - [`crate::mac`] (`HMAC`, `Kmac128`, `Kmac256`, `Cmac`)
//! - [`crate::kdf`] (`Hkdf`)
//!
//! ## Submodules
//!
//! - [`block`] — Raw fixed-block ciphers (`aes`, `sm4`, `aria`, `camellia`, `serpent`, `twofish`)
//! - [`stream`] — Unauthenticated stream ciphers (`chacha20`, `salsa20`)
//! - [`modes`] — Unauthenticated or specialized block modes (`cbc`, `ctr`, `xts`, `kw`, `cts`, `ff1`)
//! - [`padding`] — Block padding schemes (`Pkcs7`, `Iso7816`, etc.)
//! - [`mac`] — One-time or non-general-purpose MACs (`poly1305`, `gmac`, `siphash`)
//! - [`aead`] — Specialized / parameter-sensitive AEAD modes (`ccm`, `eax`, `ocb3`)
//! - [`hash`] — Weak-collision interoperability hashes (`sha1`)
//! - `kdf` *(feature `alloc`)* — Protocol-specific KDFs (`tls1_prf`, `sshkdf`, `ikev2kdf`, etc.)
//! - `pbes2` *(feature `password`)* — Unauthenticated PKCS #5 v2.1 CBC password encryption
//! - `dh` *(features `asymmetric`, `alloc`)* — Classic finite-field Diffie-Hellman (FFDHE)
//! - `envelope` *(feature `alloc`)* — Unauthenticated EVP wrappers and hazmat extension traits

/// Specialized / parameter-sensitive AEAD modes (CCM, EAX, OCB3).
///
/// For general-purpose authenticated encryption, prefer [`crate::aead`].
pub mod aead {
    #[doc(inline)]
    pub use crate::aead::hidden::ccm;
    #[doc(inline)]
    pub use crate::aead::hidden::eax;
    #[doc(inline)]
    pub use crate::aead::hidden::ocb3;
}

/// Raw low-level block cipher implementations and traits.
///
/// Block ciphers encrypt single fixed-size blocks with **no authentication**.
/// Use [`crate::aead`] unless you are implementing a standard protocol primitive
/// (such as QUIC header protection or a custom mode).
pub mod block {
    #[doc(inline)]
    pub use crate::block::aes;
    #[doc(inline)]
    pub use crate::block::aria;
    #[doc(inline)]
    pub use crate::block::camellia;
    #[doc(inline)]
    pub use crate::block::serpent;
    #[doc(inline)]
    pub use crate::block::sm4;
    #[doc(inline)]
    pub use crate::block::twofish;
    pub use crate::block::{BlockCipher, BlockCipherMarker, MAX_BLOCK_SIZE};
}

/// Unauthenticated stream cipher implementations and traits.
///
/// Stream ciphers provide confidentiality only and are malleable without a MAC.
/// Reusing a `(key, nonce)` pair leaks the XOR of plaintexts. Prefer [`crate::aead`].
pub mod stream {
    #[doc(inline)]
    pub use crate::stream::chacha20;
    #[doc(inline)]
    pub use crate::stream::salsa20;
    pub use crate::stream::StreamCipher;
}

/// Unauthenticated and specialized block cipher modes of operation.
///
/// Modes like CBC and CTR provide **no integrity protection** and are vulnerable
/// to tampering and padding-oracle attacks unless properly combined with a MAC.
/// Prefer [`crate::aead`] for general data encryption.
pub mod modes {
    #[doc(inline)]
    pub use crate::modes::cbc;
    #[doc(inline)]
    pub use crate::modes::ctr;
    #[cfg(feature = "alloc")]
    #[cfg_attr(docsrs, doc(cfg(feature = "alloc")))]
    #[doc(inline)]
    pub use crate::modes::cts;
    #[cfg(feature = "alloc")]
    #[cfg_attr(docsrs, doc(cfg(feature = "alloc")))]
    #[doc(inline)]
    pub use crate::modes::ff1;
    #[cfg(feature = "alloc")]
    #[cfg_attr(docsrs, doc(cfg(feature = "alloc")))]
    #[doc(inline)]
    pub use crate::modes::kw;
    #[doc(inline)]
    pub use crate::modes::xts;
    pub use crate::modes::{BlockDecryptor, BlockEncryptor, BlockMode, BlockModeUser};
}

/// Block padding schemes for unauthenticated block cipher modes.
///
/// Improper padding validation during decryption enables padding-oracle attacks.
/// Prefer [`crate::aead`] over padded block modes.
pub mod padding {
    pub use crate::padding::{
        AnsiX923, BlockPadding, Iso10126, Iso7816, NoPadding, Padding, Pkcs7, ToPaddingCrypt,
        ZeroPadding,
    };
}

/// Weak-collision hash functions retained for protocol interoperability.
///
/// <div class="warning">
/// SHA-1 is broken against chosen-prefix collision attacks. Do not use it for
/// digital signatures, content addressing, or new protocols; prefer [`crate::hash`].
/// </div>
pub mod hash {
    #[doc(inline)]
    pub use crate::hash::hidden::sha1;
    pub use crate::hash::hidden::sha1::Sha1;
}

pub mod mac {
    //! One-time and non-general-purpose message authentication codes.
    //!
    //! - [`poly1305`] and [`gmac`] are **one-time / nonce-unique** authenticators:
    //!   reusing a key or nonce completely compromises authentication security.
    //! - [`siphash`] is a fast hash-table / DoS-resistance PRF, not a general
    //!   cryptographic MAC.
    //!
    //! For general-purpose authentication, prefer [`crate::mac`].

    #[doc(inline)]
    pub use crate::mac::hidden::gmac;
    pub use crate::mac::hidden::gmac::Gmac;
    #[doc(inline)]
    pub use crate::mac::hidden::poly1305;
    pub use crate::mac::hidden::poly1305::Poly1305;
    #[doc(inline)]
    pub use crate::mac::hidden::siphash;
    pub use crate::mac::hidden::siphash::SipHash;
}

/// Protocol-specific key derivation functions.
///
/// These KDFs are tailored to specific protocols (TLS 1.2, SSH, IKEv2, Kerberos,
/// PKCS #12, SRTP, NIST SP 800-56C / 800-108, ANSI X9.42) and should not be used
/// as general-purpose KDFs. For new designs, prefer [`crate::kdf::hkdf`].
#[cfg(feature = "alloc")]
#[cfg_attr(docsrs, doc(cfg(feature = "alloc")))]
pub mod kdf {
    pub use crate::envelope::{HashFactory, HmacFactory};
    #[doc(inline)]
    pub use crate::kdf::hidden::ikev2kdf;
    #[doc(inline)]
    pub use crate::kdf::hidden::kbkdf;
    #[doc(inline)]
    pub use crate::kdf::hidden::krb5kdf;
    #[doc(inline)]
    pub use crate::kdf::hidden::pkcs12kdf;
    #[doc(inline)]
    pub use crate::kdf::hidden::srtpkdf;
    #[doc(inline)]
    pub use crate::kdf::hidden::sshkdf;
    #[doc(inline)]
    pub use crate::kdf::hidden::sskdf;
    #[doc(inline)]
    pub use crate::kdf::hidden::tls1_prf;
    #[doc(inline)]
    pub use crate::kdf::hidden::x942kdf;
}

#[cfg(all(feature = "password", feature = "alloc"))]
#[cfg_attr(docsrs, doc(cfg(all(feature = "password", feature = "alloc"))))]
#[path = "../password_hash/pbes2.rs"]
pub mod pbes2;

#[cfg(all(feature = "asymmetric", feature = "alloc"))]
#[cfg_attr(docsrs, doc(cfg(all(feature = "asymmetric", feature = "alloc"))))]
#[path = "../dh/mod.rs"]
pub mod dh;

#[cfg(feature = "alloc")]
#[cfg_attr(docsrs, doc(cfg(feature = "alloc")))]
pub mod envelope;
