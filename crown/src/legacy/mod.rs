//! # Legacy & Cryptographically Broken Algorithms
//!
//! <div class="warning">
//! <strong>Do not use these algorithms for new systems or security-sensitive data.</strong>
//! Everything in this module is cryptographically weak, broken, or obsolete and is
//! provided strictly for legacy file-format and protocol interoperability.
//! </div>
//!
//! This module is gated behind the opt-in `legacy` Cargo feature and isolated under
//! its own dedicated namespace so that Cargo feature unification cannot silently
//! inject broken algorithms into top-level modules.
//!
//! ## Submodules
//!
//! - [`hash`] — Broken/obsolete digests (`md2`, `md4`, `md5`, `md5_sha1`, `mdc2`, `ripemd160`, `whirlpool`)
//! - [`block`] — Legacy/64-bit/weak block ciphers (`des`, `blowfish`, `rc2`, `cast5`, `idea`, `tea`, `xtea`, …)
//! - [`stream`] — Broken/legacy stream ciphers (`rc4`, `rabbit`, `sober128`, `sosemanuk`)
//! - [`modes`] — Legacy unauthenticated modes (`ecb`, `cfb`, `ofb`)
//! - `aead` *(feature `alloc`)* — Legacy TLS CBC-HMAC-SHA stitched constructions (`cbc_hmac`)
//! - `kdf` *(feature `alloc`)* — Obsolete PKCS #5 v1.5 PBKDF1 (`pbkdf1`)
//! - `dsa` *(features `asymmetric`, `alloc`)* — Deprecated FIPS 186 DSA signatures
//! - `envelope` *(feature `alloc`)* — Extension traits exposing legacy `Evp*` constructors

/// Broken and obsolete cryptographic hash functions.
pub mod hash {
    #[doc(inline)]
    pub use crate::hash::hidden::md2;
    #[doc(inline)]
    pub use crate::hash::hidden::md4;
    #[doc(inline)]
    pub use crate::hash::hidden::md5;
    #[doc(inline)]
    pub use crate::hash::hidden::md5_sha1;
    #[doc(inline)]
    pub use crate::hash::hidden::mdc2;
    #[doc(inline)]
    pub use crate::hash::hidden::ripemd160;
    #[doc(inline)]
    pub use crate::hash::hidden::whirlpool;
}

/// Legacy, weak, and 64-bit block ciphers.
pub mod block {
    #[doc(inline)]
    pub use crate::block::anubis;
    #[doc(inline)]
    pub use crate::block::blowfish;
    #[doc(inline)]
    pub use crate::block::cast5;
    #[doc(inline)]
    pub use crate::block::des;
    #[doc(inline)]
    pub use crate::block::idea;
    #[doc(inline)]
    pub use crate::block::kasumi;
    #[doc(inline)]
    pub use crate::block::khazad;
    #[doc(inline)]
    pub use crate::block::kseed;
    #[doc(inline)]
    pub use crate::block::multi2;
    #[doc(inline)]
    pub use crate::block::noekeon;
    #[doc(inline)]
    pub use crate::block::rc2;
    #[doc(inline)]
    pub use crate::block::rc5;
    #[doc(inline)]
    pub use crate::block::rc6;
    #[doc(inline)]
    pub use crate::block::safer;
    #[doc(inline)]
    pub use crate::block::skipjack;
    #[doc(inline)]
    pub use crate::block::tea;
    #[doc(inline)]
    pub use crate::block::xtea;
}

/// Broken and legacy stream ciphers.
pub mod stream {
    #[doc(inline)]
    pub use crate::stream::rabbit;
    #[doc(inline)]
    pub use crate::stream::rc4;
    #[doc(inline)]
    pub use crate::stream::sober128;
    #[doc(inline)]
    pub use crate::stream::sosemanuk;
}

/// Legacy unauthenticated block cipher modes (ECB, CFB, OFB).
pub mod modes {
    #[doc(inline)]
    pub use crate::modes::cfb;
    #[doc(inline)]
    pub use crate::modes::ecb;
    #[doc(inline)]
    pub use crate::modes::ofb;
}

/// Legacy MAC-then-Encrypt TLS CBC-HMAC constructions.
#[cfg(feature = "alloc")]
#[cfg_attr(docsrs, doc(cfg(feature = "alloc")))]
pub mod aead {
    #[doc(inline)]
    pub use crate::aead::hidden::cbc_hmac;
}

/// Obsolete key derivation functions (PBKDF1).
#[cfg(feature = "alloc")]
#[cfg_attr(docsrs, doc(cfg(feature = "alloc")))]
pub mod kdf {
    #[doc(inline)]
    pub use crate::kdf::hidden::pbkdf1;
}

#[cfg(all(feature = "asymmetric", feature = "alloc"))]
#[cfg_attr(docsrs, doc(cfg(all(feature = "asymmetric", feature = "alloc"))))]
#[path = "../dsa/mod.rs"]
pub mod dsa;

#[cfg(feature = "alloc")]
#[cfg_attr(docsrs, doc(cfg(feature = "alloc")))]
pub mod envelope;
