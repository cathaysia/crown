//! # Key Derivation Functions (KDF)
//!
//! General-purpose key derivation via RFC 5869 [`hkdf`] ([`Hkdf`], [`HkdfStream`]).
//!
//! Protocol-specific KDFs (`tls1_prf`, `sshkdf`, `ikev2kdf`, `krb5kdf`,
//! `pkcs12kdf`, `srtpkdf`, `sskdf`, `kbkdf`, `x942kdf`) live under
//! `crown::hazmat::kdf` *(feature `alloc`)*, and obsolete `pbkdf1` lives under
//! `crown::legacy::kdf` *(features `alloc`, `legacy`)*.

pub mod hkdf;
pub use hkdf::{Hkdf, HkdfStream};

#[cfg(feature = "alloc")]
#[path = "."]
pub(crate) mod hidden {
    pub mod ikev2kdf;
    pub mod kbkdf;
    pub mod krb5kdf;
    #[cfg(feature = "legacy")]
    pub mod pbkdf1;
    pub mod pkcs12kdf;
    pub mod srtpkdf;
    pub mod sshkdf;
    pub mod sskdf;
    pub mod tls1_prf;
    pub mod x942kdf;
}

#[cfg(all(feature = "alloc", feature = "legacy"))]
#[allow(unused_imports)]
pub(crate) use hidden::pbkdf1;
#[cfg(feature = "alloc")]
#[allow(unused_imports)]
pub(crate) use hidden::{
    ikev2kdf, kbkdf, krb5kdf, pkcs12kdf, srtpkdf, sshkdf, sskdf, tls1_prf, x942kdf,
};

#[cfg(feature = "alloc")]
#[allow(unused_imports)]
pub(crate) use crate::envelope::{HashFactory, HmacFactory};
