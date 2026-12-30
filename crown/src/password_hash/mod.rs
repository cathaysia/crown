//! # Password Hashing Functions
//!
//! Specialized password hashing and key-stretching algorithms designed for
//! password storage and verification: [`argon2`], [`scrypt`], [`pbkdf2`], and
//! `bcrypt` *(requires `getrandom`)*.
//!
//! For PKCS #5 v2.1 password-based CBC encryption (`pbes2`), see
//! `crown::hazmat::pbes2`.

#[cfg(feature = "alloc")]
#[cfg_attr(docsrs, doc(cfg(feature = "alloc")))]
pub mod argon2;
#[cfg(all(feature = "alloc", feature = "getrandom"))]
#[cfg_attr(docsrs, doc(cfg(all(feature = "alloc", feature = "getrandom"))))]
pub mod bcrypt;
#[cfg(feature = "alloc")]
#[cfg_attr(docsrs, doc(cfg(feature = "alloc")))]
pub mod pbkdf2;
/// scrypt password-based key derivation function (RFC 7914).
#[cfg(feature = "alloc")]
#[cfg_attr(docsrs, doc(cfg(feature = "alloc")))]
pub mod scrypt;
