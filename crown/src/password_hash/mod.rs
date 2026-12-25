#![forbid(unsafe_code)]
//! # Password Hashing Functions
//!
//! This module provides specialized hash functions designed for password storage
//! and verification. These functions are intentionally slow and memory-hard to
//! resist brute-force attacks.

#[cfg(feature = "alloc")]
pub mod argon2;
#[cfg(all(feature = "alloc", feature = "getrandom"))]
pub mod bcrypt;
#[cfg(feature = "alloc")]
pub mod pbes2;
#[cfg(feature = "alloc")]
pub mod pbkdf2;
#[cfg(feature = "alloc")]
pub mod scrypt;
