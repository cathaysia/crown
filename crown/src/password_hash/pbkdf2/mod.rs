//! Module pbkdf2 (Password-Based Key Derivation Function) implements the key
//! derivation function PBKDF2 as defined in RFC 2898 / RFC 8018 / PKCS #5 v2.1.
//!
//! A key derivation function is useful when encrypting data based on a password
//! or any other not-fully-random data. It uses a pseudorandom function (HMAC) to
//! derive a secure encryption key based on the password.
//!
//! Pass any [`Hash`] constructor (such as [`crate::hash::Sha256::new`] or
//! [`crate::hash::Sha512::new`]) as the `hash_fn` argument.

#[cfg(test)]
mod tests;

use crate::{
    core::Update,
    error::{CryptoError, CryptoResult},
    hash::{Hash, HashUser},
    mac::hmac::HMAC,
    utils::subtle::constant_time_eq,
};
use alloc::vec;
use alloc::vec::Vec;
use zeroize::{Zeroize, Zeroizing};

/// Fallible PBKDF2-HMAC key derivation (RFC 8018 §5.2).
///
/// Validates `iter > 0` and checks that `key_len` does not exceed the RFC 8018
/// limit of `(2^32 - 1) * hash_len` or fail allocation.
pub fn try_key<const N: usize, H, F>(
    password: &[u8],
    salt: &[u8],
    iter: u32,
    key_len: usize,
    hash_fn: F,
) -> CryptoResult<Vec<u8>>
where
    H: Hash<N>,
    F: Fn() -> H,
{
    if iter == 0 {
        return Err(CryptoError::InvalidParameter(
            crate::error::ParameterError::InvalidCost,
        ));
    }
    if key_len == 0 {
        return Ok(Vec::new());
    }

    let mut prf = HMAC::new(&hash_fn, password);
    let hash_len = prf.size();
    if hash_len == 0 {
        return Err(CryptoError::InvalidHasher);
    }

    let num_blocks = key_len.div_ceil(hash_len);
    if num_blocks > u32::MAX as usize {
        return Err(CryptoError::InvalidLength);
    }
    let total_len = num_blocks
        .checked_mul(hash_len)
        .ok_or(CryptoError::InvalidLength)?;

    let mut dk_vec = Vec::new();
    dk_vec.try_reserve_exact(total_len).map_err(|_| {
        CryptoError::InvalidParameter(crate::error::ParameterError::Other(
            "pbkdf2: memory allocation failed",
        ))
    })?;
    let mut dk = Zeroizing::new(dk_vec);
    let mut u = Zeroizing::new(vec![0u8; hash_len]);

    for block in 1..=num_blocks {
        // For each block T_i = U_1 ^ U_2 ^ ... ^ U_iter
        // U_1 = PRF(password, salt || INT_32_BE(i))
        prf.reset();
        prf.update(salt);
        prf.update(&(block as u32).to_be_bytes());

        let sum = Zeroizing::new(prf.sum());
        dk.extend_from_slice(&*sum);

        let t_start = dk.len() - hash_len;
        let t = &mut dk[t_start..];
        u.copy_from_slice(t);

        // U_c = PRF(password, U_(c-1))
        for _ in 2..=iter {
            prf.reset();
            prf.update(&u);
            let sum = Zeroizing::new(prf.sum());
            u.copy_from_slice(&*sum);

            for (t_byte, u_byte) in t.iter_mut().zip(u.iter()) {
                *t_byte ^= u_byte;
            }
        }
    }

    // Zeroize any trailing digest bytes beyond the requested key length before
    // truncating so unused derived material does not linger in spare capacity.
    dk[key_len..].zeroize();
    dk.truncate(key_len);
    Ok(core::mem::take(&mut *dk))
}

/// Derives a key of `key_len` bytes from `password`, `salt`, and iteration count `iter`
/// using PBKDF2-HMAC with the supplied hash function.
///
/// For example, to derive a 32-byte key using PBKDF2-HMAC-SHA256:
///
/// ```rust
/// use crown::hash::Sha256;
/// use crown::password::pbkdf2;
///
/// let salt = b"random-16-byte-s";
/// let dk = pbkdf2::key(b"some password", salt, 4096, 32, Sha256::new);
/// assert_eq!(dk.len(), 32);
/// ```
///
/// # Panics
///
/// Panics if `iter == 0` or if `key_len` exceeds the RFC 8018 limit of
/// `(2^32 - 1) * N` bytes. Prefer [`try_key`] for untrusted parameters.
pub fn key<const N: usize, H, F>(
    password: &[u8],
    salt: &[u8],
    iter: u32,
    key_len: usize,
    hash_fn: F,
) -> Vec<u8>
where
    H: Hash<N>,
    F: Fn() -> H,
{
    try_key(password, salt, iter, key_len, hash_fn).expect("invalid PBKDF2 parameters")
}

/// Verifies `password` against an `expected` PBKDF2-HMAC derived key in constant time.
pub fn verify<const N: usize, H, F>(
    password: &[u8],
    salt: &[u8],
    iter: u32,
    hash_fn: F,
    expected: &[u8],
) -> CryptoResult<()>
where
    H: Hash<N>,
    F: Fn() -> H,
{
    if expected.is_empty() {
        return Err(CryptoError::InvalidLength);
    }
    let derived = Zeroizing::new(try_key(password, salt, iter, expected.len(), hash_fn)?);
    if constant_time_eq(&derived, expected) {
        Ok(())
    } else {
        Err(CryptoError::MismatchedHashAndPassword)
    }
}
