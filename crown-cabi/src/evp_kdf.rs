//! C ABI for HKDF (RFC 5869) and password hashing.
//!
//! HKDF parameter order matches RFC 5869, not the internal Rust argument order:
//! `extract` is `PRK = HMAC-Hash(salt, IKM)`. An empty salt is the RFC's
//! HashLen zero string (pass `NULL, 0`). `hash_id` is `0` SHA-256, `1` SHA-384,
//! `2` SHA-512.
//!
//! Password KDFs bound untrusted cost parameters so a C caller cannot pin the
//! process: PBKDF2 iterations must be `1..=2_000_000`, Argon2id uses
//! `time` `1..=16`, `memory_kib` `8..=65536`, `threads` `1..=8`, and scrypt
//! uses `log_n` `1..=20` (`N = 2^log_n`), `r` `1..=32`, `p` `1..=16`.
//! bcrypt `cost` must be `4..=31` (values below 4 are rejected rather than
//! silently raised to the Rust default of 10). Output lengths above 1024 bytes
//! are rejected.
//!
//! Derived key bytes are held in [`zeroize::Zeroizing`] until copied out.

use zeroize::Zeroizing;

use crate::ffi_error::{
    fail, set_last_crypto_error, CROWN_ERR_INVALID_ARGUMENT, CROWN_ERR_INVALID_LENGTH,
    CROWN_ERR_PASSWORD, CROWN_ERR_UNSUPPORTED,
};
use crate::{ffi_catch, optional_slice, slice_from_raw_parts_mut, write_buffer};
use crown::error::CryptoError;
use crown::hash::Hash;
use crown::kdf::hkdf;
use crown::password::{argon2, bcrypt, pbkdf2, scrypt};

const PBKDF2_MAX_ITERATIONS: u32 = 2_000_000;
const MAX_DERIVED_LEN: usize = 1024;
const ARGON2_MAX_TIME: u32 = 16;
const ARGON2_MIN_MEMORY_KIB: u32 = 8;
const ARGON2_MAX_MEMORY_KIB: u32 = 65_536;
const ARGON2_MAX_THREADS: u8 = 8;
const SCRYPT_MAX_LOG_N: u8 = 20;
const SCRYPT_MAX_R: u32 = 32;
const SCRYPT_MAX_P: u32 = 16;
const BCRYPT_MIN_COST: u32 = 4;
const BCRYPT_MAX_COST: u32 = 31;

unsafe fn input<'a>(ptr: *const u8, len: usize) -> Result<&'a [u8], i32> {
    match unsafe { optional_slice(ptr, len) } {
        Some(bytes) => Ok(bytes),
        None => Err(-1),
    }
}

unsafe fn output<'a>(ptr: *mut u8, len: usize) -> Result<&'a mut [u8], i32> {
    match unsafe { slice_from_raw_parts_mut(ptr, len) } {
        Some(bytes) => Ok(bytes),
        None => Err(-1),
    }
}

fn reject_derived_len(len: usize) -> Result<(), i32> {
    if len == 0 || len > MAX_DERIVED_LEN {
        Err(fail(
            CROWN_ERR_INVALID_LENGTH,
            b"derived key length must be 1..=1024\0",
        ))
    } else {
        Ok(())
    }
}

fn verify_status(result: Result<(), CryptoError>) -> i32 {
    match result {
        Ok(()) => 1,
        Err(CryptoError::MismatchedHashAndPassword) => {
            set_last_crypto_error(&CryptoError::MismatchedHashAndPassword);
            0
        }
        Err(err) => {
            set_last_crypto_error(&err);
            -1
        }
    }
}

fn extract_with<const N: usize, H, F>(factory: F, salt: &[u8], ikm: &[u8], out: &mut [u8]) -> i32
where
    H: Hash<N>,
    F: Fn() -> H,
{
    if out.len() != N {
        return fail(
            CROWN_ERR_INVALID_LENGTH,
            b"hkdf extract output length must equal the hash length\0",
        );
    }
    let prk = Zeroizing::new(hkdf::extract(factory, ikm, salt));
    out.copy_from_slice(&*prk);
    0
}

fn expand_with<const N: usize, H, F>(factory: F, prk: &[u8], info: &[u8], out: &mut [u8]) -> i32
where
    H: Hash<N> + Clone,
    F: Fn() -> H,
{
    if out.is_empty() || out.len() > 255 * N {
        return fail(
            CROWN_ERR_INVALID_LENGTH,
            b"hkdf expand length must be 1..=255*HashLen\0",
        );
    }
    match hkdf::expand(factory, prk, info, out) {
        Ok(()) => 0,
        Err(err) => {
            set_last_crypto_error(&err);
            -1
        }
    }
}

fn derive_with<const N: usize, H, F>(
    factory: F,
    salt: &[u8],
    ikm: &[u8],
    info: &[u8],
    out: &mut [u8],
) -> i32
where
    H: Hash<N> + Clone,
    F: Fn() -> H,
{
    if out.is_empty() || out.len() > 255 * N {
        return fail(
            CROWN_ERR_INVALID_LENGTH,
            b"hkdf derive length must be 1..=255*HashLen\0",
        );
    }
    match hkdf::derive(factory, ikm, salt, info, out) {
        Ok(()) => 0,
        Err(err) => {
            set_last_crypto_error(&err);
            -1
        }
    }
}

/// HKDF-Extract (RFC 5869 §2.2): `PRK = HMAC-Hash(salt, IKM)`.
///
/// `hash_id`: 0 = SHA-256 (`out_len` 32), 1 = SHA-384 (48), 2 = SHA-512 (64).
/// Returns 0 on success and -1 on error.
///
/// # Safety
/// `salt`, `ikm`, and `out` follow the usual null/length rules. `NULL, 0` is an
/// empty salt or IKM. `out` must be writable for `out_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_hkdf_extract(
    hash_id: i32,
    salt: *const u8,
    salt_len: usize,
    ikm: *const u8,
    ikm_len: usize,
    out: *mut u8,
    out_len: usize,
) -> i32 {
    ffi_catch(move || unsafe {
        let (Ok(salt), Ok(ikm), Ok(out)) = (
            input(salt, salt_len),
            input(ikm, ikm_len),
            output(out, out_len),
        ) else {
            return -1;
        };
        match hash_id {
            0 => extract_with(crown::hash::sha256::new256, salt, ikm, out),
            1 => extract_with(crown::hash::sha512::new384, salt, ikm, out),
            2 => extract_with(crown::hash::sha512::new512, salt, ikm, out),
            _ => fail(CROWN_ERR_UNSUPPORTED, b"unsupported hkdf hash id\0"),
        }
    })
}

/// HKDF-Expand (RFC 5869 §2.3) from an already extracted `PRK`.
///
/// # Safety
/// See [`crown_hkdf_extract`]. `out_len` is the requested OKM length.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_hkdf_expand(
    hash_id: i32,
    prk: *const u8,
    prk_len: usize,
    info: *const u8,
    info_len: usize,
    out: *mut u8,
    out_len: usize,
) -> i32 {
    ffi_catch(move || unsafe {
        let (Ok(prk), Ok(info), Ok(out)) = (
            input(prk, prk_len),
            input(info, info_len),
            output(out, out_len),
        ) else {
            return -1;
        };
        match hash_id {
            0 => expand_with(crown::hash::sha256::new256, prk, info, out),
            1 => expand_with(crown::hash::sha512::new384, prk, info, out),
            2 => expand_with(crown::hash::sha512::new512, prk, info, out),
            _ => fail(CROWN_ERR_UNSUPPORTED, b"unsupported hkdf hash id\0"),
        }
    })
}

/// HKDF-Extract then Expand (RFC 5869) directly into `out[..out_len]`.
///
/// # Safety
/// See [`crown_hkdf_extract`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_hkdf_derive(
    hash_id: i32,
    salt: *const u8,
    salt_len: usize,
    ikm: *const u8,
    ikm_len: usize,
    info: *const u8,
    info_len: usize,
    out: *mut u8,
    out_len: usize,
) -> i32 {
    ffi_catch(move || unsafe {
        let (Ok(salt), Ok(ikm), Ok(info), Ok(out)) = (
            input(salt, salt_len),
            input(ikm, ikm_len),
            input(info, info_len),
            output(out, out_len),
        ) else {
            return -1;
        };
        match hash_id {
            0 => derive_with(crown::hash::sha256::new256, salt, ikm, info, out),
            1 => derive_with(crown::hash::sha512::new384, salt, ikm, info, out),
            2 => derive_with(crown::hash::sha512::new512, salt, ikm, info, out),
            _ => fail(CROWN_ERR_UNSUPPORTED, b"unsupported hkdf hash id\0"),
        }
    })
}

/// PBKDF2-HMAC-SHA-256 (RFC 8018). `iterations` must be `1..=2_000_000`.
///
/// # Safety
/// `password` and `salt` follow null/length rules (`NULL, 0` is empty).
/// `out` must be writable for `out_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_pbkdf2_hmac_sha256(
    password: *const u8,
    pw_len: usize,
    salt: *const u8,
    salt_len: usize,
    iterations: u32,
    out: *mut u8,
    out_len: usize,
) -> i32 {
    ffi_catch(move || unsafe {
        if iterations == 0 || iterations > PBKDF2_MAX_ITERATIONS {
            return fail(
                CROWN_ERR_INVALID_ARGUMENT,
                b"pbkdf2 iterations must be 1..=2000000\0",
            );
        }
        if reject_derived_len(out_len).is_err() {
            return -1;
        }
        let (Ok(password), Ok(salt), Ok(out)) = (
            input(password, pw_len),
            input(salt, salt_len),
            output(out, out_len),
        ) else {
            return -1;
        };
        match pbkdf2::try_key(
            password,
            salt,
            iterations,
            out_len,
            crown::hash::sha256::new256,
        ) {
            Ok(derived) => {
                let derived = Zeroizing::new(derived);
                out.copy_from_slice(&derived);
                0
            }
            Err(err) => {
                set_last_crypto_error(&err);
                -1
            }
        }
    })
}

fn argon_params(time: u32, memory_kib: u32, threads: u8, out_len: usize) -> Result<(), i32> {
    if !(1..=ARGON2_MAX_TIME).contains(&time)
        || !(ARGON2_MIN_MEMORY_KIB..=ARGON2_MAX_MEMORY_KIB).contains(&memory_kib)
        || !(1..=ARGON2_MAX_THREADS).contains(&threads)
    {
        return Err(fail(
            CROWN_ERR_INVALID_ARGUMENT,
            b"argon2id time/memory/threads out of range\0",
        ));
    }
    reject_derived_len(out_len)
}

/// Argon2id key derivation. See the module docs for the cost bounds.
///
/// # Safety
/// `password`, `salt`, and `out` follow null/length rules.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_argon2id_key(
    password: *const u8,
    pw_len: usize,
    salt: *const u8,
    salt_len: usize,
    time: u32,
    memory_kib: u32,
    threads: u8,
    out: *mut u8,
    out_len: usize,
) -> i32 {
    ffi_catch(move || unsafe {
        if argon_params(time, memory_kib, threads, out_len).is_err() {
            return -1;
        }
        let (Ok(password), Ok(salt), Ok(out)) = (
            input(password, pw_len),
            input(salt, salt_len),
            output(out, out_len),
        ) else {
            return -1;
        };
        let key_len = u32::try_from(out_len).unwrap_or(0);
        match argon2::id_key(password, salt, time, memory_kib, threads, key_len) {
            Ok(derived) => {
                let derived = Zeroizing::new(derived);
                out.copy_from_slice(&derived);
                0
            }
            Err(err) => {
                set_last_crypto_error(&err);
                -1
            }
        }
    })
}

/// Verify `password` against an Argon2id derived key.
///
/// Returns 1 when `expected` matches, 0 on mismatch, and -1 on error.
///
/// # Safety
/// All buffers follow null/length rules.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_argon2id_verify(
    password: *const u8,
    pw_len: usize,
    salt: *const u8,
    salt_len: usize,
    time: u32,
    memory_kib: u32,
    threads: u8,
    expected: *const u8,
    expected_len: usize,
) -> i32 {
    ffi_catch(move || unsafe {
        if argon_params(time, memory_kib, threads, expected_len).is_err() {
            return -1;
        }
        let (Ok(password), Ok(salt), Ok(expected)) = (
            input(password, pw_len),
            input(salt, salt_len),
            input(expected, expected_len),
        ) else {
            return -1;
        };
        verify_status(argon2::id_verify(
            password, salt, time, memory_kib, threads, expected,
        ))
    })
}

fn scrypt_params(log_n: u8, r: u32, p: u32, out_len: usize) -> Result<usize, i32> {
    if !(1..=SCRYPT_MAX_LOG_N).contains(&log_n)
        || !(1..=SCRYPT_MAX_R).contains(&r)
        || !(1..=SCRYPT_MAX_P).contains(&p)
    {
        return Err(fail(
            CROWN_ERR_INVALID_ARGUMENT,
            b"scrypt log_n/r/p out of range\0",
        ));
    }
    reject_derived_len(out_len)?;
    Ok(1usize << log_n)
}

/// scrypt key derivation (RFC 7914). `log_n` is `log2(N)`.
///
/// # Safety
/// `password`, `salt`, and `out` follow null/length rules.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_scrypt_key(
    password: *const u8,
    pw_len: usize,
    salt: *const u8,
    salt_len: usize,
    log_n: u8,
    r: u32,
    p: u32,
    out: *mut u8,
    out_len: usize,
) -> i32 {
    ffi_catch(move || unsafe {
        let Ok(n) = scrypt_params(log_n, r, p, out_len) else {
            return -1;
        };
        let (Ok(password), Ok(salt), Ok(out)) = (
            input(password, pw_len),
            input(salt, salt_len),
            output(out, out_len),
        ) else {
            return -1;
        };
        match scrypt::key(password, salt, n, r as usize, p as usize, out_len) {
            Ok(derived) => {
                let derived = Zeroizing::new(derived);
                out.copy_from_slice(&derived);
                0
            }
            Err(err) => {
                set_last_crypto_error(&err);
                -1
            }
        }
    })
}

/// Verify `password` against a scrypt derived key.
///
/// Returns 1 when `expected` matches, 0 on mismatch, and -1 on error.
///
/// # Safety
/// All buffers follow null/length rules.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_scrypt_verify(
    password: *const u8,
    pw_len: usize,
    salt: *const u8,
    salt_len: usize,
    log_n: u8,
    r: u32,
    p: u32,
    expected: *const u8,
    expected_len: usize,
) -> i32 {
    ffi_catch(move || unsafe {
        let Ok(n) = scrypt_params(log_n, r, p, expected_len) else {
            return -1;
        };
        let (Ok(password), Ok(salt), Ok(expected)) = (
            input(password, pw_len),
            input(salt, salt_len),
            input(expected, expected_len),
        ) else {
            return -1;
        };
        verify_status(scrypt::verify(
            password, salt, n, r as usize, p as usize, expected,
        ))
    })
}

/// bcrypt hash with a CSPRNG salt. Query-capacity output: `-2` reports the
/// encoded hash length without writing when `out` is null or short.
///
/// # Safety
/// `password` follows null/length rules. `out_len` must be a valid `usize*`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_bcrypt_hash(
    password: *const u8,
    pw_len: usize,
    cost: u32,
    out: *mut u8,
    out_len: *mut usize,
) -> i32 {
    ffi_catch(move || unsafe {
        if !(BCRYPT_MIN_COST..=BCRYPT_MAX_COST).contains(&cost) {
            return fail(CROWN_ERR_INVALID_ARGUMENT, b"bcrypt cost must be 4..=31\0");
        }
        let Ok(password) = input(password, pw_len) else {
            return -1;
        };
        if password.len() > 72 {
            return fail(CROWN_ERR_PASSWORD, b"password too long\0");
        }
        match bcrypt::generate_from_password(password, cost) {
            Ok(hashed) => {
                let hashed = Zeroizing::new(hashed);
                write_buffer(&hashed, out, out_len)
            }
            Err(err) => {
                set_last_crypto_error(&err);
                -1
            }
        }
    })
}

/// Compare a bcrypt hash with `password`.
///
/// Returns 1 when the password matches, 0 on mismatch, and -1 on error.
///
/// # Safety
/// Both buffers follow null/length rules.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_bcrypt_verify(
    hashed: *const u8,
    hashed_len: usize,
    password: *const u8,
    pw_len: usize,
) -> i32 {
    ffi_catch(move || unsafe {
        let (Ok(hashed), Ok(password)) = (input(hashed, hashed_len), input(password, pw_len))
        else {
            return -1;
        };
        verify_status(bcrypt::compare_hash_and_password(hashed, password))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hkdf_rfc5869_case1_and_rejects_bad_inputs() {
        let ikm = [0x0bu8; 22];
        let salt = [
            0x00u8, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c,
        ];
        let info = [0xf0u8, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9];
        let expect_prk = [
            0x07, 0x77, 0x09, 0x36, 0x2c, 0x2e, 0x32, 0xdf, 0x0d, 0xdc, 0x3f, 0x0d, 0xc4, 0x7b,
            0xba, 0x63, 0x90, 0xb6, 0xc7, 0x3b, 0xb5, 0x0f, 0x9c, 0x31, 0x22, 0xec, 0x84, 0x4a,
            0xd7, 0xc2, 0xb3, 0xe5,
        ];
        let expect_okm = [
            0x3c, 0xb2, 0x5f, 0x25, 0xfa, 0xac, 0xd5, 0x7a, 0x90, 0x43, 0x4f, 0x64, 0xd0, 0x36,
            0x2f, 0x2a, 0x2d, 0x2d, 0x0a, 0x90, 0xcf, 0x1a, 0x5a, 0x4c, 0x5d, 0xb0, 0x2d, 0x56,
            0xec, 0xc4, 0xc5, 0xbf, 0x34, 0x00, 0x72, 0x08, 0xd5, 0xb8, 0x87, 0x18, 0x58, 0x65,
        ];
        unsafe {
            let mut untouched = [0xAAu8; 32];
            assert_eq!(
                crown_hkdf_extract(
                    0,
                    std::ptr::null(),
                    4,
                    ikm.as_ptr(),
                    ikm.len(),
                    untouched.as_mut_ptr(),
                    untouched.len(),
                ),
                -1
            );
            assert!(untouched.iter().all(|&b| b == 0xAA));
            assert_eq!(crate::crown_last_error_code(), crate::CROWN_ERR_NULL);

            let oversize = (isize::MAX as usize) + 1;
            assert_eq!(
                crown_hkdf_extract(
                    0,
                    salt.as_ptr(),
                    oversize,
                    ikm.as_ptr(),
                    ikm.len(),
                    untouched.as_mut_ptr(),
                    untouched.len(),
                ),
                -1
            );
            assert!(untouched.iter().all(|&b| b == 0xAA));
            assert_eq!(
                crate::crown_last_error_code(),
                crate::CROWN_ERR_INVALID_LENGTH
            );

            assert_eq!(
                crown_hkdf_extract(
                    9,
                    salt.as_ptr(),
                    salt.len(),
                    ikm.as_ptr(),
                    ikm.len(),
                    untouched.as_mut_ptr(),
                    32
                ),
                -1
            );
            assert_eq!(crate::crown_last_error_code(), crate::CROWN_ERR_UNSUPPORTED);

            let mut prk = [0u8; 32];
            assert_eq!(
                crown_hkdf_extract(
                    0,
                    salt.as_ptr(),
                    salt.len(),
                    ikm.as_ptr(),
                    ikm.len(),
                    prk.as_mut_ptr(),
                    prk.len(),
                ),
                0
            );
            assert_eq!(prk, expect_prk);
            assert_eq!(crate::crown_last_error_code(), 0);

            let mut okm = [0u8; 42];
            assert_eq!(
                crown_hkdf_expand(
                    0,
                    prk.as_ptr(),
                    prk.len(),
                    info.as_ptr(),
                    info.len(),
                    okm.as_mut_ptr(),
                    okm.len(),
                ),
                0
            );
            assert_eq!(okm, expect_okm);

            let mut derived = [0u8; 42];
            assert_eq!(
                crown_hkdf_derive(
                    0,
                    salt.as_ptr(),
                    salt.len(),
                    ikm.as_ptr(),
                    ikm.len(),
                    info.as_ptr(),
                    info.len(),
                    derived.as_mut_ptr(),
                    derived.len(),
                ),
                0
            );
            assert_eq!(derived, expect_okm);

            // Empty salt is legal and must not be confused with a null error.
            let mut empty_salt = [0u8; 32];
            assert_eq!(
                crown_hkdf_extract(
                    0,
                    std::ptr::null(),
                    0,
                    ikm.as_ptr(),
                    ikm.len(),
                    empty_salt.as_mut_ptr(),
                    empty_salt.len(),
                ),
                0
            );
            assert_ne!(empty_salt, prk);
        }
    }

    #[test]
    fn password_kdfs_round_trip_and_reject_costs() {
        unsafe {
            assert_eq!(
                crown_pbkdf2_hmac_sha256(
                    b"pw".as_ptr(),
                    2,
                    b"salt".as_ptr(),
                    4,
                    0,
                    std::ptr::null_mut(),
                    32,
                ),
                -1
            );
            assert_eq!(
                crown_pbkdf2_hmac_sha256(
                    b"pw".as_ptr(),
                    2,
                    b"salt".as_ptr(),
                    4,
                    PBKDF2_MAX_ITERATIONS + 1,
                    std::ptr::null_mut(),
                    32,
                ),
                -1
            );

            let mut dk = [0u8; 32];
            assert_eq!(
                crown_pbkdf2_hmac_sha256(
                    b"password".as_ptr(),
                    8,
                    b"salt".as_ptr(),
                    4,
                    1,
                    dk.as_mut_ptr(),
                    dk.len(),
                ),
                0
            );
            let again = {
                let mut buf = [0u8; 32];
                assert_eq!(
                    crown_pbkdf2_hmac_sha256(
                        b"password".as_ptr(),
                        8,
                        b"salt".as_ptr(),
                        4,
                        1,
                        buf.as_mut_ptr(),
                        buf.len(),
                    ),
                    0
                );
                buf
            };
            assert_eq!(dk, again);
            let oracle =
                pbkdf2::try_key(b"password", b"salt", 1, 32, crown::hash::sha256::new256).unwrap();
            assert_eq!(dk.as_slice(), oracle.as_slice());

            let mut argon = [0u8; 16];
            assert_eq!(
                crown_argon2id_key(
                    b"password".as_ptr(),
                    8,
                    b"saltsalt".as_ptr(),
                    8,
                    1,
                    32,
                    1,
                    argon.as_mut_ptr(),
                    argon.len(),
                ),
                0
            );
            assert_eq!(
                crown_argon2id_verify(
                    b"password".as_ptr(),
                    8,
                    b"saltsalt".as_ptr(),
                    8,
                    1,
                    32,
                    1,
                    argon.as_ptr(),
                    argon.len(),
                ),
                1
            );
            assert_eq!(
                crown_argon2id_verify(
                    b"wrong".as_ptr(),
                    5,
                    b"saltsalt".as_ptr(),
                    8,
                    1,
                    32,
                    1,
                    argon.as_ptr(),
                    argon.len(),
                ),
                0
            );
            assert_eq!(
                crate::crown_last_error_code(),
                crate::ffi_error::CROWN_ERR_MISMATCH
            );
            assert_eq!(
                crown_argon2id_key(
                    b"password".as_ptr(),
                    8,
                    b"saltsalt".as_ptr(),
                    8,
                    0,
                    32,
                    1,
                    argon.as_mut_ptr(),
                    argon.len(),
                ),
                -1
            );

            let mut sc = [0u8; 16];
            assert_eq!(
                crown_scrypt_key(
                    b"password".as_ptr(),
                    8,
                    b"salt".as_ptr(),
                    4,
                    4,
                    1,
                    1,
                    sc.as_mut_ptr(),
                    sc.len(),
                ),
                0
            );
            assert_eq!(
                crown_scrypt_verify(
                    b"password".as_ptr(),
                    8,
                    b"salt".as_ptr(),
                    4,
                    4,
                    1,
                    1,
                    sc.as_ptr(),
                    sc.len(),
                ),
                1
            );
            assert_eq!(
                crown_scrypt_verify(
                    b"nope".as_ptr(),
                    4,
                    b"salt".as_ptr(),
                    4,
                    4,
                    1,
                    1,
                    sc.as_ptr(),
                    sc.len(),
                ),
                0
            );
            assert_eq!(
                crown_scrypt_key(
                    b"password".as_ptr(),
                    8,
                    b"salt".as_ptr(),
                    4,
                    0,
                    1,
                    1,
                    sc.as_mut_ptr(),
                    sc.len(),
                ),
                -1
            );

            let mut len = 0usize;
            assert_eq!(
                crown_bcrypt_hash(b"secret".as_ptr(), 6, 4, std::ptr::null_mut(), &mut len),
                -2
            );
            assert!(len >= 59);
            let mut hashed = vec![0xAAu8; len];
            assert_eq!(
                crown_bcrypt_hash(b"secret".as_ptr(), 6, 4, hashed.as_mut_ptr(), &mut len),
                0
            );
            assert_eq!(
                crown_bcrypt_verify(hashed.as_ptr(), len, b"secret".as_ptr(), 6),
                1
            );
            assert_eq!(
                crown_bcrypt_verify(hashed.as_ptr(), len, b"other".as_ptr(), 5),
                0
            );
            assert_eq!(
                crown_bcrypt_hash(b"secret".as_ptr(), 6, 0, hashed.as_mut_ptr(), &mut len),
                -1
            );
            assert_eq!(
                crown_bcrypt_hash(b"secret".as_ptr(), 6, 3, hashed.as_mut_ptr(), &mut len),
                -1
            );
            // A failed hash must not be required to wipe the previous success,
            // but a too-long password must not write a new hash over it.
            let snapshot = hashed.clone();
            let long = [b'a'; 73];
            assert_eq!(
                crown_bcrypt_hash(long.as_ptr(), long.len(), 4, hashed.as_mut_ptr(), &mut len),
                -1
            );
            assert_eq!(hashed, snapshot);
            assert_eq!(
                crate::crown_last_error_code(),
                crate::ffi_error::CROWN_ERR_PASSWORD
            );
        }
    }
}
