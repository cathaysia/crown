use super::*;
use crown::ml_kem::{MlKemPrivateKey, MlKemPublicKey, MlKemVariant};

fn variant_of(v: u32) -> Option<MlKemVariant> {
    match v {
        512 => Some(MlKemVariant::MlKem512),
        768 => Some(MlKemVariant::MlKem768),
        1024 => Some(MlKemVariant::MlKem1024),
        _ => None,
    }
}

/// ML-KEM key generation from a 64-byte seed (`variant`: 512, 768, or 1024).
///
/// `public_len` and `private_len` are input-output capacity parameters:
/// - Returns `-1` if `public_len` or `private_len` is null, or on invalid input.
/// - Returns `-2` if `public` or `private` is null or either capacity is too
///   small, writing both required lengths to `*public_len` and `*private_len`
///   without writing to either output buffer.
/// - Returns `0` on success, writing the keys and exact byte lengths.
///
/// # Safety
/// - `seed` must be valid for `seed_len` readable bytes.
/// - `public_len` and `private_len` must be valid for reading and writing `usize`.
/// - When non-null, `public` and `private` must be valid for writing at least
///   `*public_len` and `*private_len` bytes respectively.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_ml_kem_keygen(
    variant: u32,
    seed: *const u8,
    seed_len: usize,
    public: *mut u8,
    public_len: *mut usize,
    private: *mut u8,
    private_len: *mut usize,
) -> i32 {
    crate::ffi_catch(move || {
        if public_len.is_null() || private_len.is_null() {
            return -1;
        }
        let Some(var) = variant_of(variant) else {
            return -1;
        };
        // SAFETY: caller guarantees `seed` is valid for `seed_len` readable bytes.
        let Some(seed) = (unsafe { slice_from_raw_parts(seed, seed_len) }) else {
            return -1;
        };
        let Ok(s) = <&[u8; 64]>::try_from(seed) else {
            return -1;
        };
        let sk = match MlKemPrivateKey::from_seed(var, s) {
            Ok(v) => v,
            Err(err) => {
                crate::set_last_crypto_error(&err);
                return -1;
            }
        };
        let pk = sk.public_key();
        let pkb = pk.to_bytes();
        let skb = sk.to_bytes();
        // SAFETY: caller guarantees `public`/`private` hold `*public_len`/`*private_len` writable bytes.
        unsafe { write_two_buffers(pkb, public, public_len, skb, private, private_len) }
    })
}

/// Deterministic ML-KEM encapsulation from a 32-byte `message` (`variant`: 512, 768, or 1024).
///
/// `ciphertext_len` is an input-output capacity parameter:
/// - Returns `-1` if `ciphertext_len` is null or any input is invalid.
/// - Returns `-2` if `ciphertext` or `shared` is null or `*ciphertext_len` is
///   too small, writing the required ciphertext length to `*ciphertext_len`
///   without writing to `ciphertext` or `shared`.
/// - Returns `0` on success, writing the ciphertext, exact ciphertext length,
///   and 32-byte shared secret to `shared`.
///
/// # Safety
/// - `public` and `message` must be valid for `public_len` and `message_len` readable bytes.
/// - `ciphertext_len` must be valid for reading and writing `usize`.
/// - When non-null, `ciphertext` must be valid for writing at least `*ciphertext_len` bytes.
/// - When non-null, `shared` must be valid for writing 32 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_ml_kem_encapsulate(
    variant: u32,
    public: *const u8,
    public_len: usize,
    message: *const u8,
    message_len: usize,
    ciphertext: *mut u8,
    ciphertext_len: *mut usize,
    shared: *mut u8,
) -> i32 {
    crate::ffi_catch(move || {
        if ciphertext_len.is_null() {
            return -1;
        }
        let Some(var) = variant_of(variant) else {
            return -1;
        };
        // SAFETY: caller guarantees `public` and `message` are valid for their lengths.
        let Some(pkb) = (unsafe { slice_from_raw_parts(public, public_len) }) else {
            return -1;
        };
        let pk = match MlKemPublicKey::from_bytes(var, pkb) {
            Ok(v) => v,
            Err(err) => {
                crate::set_last_crypto_error(&err);
                return -1;
            }
        };
        let Some(message) = (unsafe { slice_from_raw_parts(message, message_len) }) else {
            return -1;
        };
        let Ok(m) = <&[u8; 32]>::try_from(message) else {
            return -1;
        };
        let (ct, ss) = match pk.encapsulate_deterministic(m) {
            Ok(v) => v,
            Err(err) => {
                crate::set_last_crypto_error(&err);
                return -1;
            }
        };
        // SAFETY: `ciphertext_len` is non-null and valid for reading/writing `usize`;
        // `ciphertext` and `shared` are only written when both are non-null and
        // `*ciphertext_len >= ct.len()`.
        unsafe {
            if ciphertext.is_null() || shared.is_null() || *ciphertext_len < ct.len() {
                *ciphertext_len = ct.len();
                return -2;
            }
            std::ptr::copy_nonoverlapping(ct.as_ptr(), ciphertext, ct.len());
            std::ptr::copy_nonoverlapping(ss.as_bytes().as_ptr(), shared, 32);
            *ciphertext_len = ct.len();
        }
        0
    })
}

/// ML-KEM decapsulation (`variant`: 512, 768, or 1024).
///
/// Writes the 32-byte shared secret to `shared` and returns `0` on success, or
/// `-1` on invalid variant, null pointers, or malformed key/ciphertext length.
///
/// # Safety
/// - `private` and `ciphertext` must be valid for `private_len` and `ciphertext_len` readable bytes.
/// - `shared` must be valid for writing 32 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_ml_kem_decapsulate(
    variant: u32,
    private: *const u8,
    private_len: usize,
    ciphertext: *const u8,
    ciphertext_len: usize,
    shared: *mut u8,
) -> i32 {
    crate::ffi_catch(move || {
        let Some(var) = variant_of(variant) else {
            return -1;
        };
        if shared.is_null() {
            return -1;
        }
        // SAFETY: caller guarantees `private` and `ciphertext` are valid for their lengths.
        let Some(skb) = (unsafe { slice_from_raw_parts(private, private_len) }) else {
            return -1;
        };
        let sk = match MlKemPrivateKey::from_bytes(var, skb) {
            Ok(v) => v,
            Err(err) => {
                crate::set_last_crypto_error(&err);
                return -1;
            }
        };
        let Some(ct) = (unsafe { slice_from_raw_parts(ciphertext, ciphertext_len) }) else {
            return -1;
        };
        let ss = match sk.decapsulate(ct) {
            Ok(v) => v,
            Err(err) => {
                crate::set_last_crypto_error(&err);
                return -1;
            }
        };
        // SAFETY: `shared` is non-null and caller guarantees at least 32 writable bytes.
        unsafe {
            std::ptr::copy_nonoverlapping(ss.as_bytes().as_ptr(), shared, 32);
        }
        0
    })
}
