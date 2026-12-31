//! C ABI for the public-key primitives a protocol stack needs outside of the
//! X.509 world: X25519 key agreement, NIST-curve ECDH/ECDSA and RSA with
//! PKCS#1 v1.5 signatures over a *precomputed* digest (the form both TLS and
//! SSH hand their crypto backends).

use super::*;
use crate::math::OsRng;
use crown::ecdh::{EcdhPrivateKey, EcdhPublicKey};
use crown::ecdsa::{CurveId, EcdsaPrivateKey, EcdsaPublicKey, EcdsaSignature};
use crown::envelope::EvpHash;
use crown::rsa::{RsaPrivateKey, RsaPublicKey};
use crown::sm2::{Sm2PrivateKey, Sm2PublicKey, Sm2Signature, DEFAULT_ID};
use crown::x25519::{X25519PrivateKey, X25519PublicKey};
use crown::x448::{X448PrivateKey, X448PublicKey};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

fn curve_of(id: u32) -> Option<CurveId> {
    match id {
        0 => Some(CurveId::P256),
        1 => Some(CurveId::P384),
        2 => Some(CurveId::P521),
        _ => None,
    }
}

fn strip_leading_zeros(bytes: &[u8]) -> &[u8] {
    let start = bytes
        .iter()
        .position(|&b| b != 0)
        .unwrap_or(bytes.len().saturating_sub(1));
    &bytes[start..]
}

/// Curve identifiers shared with the C side: 0 = P-256, 1 = P-384,
/// 2 = P-521.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_ec_curve_field_bytes(curve: u32) -> usize {
    crate::ffi_catch(move || match curve_of(curve) {
        Some(id) => id.field_bytes(),
        None => 0,
    })
}

/*******************************************************************/
/*
 * X25519
 */

/// Derive the public value for a 32-byte X25519 private key.
///
/// Returns 0 on success, -1 on failure.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_x25519_public(private: *const u8, public: *mut u8) -> i32 {
    crate::ffi_catch(move || {
        let Some(private) = (unsafe { slice_from_raw_parts(private, 32) }) else {
            return -1;
        };
        if public.is_null() {
            return -1;
        }
        let Ok(sk) = X25519PrivateKey::from_slice(private) else {
            return -1;
        };
        let out = sk.public_key();
        unsafe { std::ptr::copy_nonoverlapping(out.as_bytes().as_ptr(), public, 32) };
        0
    })
}

/// X25519 key agreement. Returns 0 on success, -1 when the shared secret is
/// the all-zero value (low-order peer point) or an argument is NULL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_x25519(
    private: *const u8,
    peer_public: *const u8,
    shared: *mut u8,
) -> i32 {
    crate::ffi_catch(move || {
        let (Some(private), Some(peer)) = (unsafe { slice_from_raw_parts(private, 32) }, unsafe {
            slice_from_raw_parts(peer_public, 32)
        }) else {
            return -1;
        };
        if shared.is_null() {
            return -1;
        }
        let (Ok(sk), Ok(peer_pk)) = (
            X25519PrivateKey::from_slice(private),
            X25519PublicKey::from_slice(peer),
        ) else {
            return -1;
        };
        match sk.diffie_hellman(&peer_pk) {
            Ok(out) => {
                unsafe { std::ptr::copy_nonoverlapping(out.as_bytes().as_ptr(), shared, 32) };
                0
            }
            Err(err) => {
                crate::set_last_crypto_error(&err);
                -1
            }
        }
    })
}

/// Generate a fresh X25519 key pair into `private`/`public` (32 bytes each).
/// Returns 0 on success, -1 on failure.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_x25519_keypair(private: *mut u8, public: *mut u8) -> i32 {
    crate::ffi_catch(move || {
        if private.is_null() || public.is_null() {
            return -1;
        }
        let Ok(sk) = X25519PrivateKey::generate(&mut OsRng) else {
            return -1;
        };
        let sk_bytes = Zeroizing::new(sk.to_bytes());
        let pk = sk.public_key();
        unsafe {
            std::ptr::copy_nonoverlapping(sk_bytes.as_ptr(), private, 32);
            std::ptr::copy_nonoverlapping(pk.as_bytes().as_ptr(), public, 32);
        }
        0
    })
}

/*******************************************************************/
/*
 * NIST curves: key objects, ECDH and ECDSA
 */

/// Opaque EC key handle: always carries the public point, optionally the
/// private scalar.
pub struct EcKeyHandle {
    id: CurveId,
    private: Option<EcdsaPrivateKey>,
    public: EcdsaPublicKey,
}

/// Generate a fresh key pair on `curve` (0 = P-256, 1 = P-384, 2 = P-521).
/// Returns NULL on failure.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_ec_key_generate(curve: u32) -> *mut EcKeyHandle {
    crate::ffi_catch(move || {
        let Some(id) = curve_of(curve) else {
            return std::ptr::null_mut();
        };
        let private = match EcdsaPrivateKey::generate(id, &mut OsRng) {
            Ok(v) => v,
            Err(err) => {
                crate::set_last_crypto_error(&err);
                return std::ptr::null_mut();
            }
        };
        let public = private.public_key();
        Box::into_raw(Box::new(EcKeyHandle {
            id,
            private: Some(private),
            public,
        }))
    })
}

/// Build a key from its components. `public_point` is the SEC1 encoding
/// (`0x04 || X || Y`); when it is NULL/empty the point is derived from the
/// private scalar. `private_scalar` may be NULL for a public-only key.
///
/// Returns NULL on failure.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_ec_key_new(
    curve: u32,
    private_scalar: *const u8,
    scalar_len: usize,
    public_point: *const u8,
    point_len: usize,
) -> *mut EcKeyHandle {
    crate::ffi_catch(move || {
        let Some(id) = curve_of(curve) else {
            return std::ptr::null_mut();
        };
        // SAFETY: caller guarantees `private_scalar` and `public_point` are valid for their lengths when non-null.
        let Some(scalar_bytes) = (unsafe { optional_slice(private_scalar, scalar_len) }) else {
            return std::ptr::null_mut();
        };
        let Some(point_bytes) = (unsafe { optional_slice(public_point, point_len) }) else {
            return std::ptr::null_mut();
        };
        let private = if !scalar_bytes.is_empty() {
            match EcdsaPrivateKey::from_bytes(id, strip_leading_zeros(scalar_bytes)) {
                Ok(sk) => Some(sk),
                Err(err) => {
                    crate::set_last_crypto_error(&err);
                    return std::ptr::null_mut();
                }
            }
        } else {
            None
        };
        let public = if !point_bytes.is_empty() {
            match EcdsaPublicKey::from_sec1_bytes(id, point_bytes) {
                Ok(pk) => pk,
                Err(err) => {
                    crate::set_last_crypto_error(&err);
                    return std::ptr::null_mut();
                }
            }
        } else {
            match &private {
                Some(sk) => sk.public_key(),
                None => return std::ptr::null_mut(),
            }
        };
        if let Some(sk) = &private {
            if !point_bytes.is_empty() && sk.public_key() != public {
                return std::ptr::null_mut();
            }
        }
        Box::into_raw(Box::new(EcKeyHandle {
            id,
            private,
            public,
        }))
    })
}

/// Curve id of a key handle (0 = P-256, 1 = P-384, 2 = P-521), or
/// `UINT32_MAX` on a NULL argument.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_ec_key_curve(key: *const EcKeyHandle) -> u32 {
    crate::ffi_catch(move || {
        // SAFETY: `key` is a caller-owned handle; null and misaligned pointers are rejected.
        let Some(key) = (unsafe { ref_from_ptr(key) }) else {
            return u32::MAX;
        };
        match key.id {
            CurveId::P256 => 0,
            CurveId::P384 => 1,
            CurveId::P521 => 2,
            _ => u32::MAX,
        }
    })
}

/// Release a key handle. NULL is ignored.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_ec_key_free(key: *mut EcKeyHandle) {
    crate::ffi_catch(move || {
        if !key.is_null() {
            drop(unsafe { Box::from_raw(key) });
        }
    })
}

/// Write the SEC1 uncompressed public point into `out`.
///
/// Returns the number of bytes written, or 0 on failure (including `out` too
/// small — the required size is `2 * field_bytes + 1`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_ec_key_public(
    key: *const EcKeyHandle,
    out: *mut u8,
    out_len: usize,
) -> usize {
    crate::ffi_catch(move || {
        // SAFETY: `key` is a caller-owned handle; null and misaligned pointers are rejected.
        let Some(key) = (unsafe { ref_from_ptr(key) }) else {
            return 0;
        };
        if out.is_null() {
            return 0;
        }
        let bytes = key.public.to_sec1_bytes();
        if bytes.len() > out_len {
            return 0;
        }
        unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), out, bytes.len()) };
        bytes.len()
    })
}

/// ECDH: compute the shared secret (the X coordinate, left-padded to the
/// field size) between `key` (which must hold a private scalar) and the SEC1
/// `peer_point`.
///
/// Returns the number of bytes written, or 0 on failure.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_ecdh_compute(
    key: *const EcKeyHandle,
    peer_point: *const u8,
    peer_len: usize,
    out: *mut u8,
    out_len: usize,
) -> usize {
    crate::ffi_catch(move || {
        // SAFETY: `key` is a caller-owned handle; null and misaligned pointers are rejected.
        let Some(key) = (unsafe { ref_from_ptr(key) }) else {
            return 0;
        };
        if out.is_null() || peer_point.is_null() {
            return 0;
        }
        let Some(private) = key.private.as_ref() else {
            return 0;
        };
        let Some(peer_bytes) = (unsafe { slice_from_raw_parts(peer_point, peer_len) }) else {
            return 0;
        };
        let sk_bytes = Zeroizing::new(private.to_bytes());
        let Ok(ecdh_sk) = EcdhPrivateKey::from_bytes(key.id, &sk_bytes) else {
            return 0;
        };
        let Ok(peer) = EcdhPublicKey::from_sec1_bytes(key.id, peer_bytes) else {
            return 0;
        };
        let Ok(shared) = ecdh_sk.diffie_hellman(&peer) else {
            return 0;
        };
        let shared_bytes = Zeroizing::new(shared.as_bytes().to_vec());
        if shared_bytes.len() > out_len {
            return 0;
        }
        unsafe { std::ptr::copy_nonoverlapping(shared_bytes.as_ptr(), out, shared_bytes.len()) };
        shared_bytes.len()
    })
}

/// ECDSA signature over an already-computed digest. The signature is
/// `r || s`, each left-padded to the field size (RFC 5656 / RFC 4253 wire
/// form).
///
/// Returns the number of bytes written, or 0 on failure.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_ecdsa_sign_digest(
    key: *const EcKeyHandle,
    digest: *const u8,
    digest_len: usize,
    out: *mut u8,
    out_len: usize,
) -> usize {
    crate::ffi_catch(move || {
        // SAFETY: `key` is a caller-owned handle; null and misaligned pointers are rejected.
        let Some(key) = (unsafe { ref_from_ptr(key) }) else {
            return 0;
        };
        if out.is_null() {
            return 0;
        }
        let Some(private) = key.private.as_ref() else {
            return 0;
        };
        let Some(digest) = (unsafe { slice_from_raw_parts(digest, digest_len) }) else {
            return 0;
        };
        let Ok(sig) = private.sign_prehash(digest, &mut OsRng) else {
            return 0;
        };
        let Ok(fixed) = sig.to_fixed_bytes(key.id) else {
            return 0;
        };
        if out_len < fixed.len() {
            return 0;
        }
        unsafe {
            std::ptr::copy_nonoverlapping(fixed.as_ptr(), out, fixed.len());
        }
        fixed.len()
    })
}

/// ECDSA verification over an already-computed digest. `sig` is `r || s`,
/// each left-padded to the field size.
///
/// Returns 1 when the signature is valid, 0 otherwise.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_ecdsa_verify_digest(
    curve: u32,
    public_point: *const u8,
    point_len: usize,
    digest: *const u8,
    digest_len: usize,
    sig: *const u8,
    sig_len: usize,
) -> i32 {
    crate::ffi_catch_or(0, move || {
        let Some(id) = curve_of(curve) else {
            return 0;
        };
        let (Some(point), Some(digest), Some(sig)) = (
            unsafe { slice_from_raw_parts(public_point, point_len) },
            unsafe { slice_from_raw_parts(digest, digest_len) },
            unsafe { slice_from_raw_parts(sig, sig_len) },
        ) else {
            return 0;
        };
        let Ok(public) = EcdsaPublicKey::from_sec1_bytes(id, point) else {
            return 0;
        };
        let Ok(signature) = EcdsaSignature::from_fixed_bytes(id, sig) else {
            return 0;
        };
        public.verify_prehash(digest, &signature).is_ok() as i32
    })
}

/*******************************************************************/
/*
 * RSA (PKCS#1 v1.5 over a precomputed digest)
 */

/// Opaque RSA key handle: the public part is always present, the private
/// part only for keys loaded with `crown_rsa_new_private`.
pub struct RsaKeyHandle {
    public: RsaPublicKey,
    private: Option<RsaPrivateKey>,
}

/// Build a public-only RSA key from `n` and `e`. Returns NULL on failure.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_rsa_new_public(
    n: *const u8,
    n_len: usize,
    e: *const u8,
    e_len: usize,
) -> *mut RsaKeyHandle {
    crate::ffi_catch(move || {
        let (Some(n), Some(e)) = (unsafe { slice_from_raw_parts(n, n_len) }, unsafe {
            slice_from_raw_parts(e, e_len)
        }) else {
            return std::ptr::null_mut();
        };
        match RsaPublicKey::from_components(n, e) {
            Ok(public) => Box::into_raw(Box::new(RsaKeyHandle {
                public,
                private: None,
            })),
            Err(err) => {
                crate::set_last_crypto_error(&err);
                std::ptr::null_mut()
            }
        }
    })
}

/// Build an RSA key from its components. `d` and the CRT parameters
/// (`p`, `q`, `dp`, `dq`, `qinv`) may be NULL/empty for a public-only key;
/// the CRT parameters are optional even when `d` is present.
///
/// Returns NULL on failure.
#[allow(clippy::too_many_arguments)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_rsa_new_private(
    n: *const u8,
    n_len: usize,
    e: *const u8,
    e_len: usize,
    d: *const u8,
    d_len: usize,
    p: *const u8,
    p_len: usize,
    q: *const u8,
    q_len: usize,
    dp: *const u8,
    dp_len: usize,
    dq: *const u8,
    dq_len: usize,
    qinv: *const u8,
    qinv_len: usize,
) -> *mut RsaKeyHandle {
    crate::ffi_catch(move || {
        // Reject `(NULL, len > 0)` and lengths > `isize::MAX` instead of silently ignoring components.
        let opt_part = |ptr: *const u8, len: usize| -> Result<Option<&[u8]>, ()> {
            // SAFETY: caller guarantees `ptr` is valid for `len` readable bytes when non-null.
            match unsafe { optional_slice(ptr, len) } {
                Some(bytes) if !bytes.is_empty() => Ok(Some(bytes)),
                Some(_) => Ok(None),
                None => Err(()),
            }
        };
        let (Ok(Some(n)), Ok(Some(e))) = (opt_part(n, n_len), opt_part(e, e_len)) else {
            return std::ptr::null_mut();
        };
        let public = match RsaPublicKey::from_components(n, e) {
            Ok(v) => v,
            Err(err) => {
                crate::set_last_crypto_error(&err);
                return std::ptr::null_mut();
            }
        };
        let Ok(d_opt) = opt_part(d, d_len) else {
            return std::ptr::null_mut();
        };
        let Some(d) = d_opt else {
            return Box::into_raw(Box::new(RsaKeyHandle {
                public,
                private: None,
            }));
        };
        let (Ok(p), Ok(q), Ok(dp), Ok(dq), Ok(qinv)) = (
            opt_part(p, p_len),
            opt_part(q, q_len),
            opt_part(dp, dp_len),
            opt_part(dq, dq_len),
            opt_part(qinv, qinv_len),
        ) else {
            return std::ptr::null_mut();
        };
        match RsaPrivateKey::from_components(n, e, d, p, q, dp, dq, qinv) {
            Ok(private) => Box::into_raw(Box::new(RsaKeyHandle {
                public,
                private: Some(private),
            })),
            Err(err) => {
                crate::set_last_crypto_error(&err);
                std::ptr::null_mut()
            }
        }
    })
}

/// Release an RSA key handle. NULL is ignored.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_rsa_free(key: *mut RsaKeyHandle) {
    crate::ffi_catch(move || {
        if !key.is_null() {
            drop(unsafe { Box::from_raw(key) });
        }
    })
}

/// Write the RSA modulus (minimal big-endian) into `out`.
///
/// Returns the number of bytes written, or 0 on failure.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_rsa_n(
    key: *const RsaKeyHandle,
    out: *mut u8,
    out_len: usize,
) -> usize {
    crate::ffi_catch(move || {
        // SAFETY: `key` is a caller-owned handle; null and misaligned pointers are rejected.
        let Some(key) = (unsafe { ref_from_ptr(key) }) else {
            return 0;
        };
        if out.is_null() {
            return 0;
        }
        let bytes = key.public.n();
        if bytes.len() > out_len {
            return 0;
        }
        unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), out, bytes.len()) };
        bytes.len()
    })
}

/// Write the RSA public exponent (minimal big-endian) into `out`.
///
/// Returns the number of bytes written, or 0 on failure.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_rsa_e(
    key: *const RsaKeyHandle,
    out: *mut u8,
    out_len: usize,
) -> usize {
    crate::ffi_catch(move || {
        // SAFETY: `key` is a caller-owned handle; null and misaligned pointers are rejected.
        let Some(key) = (unsafe { ref_from_ptr(key) }) else {
            return 0;
        };
        if out.is_null() {
            return 0;
        }
        let bytes = key.public.e();
        if bytes.len() > out_len {
            return 0;
        }
        unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), out, bytes.len()) };
        bytes.len()
    })
}

/// Modulus size in bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_rsa_size(key: *const RsaKeyHandle) -> usize {
    crate::ffi_catch(move || {
        // SAFETY: `key` is a caller-owned handle; null and misaligned pointers are rejected.
        let Some(key) = (unsafe { ref_from_ptr(key) }) else {
            return 0;
        };
        key.public.size()
    })
}

/// DigestInfo prefixes (RFC 8017 section 9.2 notes) for the hashes SSH and
/// TLS use, keyed by digest length: 20 = SHA-1, 32 = SHA-256, 48 = SHA-384,
/// 64 = SHA-512.
fn digest_info_prefix(digest_len: usize) -> Option<&'static [u8]> {
    const SHA1: &[u8] = &[
        0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00, 0x04, 0x14,
    ];
    const SHA256: &[u8] = &[
        0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
        0x05, 0x00, 0x04, 0x20,
    ];
    const SHA384: &[u8] = &[
        0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02,
        0x05, 0x00, 0x04, 0x30,
    ];
    const SHA512: &[u8] = &[
        0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03,
        0x05, 0x00, 0x04, 0x40,
    ];
    match digest_len {
        20 => Some(SHA1),
        32 => Some(SHA256),
        48 => Some(SHA384),
        64 => Some(SHA512),
        _ => None,
    }
}

/// Build the EMSA-PKCS1-v1_5 encoded message for `digest`: the hash is
/// identified by its length (see `digest_info_prefix`).
fn emsa_pkcs1_v1_5(digest: &[u8], key_size: usize) -> Option<Zeroizing<Vec<u8>>> {
    let prefix = digest_info_prefix(digest.len())?;
    let t_len = prefix.len() + digest.len();
    if key_size < t_len + 11 {
        return None;
    }
    let mut em = vec![0u8; key_size];
    em[0] = 0x00;
    em[1] = 0x01;
    let ps_len = key_size - t_len - 3;
    for b in &mut em[2..2 + ps_len] {
        *b = 0xff;
    }
    em[2 + ps_len] = 0x00;
    em[3 + ps_len..3 + ps_len + prefix.len()].copy_from_slice(prefix);
    em[3 + ps_len + prefix.len()..].copy_from_slice(digest);
    Some(Zeroizing::new(em))
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    bool::from(a.ct_eq(b))
}

/// PKCS#1 v1.5 signature over an already-computed digest.
///
/// Returns the number of signature bytes written, or 0 on failure (wrong key
/// type, unknown digest length, or `out` too small).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_rsa_sign_digest(
    key: *const RsaKeyHandle,
    digest: *const u8,
    digest_len: usize,
    out: *mut u8,
    out_len: usize,
) -> usize {
    crate::ffi_catch(move || {
        // SAFETY: `key` is a caller-owned handle; null and misaligned pointers are rejected.
        let Some(key) = (unsafe { ref_from_ptr(key) }) else {
            return 0;
        };
        if out.is_null() {
            return 0;
        }
        let Some(private) = key.private.as_ref() else {
            return 0;
        };
        let Some(digest) = (unsafe { slice_from_raw_parts(digest, digest_len) }) else {
            return 0;
        };
        let Some(em) = emsa_pkcs1_v1_5(digest, key.public.size()) else {
            return 0;
        };
        let mut rng = OsRng;
        let Ok(sig) = private.decrypt_raw_blinded(&em, &mut rng) else {
            return 0;
        };
        let sig = Zeroizing::new(sig);
        if sig.len() > out_len {
            return 0;
        }
        unsafe { std::ptr::copy_nonoverlapping(sig.as_ptr(), out, sig.len()) };
        sig.len()
    })
}

/// PKCS#1 v1.5 verification of a signature over an already-computed digest.
///
/// Returns 1 when the signature is valid, 0 otherwise.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_rsa_verify_digest(
    key: *const RsaKeyHandle,
    digest: *const u8,
    digest_len: usize,
    sig: *const u8,
    sig_len: usize,
) -> i32 {
    crate::ffi_catch_or(0, move || {
        // SAFETY: `key` is a caller-owned handle; null and misaligned pointers are rejected.
        let Some(key) = (unsafe { ref_from_ptr(key) }) else {
            return 0;
        };
        let (Some(digest), Some(sig)) = (
            unsafe { slice_from_raw_parts(digest, digest_len) },
            unsafe { slice_from_raw_parts(sig, sig_len) },
        ) else {
            return 0;
        };
        let size = key.public.size();
        if sig.len() != size {
            return 0;
        }
        let Some(expected) = emsa_pkcs1_v1_5(digest, size) else {
            return 0;
        };
        let Ok(recovered) = key.public.encrypt_raw(sig) else {
            return 0;
        };
        constant_time_eq(&recovered, &expected) as i32
    })
}

/// Generate an X448 key pair into `private` and `public` (56 bytes each).
///
/// Returns 0 on success, -1 on failure.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_x448_keypair(private: *mut u8, public: *mut u8) -> i32 {
    crate::ffi_catch(move || {
        if private.is_null() || public.is_null() {
            return crate::fail(crate::CROWN_ERR_NULL, b"null pointer\0");
        }
        let Ok(sk) = X448PrivateKey::generate(&mut OsRng) else {
            return crate::fail(crate::CROWN_ERR_RNG, b"random number generator failure\0");
        };
        let sk_bytes = Zeroizing::new(sk.to_bytes());
        let pk = sk.public_key();
        unsafe {
            std::ptr::copy_nonoverlapping(sk_bytes.as_ptr(), private, sk_bytes.len());
            std::ptr::copy_nonoverlapping(pk.as_bytes().as_ptr(), public, pk.as_bytes().len());
        }
        0
    })
}

/// X448 Diffie-Hellman. All three buffers are 56 bytes.
///
/// Returns 0 on success, -1 on a low-order peer or a null argument.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_x448_compute(
    private: *const u8,
    peer_public: *const u8,
    shared: *mut u8,
) -> i32 {
    crate::ffi_catch(move || {
        let (Some(private), Some(peer)) = (
            unsafe { slice_from_raw_parts(private, crown::x448::PRIVATE_KEY_SIZE) },
            unsafe { slice_from_raw_parts(peer_public, crown::x448::PUBLIC_KEY_SIZE) },
        ) else {
            return -1;
        };
        if shared.is_null() {
            return crate::fail(crate::CROWN_ERR_NULL, b"null pointer\0");
        }
        let (Ok(sk), Ok(peer_pk)) = (
            X448PrivateKey::from_slice(private),
            X448PublicKey::from_slice(peer),
        ) else {
            return crate::fail(crate::CROWN_ERR_INVALID_KEY, b"invalid key\0");
        };
        match sk.diffie_hellman(&peer_pk) {
            Ok(out) => {
                let out = Zeroizing::new(*out.as_bytes());
                unsafe { std::ptr::copy_nonoverlapping(out.as_ptr(), shared, out.len()) };
                0
            }
            Err(err) => {
                crate::ffi_error::set_last_crypto_error(&err);
                -1
            }
        }
    })
}

/// SM2 keygen. Writes a 32-byte private scalar and a 65-byte uncompressed public key.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_sm2_keygen(private: *mut u8, public: *mut u8) -> i32 {
    crate::ffi_catch(move || {
        if private.is_null() || public.is_null() {
            return crate::fail(crate::CROWN_ERR_NULL, b"null pointer\0");
        }
        let Ok(sk) = Sm2PrivateKey::generate(&mut OsRng) else {
            return crate::fail(crate::CROWN_ERR_RNG, b"random number generator failure\0");
        };
        let sk_bytes = sk.to_bytes();
        let pk = sk.public_key().to_sec1_bytes();
        if pk.len() != 65 {
            return crate::fail(
                crate::CROWN_ERR_GENERIC,
                b"unexpected sm2 public key length\0",
            );
        }
        unsafe {
            std::ptr::copy_nonoverlapping(sk_bytes.as_ptr(), private, sk_bytes.len());
            std::ptr::copy_nonoverlapping(pk.as_ptr(), public, pk.len());
        }
        0
    })
}

/// SM2 sign. `id` `NULL, 0` selects the default user id `1234567812345678`.
/// Writes a 64-byte `r || s` signature.
///
/// # Safety
/// `sig` must be writable for 64 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_sm2_sign(
    private: *const u8,
    private_len: usize,
    msg: *const u8,
    msg_len: usize,
    id: *const u8,
    id_len: usize,
    sig: *mut u8,
) -> i32 {
    crate::ffi_catch(move || {
        if sig.is_null() {
            return crate::fail(crate::CROWN_ERR_NULL, b"null pointer\0");
        }
        unsafe {
            let Some(private) = slice_from_raw_parts(private, private_len) else {
                return -1;
            };
            let Ok(sk) = Sm2PrivateKey::from_bytes(private) else {
                return crate::fail(crate::CROWN_ERR_INVALID_KEY, b"invalid key\0");
            };
            let Some(msg) = optional_slice(msg, msg_len) else {
                return -1;
            };
            let id = match optional_bytes(id, id_len) {
                Ok(Some(id)) => id,
                Ok(None) => DEFAULT_ID,
                Err(()) => return -1,
            };
            let Ok(signature) = sk.sign(msg, id, &mut OsRng) else {
                return crate::fail(crate::CROWN_ERR_GENERIC, b"signing failed\0");
            };
            let Ok(fixed) = signature.to_fixed_bytes() else {
                return crate::fail(crate::CROWN_ERR_GENERIC, b"signing failed\0");
            };
            std::ptr::copy_nonoverlapping(fixed.as_ptr(), sig, fixed.len());
        }
        0
    })
}

/// SM2 verify of a 64-byte `r || s` signature.
///
/// Returns 1 when valid, 0 on mismatch, -1 on error. `id` `NULL, 0` is the default id.
///
/// # Safety
/// Pointers follow null/length rules.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_sm2_verify(
    public: *const u8,
    public_len: usize,
    msg: *const u8,
    msg_len: usize,
    id: *const u8,
    id_len: usize,
    sig: *const u8,
    sig_len: usize,
) -> i32 {
    crate::ffi_catch(move || unsafe {
        let Some(public) = slice_from_raw_parts(public, public_len) else {
            return -1;
        };
        let Ok(pk) = Sm2PublicKey::from_sec1_bytes(public) else {
            return crate::fail(crate::CROWN_ERR_INVALID_KEY, b"invalid key\0");
        };
        let Some(msg) = optional_slice(msg, msg_len) else {
            return -1;
        };
        let id = match optional_bytes(id, id_len) {
            Ok(Some(id)) => id,
            Ok(None) => DEFAULT_ID,
            Err(()) => return -1,
        };
        let Some(sig) = slice_from_raw_parts(sig, sig_len) else {
            return -1;
        };
        let Ok(signature) = Sm2Signature::from_fixed_bytes(sig) else {
            return crate::fail(
                crate::CROWN_ERR_INVALID_LENGTH,
                b"invalid signature length\0",
            );
        };
        match pk.verify(msg, id, &signature) {
            Ok(()) => 1,
            Err(err) => {
                crate::ffi_error::set_last_crypto_error(&err);
                0
            }
        }
    })
}

/// `digest_id` for RSA PSS and OAEP: 0 = SHA-256, 1 = SHA-384, 2 = SHA-512.
fn rsa_digest(id: i32) -> Option<crown::envelope::HashFactory> {
    match id {
        0 => Some(EvpHash::new_sha256),
        1 => Some(EvpHash::new_sha384),
        2 => Some(EvpHash::new_sha512),
        _ => None,
    }
}

/// Generate an RSA private key.
///
/// `bits` must be even and in `2048..=8192`. That is stricter than the Rust
/// API (`512..=16384`) so the C ABI refuses historically weak moduli.
/// `e` must be odd and at least 3 (`65537` is the usual choice).
///
/// Returns an owned [`RsaKeyHandle`], or NULL on failure.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_rsa_keygen(bits: usize, e: u64) -> *mut RsaKeyHandle {
    crate::ffi_catch(move || {
        if !(2048..=8192).contains(&bits) || !bits.is_multiple_of(2) {
            crate::set_last_error(
                crate::CROWN_ERR_INVALID_ARGUMENT,
                b"rsa bits must be even and in 2048..=8192\0",
            );
            return std::ptr::null_mut();
        }
        if e < 3 || e.is_multiple_of(2) {
            crate::set_last_error(
                crate::CROWN_ERR_INVALID_ARGUMENT,
                b"rsa exponent must be odd and >= 3\0",
            );
            return std::ptr::null_mut();
        }
        match RsaPrivateKey::generate(bits, e, &mut OsRng) {
            Ok(private) => {
                let public = private.public_key().clone();
                Box::into_raw(Box::new(RsaKeyHandle {
                    public,
                    private: Some(private),
                }))
            }
            Err(err) => {
                crate::ffi_error::set_last_crypto_error(&err);
                std::ptr::null_mut()
            }
        }
    })
}

/// RSASSA-PSS over the raw message `msg` (not a precomputed digest).
///
/// `digest_id` selects the MGF and message hash. `salt_len` is the salt in
/// bytes. Output uses the query-capacity protocol and is `crown_rsa_size` bytes.
///
/// # Safety
/// `key` is a private [`RsaKeyHandle`]. `out_len` is a valid `usize*` when non-null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_rsa_sign_pss(
    key: *const RsaKeyHandle,
    digest_id: i32,
    msg: *const u8,
    msg_len: usize,
    salt_len: usize,
    out: *mut u8,
    out_len: *mut usize,
) -> i32 {
    crate::ffi_catch(move || unsafe {
        let Some(key) = ref_from_ptr(key) else {
            return -1;
        };
        let Some(private) = key.private.as_ref() else {
            return crate::fail(crate::CROWN_ERR_INVALID_KEY, b"rsa private key required\0");
        };
        let Some(hash) = rsa_digest(digest_id) else {
            return crate::fail(crate::CROWN_ERR_UNSUPPORTED, b"unsupported digest id\0");
        };
        let Some(msg) = optional_slice(msg, msg_len) else {
            return -1;
        };
        match private.sign_pss(hash, msg, salt_len, &mut OsRng) {
            Ok(sig) => {
                let sig = Zeroizing::new(sig);
                write_buffer(&sig, out, out_len)
            }
            Err(err) => {
                crate::ffi_error::set_last_crypto_error(&err);
                -1
            }
        }
    })
}

/// RSASSA-PSS verify over the raw message `msg`.
///
/// Returns 1 when valid, 0 on mismatch, -1 on error.
///
/// # Safety
/// Pointers follow null/length rules.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_rsa_verify_pss(
    key: *const RsaKeyHandle,
    digest_id: i32,
    msg: *const u8,
    msg_len: usize,
    sig: *const u8,
    sig_len: usize,
    salt_len: usize,
) -> i32 {
    crate::ffi_catch(move || unsafe {
        let Some(key) = ref_from_ptr(key) else {
            return -1;
        };
        let Some(hash) = rsa_digest(digest_id) else {
            return crate::fail(crate::CROWN_ERR_UNSUPPORTED, b"unsupported digest id\0");
        };
        let (Some(msg), Some(sig)) = (
            optional_slice(msg, msg_len),
            slice_from_raw_parts(sig, sig_len),
        ) else {
            return -1;
        };
        match key.public.verify_pss(hash, msg, sig, salt_len) {
            Ok(()) => 1,
            Err(err) => {
                crate::ffi_error::set_last_crypto_error(&err);
                if matches!(err, crown::error::CryptoError::AuthenticationFailed) {
                    0
                } else {
                    -1
                }
            }
        }
    })
}

/// RSAES-OAEP encrypt. `label` `NULL, 0` is the empty label. Query-capacity output.
///
/// # Safety
/// `key` may be public-only. `out_len` is a valid `usize*` when non-null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_rsa_encrypt_oaep(
    key: *const RsaKeyHandle,
    digest_id: i32,
    msg: *const u8,
    msg_len: usize,
    label: *const u8,
    label_len: usize,
    out: *mut u8,
    out_len: *mut usize,
) -> i32 {
    crate::ffi_catch(move || unsafe {
        let Some(key) = ref_from_ptr(key) else {
            return -1;
        };
        let Some(hash) = rsa_digest(digest_id) else {
            return crate::fail(crate::CROWN_ERR_UNSUPPORTED, b"unsupported digest id\0");
        };
        let (Some(msg), Some(label)) = (
            optional_slice(msg, msg_len),
            optional_slice(label, label_len),
        ) else {
            return -1;
        };
        match key
            .public
            .encrypt_oaep_with_label(hash, &mut OsRng, msg, label)
        {
            Ok(ct) => {
                let ct = Zeroizing::new(ct);
                write_buffer(&ct, out, out_len)
            }
            Err(err) => {
                crate::ffi_error::set_last_crypto_error(&err);
                -1
            }
        }
    })
}

/// RSAES-OAEP decrypt. Requires a private key. Query-capacity output.
///
/// # Safety
/// `out_len` is a valid `usize*` when non-null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_rsa_decrypt_oaep(
    key: *const RsaKeyHandle,
    digest_id: i32,
    ct: *const u8,
    ct_len: usize,
    label: *const u8,
    label_len: usize,
    out: *mut u8,
    out_len: *mut usize,
) -> i32 {
    crate::ffi_catch(move || unsafe {
        let Some(key) = ref_from_ptr(key) else {
            return -1;
        };
        let Some(private) = key.private.as_ref() else {
            return crate::fail(crate::CROWN_ERR_INVALID_KEY, b"rsa private key required\0");
        };
        let Some(hash) = rsa_digest(digest_id) else {
            return crate::fail(crate::CROWN_ERR_UNSUPPORTED, b"unsupported digest id\0");
        };
        let (Some(ct), Some(label)) = (
            slice_from_raw_parts(ct, ct_len),
            optional_slice(label, label_len),
        ) else {
            return -1;
        };
        match private.decrypt_oaep_with_label_blinded(hash, ct, label, &mut OsRng) {
            Ok(msg) => {
                let msg = Zeroizing::new(msg);
                write_buffer(&msg, out, out_len)
            }
            Err(err) => {
                crate::ffi_error::set_last_crypto_error(&err);
                -1
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn x25519_and_ecdsa_cabi_round_trip() {
        unsafe {
            let (mut sk1, mut pk1) = ([0u8; 32], [0u8; 32]);
            let (mut sk2, mut pk2) = ([0u8; 32], [0u8; 32]);
            assert_eq!(crown_x25519_keypair(sk1.as_mut_ptr(), pk1.as_mut_ptr()), 0);
            assert_eq!(crown_x25519_keypair(sk2.as_mut_ptr(), pk2.as_mut_ptr()), 0);

            let (mut sh1, mut sh2) = ([0u8; 32], [0u8; 32]);
            assert_eq!(
                crown_x25519(sk1.as_ptr(), pk2.as_ptr(), sh1.as_mut_ptr()),
                0
            );
            assert_eq!(
                crown_x25519(sk2.as_ptr(), pk1.as_ptr(), sh2.as_mut_ptr()),
                0
            );
            assert_eq!(sh1, sh2);

            let key = crown_ec_key_generate(0);
            assert!(!key.is_null());
            assert_eq!(crown_ec_key_curve(key), 0);

            let mut pub_point = [0u8; 65];
            let pub_len = crown_ec_key_public(key, pub_point.as_mut_ptr(), pub_point.len());
            assert_eq!(pub_len, 65);

            let digest = [0x5au8; 32];
            let mut sig = [0u8; 64];
            let sig_len = crown_ecdsa_sign_digest(
                key,
                digest.as_ptr(),
                digest.len(),
                sig.as_mut_ptr(),
                sig.len(),
            );
            assert_eq!(sig_len, 64);
            assert_eq!(
                crown_ecdsa_verify_digest(
                    0,
                    pub_point.as_ptr(),
                    pub_len,
                    digest.as_ptr(),
                    digest.len(),
                    sig.as_ptr(),
                    sig_len,
                ),
                1
            );

            sig[0] ^= 0xff;
            assert_eq!(
                crown_ecdsa_verify_digest(
                    0,
                    pub_point.as_ptr(),
                    pub_len,
                    digest.as_ptr(),
                    digest.len(),
                    sig.as_ptr(),
                    sig_len,
                ),
                0
            );

            crown_ec_key_free(key);

            let sk = EcdsaPrivateKey::generate(CurveId::P256, &mut OsRng).unwrap();
            let other = EcdsaPrivateKey::generate(CurveId::P256, &mut OsRng)
                .unwrap()
                .public_key();
            let scalar = sk.to_bytes();
            let wrong = other.to_sec1_bytes();
            assert!(crown_ec_key_new(
                0,
                scalar.as_ptr(),
                scalar.len(),
                wrong.as_ptr(),
                wrong.len(),
            )
            .is_null());
            let good = sk.public_key().to_sec1_bytes();
            let matched =
                crown_ec_key_new(0, scalar.as_ptr(), scalar.len(), good.as_ptr(), good.len());
            assert!(!matched.is_null());
            crown_ec_key_free(matched);
        }
    }

    #[test]
    fn x448_sm2_and_rsa_pss_oaep_cabi() {
        unsafe {
            let (mut a_sk, mut a_pk) = ([0u8; 56], [0u8; 56]);
            let (mut b_sk, mut b_pk) = ([0u8; 56], [0u8; 56]);
            assert_eq!(crown_x448_keypair(a_sk.as_mut_ptr(), a_pk.as_mut_ptr()), 0);
            assert_eq!(crown_x448_keypair(b_sk.as_mut_ptr(), b_pk.as_mut_ptr()), 0);
            assert_eq!(
                crown_x448_keypair(std::ptr::null_mut(), a_pk.as_mut_ptr()),
                -1
            );
            let (mut s1, mut s2) = ([0u8; 56], [0u8; 56]);
            assert_eq!(
                crown_x448_compute(a_sk.as_ptr(), b_pk.as_ptr(), s1.as_mut_ptr()),
                0
            );
            assert_eq!(
                crown_x448_compute(b_sk.as_ptr(), a_pk.as_ptr(), s2.as_mut_ptr()),
                0
            );
            assert_eq!(s1, s2);

            let (mut sm2_sk, mut sm2_pk) = ([0u8; 32], [0u8; 65]);
            assert_eq!(
                crown_sm2_keygen(sm2_sk.as_mut_ptr(), sm2_pk.as_mut_ptr()),
                0
            );
            let msg = b"sm2 cabi";
            let mut sig = [0u8; 64];
            assert_eq!(
                crown_sm2_sign(
                    sm2_sk.as_ptr(),
                    sm2_sk.len(),
                    msg.as_ptr(),
                    msg.len(),
                    std::ptr::null(),
                    0,
                    sig.as_mut_ptr(),
                ),
                0
            );
            assert_eq!(
                crown_sm2_verify(
                    sm2_pk.as_ptr(),
                    sm2_pk.len(),
                    msg.as_ptr(),
                    msg.len(),
                    std::ptr::null(),
                    0,
                    sig.as_ptr(),
                    sig.len(),
                ),
                1
            );
            let id = b"alice";
            assert_eq!(
                crown_sm2_sign(
                    sm2_sk.as_ptr(),
                    sm2_sk.len(),
                    msg.as_ptr(),
                    msg.len(),
                    id.as_ptr(),
                    id.len(),
                    sig.as_mut_ptr(),
                ),
                0
            );
            assert_eq!(
                crown_sm2_verify(
                    sm2_pk.as_ptr(),
                    sm2_pk.len(),
                    msg.as_ptr(),
                    msg.len(),
                    id.as_ptr(),
                    id.len(),
                    sig.as_ptr(),
                    sig.len(),
                ),
                1
            );
            sig[63] ^= 1;
            assert_eq!(
                crown_sm2_verify(
                    sm2_pk.as_ptr(),
                    sm2_pk.len(),
                    msg.as_ptr(),
                    msg.len(),
                    id.as_ptr(),
                    id.len(),
                    sig.as_ptr(),
                    sig.len(),
                ),
                0
            );
            assert!(crown_rsa_keygen(1024, 65537).is_null());
            assert!(crown_rsa_keygen(2047, 65537).is_null());
            assert!(crown_rsa_keygen(2048, 65536).is_null());
            let key = crown_rsa_keygen(2048, 65537);
            assert!(!key.is_null());
            assert_eq!(crown_rsa_size(key), 256);
            let raw = b"rsa pss oaep";
            let mut sig_len = 0usize;
            assert_eq!(
                crown_rsa_sign_pss(
                    key,
                    0,
                    raw.as_ptr(),
                    raw.len(),
                    32,
                    std::ptr::null_mut(),
                    &mut sig_len
                ),
                -2
            );
            assert_eq!(sig_len, 256);
            let mut rsa_sig = vec![0u8; sig_len];
            assert_eq!(
                crown_rsa_sign_pss(
                    key,
                    0,
                    raw.as_ptr(),
                    raw.len(),
                    32,
                    rsa_sig.as_mut_ptr(),
                    &mut sig_len,
                ),
                0
            );
            assert_eq!(
                crown_rsa_verify_pss(
                    key,
                    0,
                    raw.as_ptr(),
                    raw.len(),
                    rsa_sig.as_ptr(),
                    sig_len,
                    32
                ),
                1
            );
            rsa_sig[0] ^= 1;
            assert_eq!(
                crown_rsa_verify_pss(
                    key,
                    0,
                    raw.as_ptr(),
                    raw.len(),
                    rsa_sig.as_ptr(),
                    sig_len,
                    32
                ),
                0
            );
            let mut ct_len = 0usize;
            let label = b"lbl";
            assert_eq!(
                crown_rsa_encrypt_oaep(
                    key,
                    0,
                    raw.as_ptr(),
                    raw.len(),
                    label.as_ptr(),
                    label.len(),
                    std::ptr::null_mut(),
                    &mut ct_len,
                ),
                -2
            );
            let mut ct = vec![0u8; ct_len];
            assert_eq!(
                crown_rsa_encrypt_oaep(
                    key,
                    0,
                    raw.as_ptr(),
                    raw.len(),
                    label.as_ptr(),
                    label.len(),
                    ct.as_mut_ptr(),
                    &mut ct_len,
                ),
                0
            );
            let mut pt_len = 0usize;
            assert_eq!(
                crown_rsa_decrypt_oaep(
                    key,
                    0,
                    ct.as_ptr(),
                    ct_len,
                    label.as_ptr(),
                    label.len(),
                    std::ptr::null_mut(),
                    &mut pt_len,
                ),
                -2
            );
            let mut pt = vec![0xAAu8; pt_len];
            assert_eq!(
                crown_rsa_decrypt_oaep(
                    key,
                    0,
                    ct.as_ptr(),
                    ct_len,
                    label.as_ptr(),
                    label.len(),
                    pt.as_mut_ptr(),
                    &mut pt_len,
                ),
                0
            );
            assert_eq!(&pt[..pt_len], raw);
            assert_eq!(
                crown_rsa_sign_pss(
                    std::ptr::null(),
                    0,
                    raw.as_ptr(),
                    raw.len(),
                    32,
                    rsa_sig.as_mut_ptr(),
                    &mut sig_len,
                ),
                -1
            );
            crown_rsa_free(key);
        }
    }
}
