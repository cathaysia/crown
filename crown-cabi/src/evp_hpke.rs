//! Single-shot HPKE Base mode (RFC 9180 `SealBase` / `OpenBase`).
//!
//! Algorithm selectors are small integers, not the RFC wire identifiers:
//! - `kem_id`: 0 = X25519, 1 = P-256, 2 = P-384
//! - `kdf_id`: 0 = HKDF-SHA256, 1 = HKDF-SHA384
//! - `aead_id`: 0 = AES-128-GCM, 1 = AES-256-GCM, 2 = ChaCha20-Poly1305
//!
//! Both functions use the query-capacity protocol (`0` written, `-2` need a
//! larger buffer, `-1` error). Plaintext from `open` is held in
//! [`zeroize::Zeroizing`] until it is copied to the caller.

use zeroize::Zeroizing;

use crate::ffi_error::{fail, set_last_crypto_error, CROWN_ERR_UNSUPPORTED};
use crate::math::OsRng;
use crate::{ffi_catch, optional_slice, write_buffer, write_two_buffers};
use crown::hpke::{open, seal, AeadId, HpkeSuite, KdfId, KemId};

fn suite(kem_id: i32, kdf_id: i32, aead_id: i32) -> Result<HpkeSuite, i32> {
    let kem = match kem_id {
        0 => KemId::DhkemX25519HkdfSha256,
        1 => KemId::DhkemP256HkdfSha256,
        2 => KemId::DhkemP384HkdfSha384,
        _ => return Err(fail(CROWN_ERR_UNSUPPORTED, b"unsupported hpke kem id\0")),
    };
    let kdf = match kdf_id {
        0 => KdfId::HkdfSha256,
        1 => KdfId::HkdfSha384,
        _ => return Err(fail(CROWN_ERR_UNSUPPORTED, b"unsupported hpke kdf id\0")),
    };
    let aead = match aead_id {
        0 => AeadId::Aes128Gcm,
        1 => AeadId::Aes256Gcm,
        2 => AeadId::ChaCha20Poly1305,
        _ => return Err(fail(CROWN_ERR_UNSUPPORTED, b"unsupported hpke aead id\0")),
    };
    Ok(HpkeSuite::new(kem, kdf, aead))
}

unsafe fn input<'a>(ptr: *const u8, len: usize) -> Result<&'a [u8], i32> {
    match unsafe { optional_slice(ptr, len) } {
        Some(bytes) => Ok(bytes),
        None => Err(-1),
    }
}

/// HPKE Base-mode seal. Writes `(enc, ciphertext)` with the query protocol.
///
/// # Safety
/// Input pointers follow null/length rules (`NULL, 0` is empty info, aad, or
/// plaintext). `enc_len` and `ct_len` must be valid `usize` pointers.
#[allow(clippy::too_many_arguments)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_hpke_seal_base(
    kem_id: i32,
    kdf_id: i32,
    aead_id: i32,
    pk_r: *const u8,
    pk_r_len: usize,
    info: *const u8,
    info_len: usize,
    aad: *const u8,
    aad_len: usize,
    plaintext: *const u8,
    plaintext_len: usize,
    enc_out: *mut u8,
    enc_len: *mut usize,
    ct_out: *mut u8,
    ct_len: *mut usize,
) -> i32 {
    ffi_catch(move || unsafe {
        let Ok(suite) = suite(kem_id, kdf_id, aead_id) else {
            return -1;
        };
        let (Ok(pk_r), Ok(info), Ok(aad), Ok(plaintext)) = (
            input(pk_r, pk_r_len),
            input(info, info_len),
            input(aad, aad_len),
            input(plaintext, plaintext_len),
        ) else {
            return -1;
        };
        match seal(suite, pk_r, info, aad, plaintext, &mut OsRng) {
            Ok((enc, ciphertext)) => {
                let ciphertext = Zeroizing::new(ciphertext);
                write_two_buffers(&enc, enc_out, enc_len, &ciphertext, ct_out, ct_len)
            }
            Err(err) => {
                set_last_crypto_error(&err);
                -1
            }
        }
    })
}

/// HPKE Base-mode open. Writes the plaintext with the query protocol.
///
/// # Safety
/// Input pointers follow null/length rules. `out_len` must be a valid `usize` pointer.
#[allow(clippy::too_many_arguments)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_hpke_open_base(
    kem_id: i32,
    kdf_id: i32,
    aead_id: i32,
    enc: *const u8,
    enc_len: usize,
    sk_r: *const u8,
    sk_r_len: usize,
    info: *const u8,
    info_len: usize,
    aad: *const u8,
    aad_len: usize,
    ciphertext: *const u8,
    ciphertext_len: usize,
    out: *mut u8,
    out_len: *mut usize,
) -> i32 {
    ffi_catch(move || unsafe {
        let Ok(suite) = suite(kem_id, kdf_id, aead_id) else {
            return -1;
        };
        let (Ok(enc), Ok(sk_r), Ok(info), Ok(aad), Ok(ciphertext)) = (
            input(enc, enc_len),
            input(sk_r, sk_r_len),
            input(info, info_len),
            input(aad, aad_len),
            input(ciphertext, ciphertext_len),
        ) else {
            return -1;
        };
        match open(suite, enc, sk_r, info, aad, ciphertext) {
            Ok(plaintext) => {
                let plaintext = Zeroizing::new(plaintext);
                write_buffer(&plaintext, out, out_len)
            }
            Err(err) => {
                set_last_crypto_error(&err);
                -1
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crown::hpke::generate_key_pair;

    #[test]
    fn hpke_base_round_trip_query_and_nulls() {
        let kem = KemId::DhkemX25519HkdfSha256;
        let (sk, pk) = generate_key_pair(kem, &mut OsRng).unwrap();
        let info = b"info";
        let aad = b"aad";
        let msg = b"crown hpke";
        unsafe {
            assert_eq!(
                crown_hpke_seal_base(
                    9,
                    0,
                    0,
                    pk.as_bytes().as_ptr(),
                    pk.as_bytes().len(),
                    info.as_ptr(),
                    info.len(),
                    aad.as_ptr(),
                    aad.len(),
                    msg.as_ptr(),
                    msg.len(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                ),
                -1
            );
            let (mut enc_len, mut ct_len) = (0usize, 0usize);
            assert_eq!(
                crown_hpke_seal_base(
                    0,
                    0,
                    0,
                    pk.as_bytes().as_ptr(),
                    pk.as_bytes().len(),
                    info.as_ptr(),
                    info.len(),
                    aad.as_ptr(),
                    aad.len(),
                    msg.as_ptr(),
                    msg.len(),
                    std::ptr::null_mut(),
                    &mut enc_len,
                    std::ptr::null_mut(),
                    &mut ct_len,
                ),
                -2
            );
            assert_eq!(enc_len, 32);
            assert!(ct_len > msg.len());
            let mut enc = vec![0u8; enc_len];
            let mut ct = vec![0u8; ct_len];
            assert_eq!(
                crown_hpke_seal_base(
                    0,
                    0,
                    2,
                    pk.as_bytes().as_ptr(),
                    pk.as_bytes().len(),
                    info.as_ptr(),
                    info.len(),
                    aad.as_ptr(),
                    aad.len(),
                    msg.as_ptr(),
                    msg.len(),
                    enc.as_mut_ptr(),
                    &mut enc_len,
                    ct.as_mut_ptr(),
                    &mut ct_len,
                ),
                0
            );
            let mut out_len = 0usize;
            assert_eq!(
                crown_hpke_open_base(
                    0,
                    0,
                    2,
                    enc.as_ptr(),
                    enc_len,
                    sk.as_bytes().as_ptr(),
                    sk.as_bytes().len(),
                    info.as_ptr(),
                    info.len(),
                    aad.as_ptr(),
                    aad.len(),
                    ct.as_ptr(),
                    ct_len,
                    std::ptr::null_mut(),
                    &mut out_len,
                ),
                -2
            );
            assert_eq!(out_len, msg.len());
            let mut out = vec![0u8; out_len];
            assert_eq!(
                crown_hpke_open_base(
                    0,
                    0,
                    2,
                    enc.as_ptr(),
                    enc_len,
                    sk.as_bytes().as_ptr(),
                    sk.as_bytes().len(),
                    info.as_ptr(),
                    info.len(),
                    aad.as_ptr(),
                    aad.len(),
                    ct.as_ptr(),
                    ct_len,
                    out.as_mut_ptr(),
                    &mut out_len,
                ),
                0
            );
            assert_eq!(out, msg);
            ct[0] ^= 0x01;
            assert_eq!(
                crown_hpke_open_base(
                    0,
                    0,
                    2,
                    enc.as_ptr(),
                    enc_len,
                    sk.as_bytes().as_ptr(),
                    sk.as_bytes().len(),
                    info.as_ptr(),
                    info.len(),
                    aad.as_ptr(),
                    aad.len(),
                    ct.as_ptr(),
                    ct_len,
                    out.as_mut_ptr(),
                    &mut out_len,
                ),
                -1
            );
        }
    }
}
