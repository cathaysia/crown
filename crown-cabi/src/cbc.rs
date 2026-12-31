//! Raw CBC mode without padding.
//!
//! `EvpBlockCipher` always applies PKCS#7 padding, which is wrong for
//! protocols that do their own packet padding (SSH being the canonical
//! example). These exports wrap `modes::cbc` directly so the caller sees a
//! pure streaming CBC transform that keeps its chaining state across calls.

use super::*;
use crown::error::CryptoResult;
use crown::hazmat::block::aes::Aes;
use crown::hazmat::modes::cbc::Cbc;
use crown::hazmat::modes::{BlockDecryptor, BlockEncryptor};

/// CBC chaining state, in the requested direction.
pub struct CbcHandle {
    mode: Direction,
    block_size: usize,
}

enum Direction {
    Encrypt(Box<dyn BlockEncryptor + Send + Sync>),
    Decrypt(Box<dyn BlockDecryptor + Send + Sync>),
}

fn to_encrypt<B: Cbc>(cipher: B, iv: &[u8]) -> CryptoResult<Box<dyn BlockEncryptor + Send + Sync>> {
    Ok(Box::new(cipher.to_cbc_enc(iv)?))
}

fn to_decrypt<B: Cbc>(cipher: B, iv: &[u8]) -> CryptoResult<Box<dyn BlockDecryptor + Send + Sync>> {
    Ok(Box::new(cipher.to_cbc_dec(iv)?))
}

/// Create an AES-CBC transform. `key` selects the variant (16/24/32 bytes)
/// and `iv` must be 16 bytes. `encrypt` is non-zero for the encryption
/// direction.
///
/// Returns NULL on failure.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_cbc_new_aes(
    key: *const u8,
    key_len: usize,
    iv: *const u8,
    iv_len: usize,
    encrypt: i32,
) -> *mut CbcHandle {
    crate::ffi_catch(move || {
        let (Some(key), Some(iv)) = (unsafe { slice_from_raw_parts(key, key_len) }, unsafe {
            slice_from_raw_parts(iv, iv_len)
        }) else {
            return std::ptr::null_mut();
        };
        if iv.len() != 16 {
            return std::ptr::null_mut();
        }
        let Ok(cipher) = Aes::new(key) else {
            return std::ptr::null_mut();
        };
        let mode = if encrypt != 0 {
            let Ok(enc) = to_encrypt(cipher, iv) else {
                return std::ptr::null_mut();
            };
            Direction::Encrypt(enc)
        } else {
            let Ok(dec) = to_decrypt(cipher, iv) else {
                return std::ptr::null_mut();
            };
            Direction::Decrypt(dec)
        };
        Box::into_raw(Box::new(CbcHandle {
            mode,
            block_size: 16,
        }))
    })
}

/// Release a CBC transform. NULL is ignored.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_cbc_free(c: *mut CbcHandle) {
    crate::ffi_catch(move || {
        if !c.is_null() {
            drop(unsafe { Box::from_raw(c) });
        }
    })
}

/// Block size of the transform in bytes (16 for AES).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_cbc_block_size(c: *const CbcHandle) -> usize {
    crate::ffi_catch(move || {
        if c.is_null() {
            return 0;
        }
        unsafe { (*c).block_size }
    })
}

/// Transform `len` bytes in place. `len` must be a non-zero multiple of the
/// block size; the chaining state carries over to the next call.
///
/// Returns 0 on success, -1 on failure.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_cbc_crypt(c: *mut CbcHandle, data: *mut u8, len: usize) -> i32 {
    crate::ffi_catch(move || {
        if c.is_null() || (data.is_null() && len != 0) {
            return -1;
        }
        let handle = unsafe { &mut *c };
        if len == 0 || !len.is_multiple_of(handle.block_size) {
            return -1;
        }
        let Some(buf) = (unsafe { slice_from_raw_parts_mut(data, len) }) else {
            return -1;
        };
        let result = match &mut handle.mode {
            Direction::Encrypt(m) => m.encrypt(buf),
            Direction::Decrypt(m) => m.decrypt(buf),
        };
        match result {
            Ok(()) => 0,
            Err(err) => {
                crate::set_last_crypto_error(&err);
                -1
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aes_cbc_streaming_encrypt_decrypt_round_trip_and_errors() {
        let key = [0x42u8; 16];
        let iv = [0x24u8; 16];
        let plaintext = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 0x90, 0xa0, 0xb0, 0xc0,
            0xd0, 0xe0, 0xf0, 0x01,
        ];

        unsafe {
            // Null pointer and invalid-length checks.
            assert!(crown_cbc_new_aes(std::ptr::null(), 16, iv.as_ptr(), iv.len(), 1).is_null());
            assert!(crown_cbc_new_aes(key.as_ptr(), key.len(), std::ptr::null(), 16, 1).is_null());
            assert!(crown_cbc_new_aes(key.as_ptr(), 15, iv.as_ptr(), iv.len(), 1).is_null());
            assert!(crown_cbc_new_aes(key.as_ptr(), key.len(), iv.as_ptr(), 12, 1).is_null());
            assert_eq!(crown_cbc_block_size(std::ptr::null()), 0);
            let mut dummy = [0u8; 16];
            assert_eq!(
                crown_cbc_crypt(std::ptr::null_mut(), dummy.as_mut_ptr(), 16),
                -1
            );
            crown_cbc_free(std::ptr::null_mut());

            let enc = crown_cbc_new_aes(key.as_ptr(), key.len(), iv.as_ptr(), iv.len(), 1);
            let dec = crown_cbc_new_aes(key.as_ptr(), key.len(), iv.as_ptr(), iv.len(), 0);
            assert!(!enc.is_null());
            assert!(!dec.is_null());
            assert_eq!(crown_cbc_block_size(enc), 16);
            assert_eq!(crown_cbc_block_size(dec), 16);

            let mut bad = [0u8; 15];
            assert_eq!(crown_cbc_crypt(enc, std::ptr::null_mut(), 16), -1);
            assert_eq!(crown_cbc_crypt(enc, std::ptr::null_mut(), 0), -1);
            assert_eq!(crown_cbc_crypt(enc, bad.as_mut_ptr(), bad.len()), -1);
            assert_eq!(crown_cbc_crypt(enc, bad.as_mut_ptr(), 0), -1);

            let mut buf = plaintext;
            // Encrypt in two separate 16-byte calls to verify CBC chaining across calls.
            assert_eq!(crown_cbc_crypt(enc, buf[..16].as_mut_ptr(), 16), 0);
            assert_eq!(crown_cbc_crypt(enc, buf[16..].as_mut_ptr(), 16), 0);
            assert_ne!(buf, plaintext);

            // Multi-call streaming decrypt in two separate 16-byte calls.
            let mut stream_dec_buf = buf;
            let dec_stream = crown_cbc_new_aes(key.as_ptr(), key.len(), iv.as_ptr(), iv.len(), 0);
            assert!(!dec_stream.is_null());
            assert_eq!(
                crown_cbc_crypt(dec_stream, stream_dec_buf[..16].as_mut_ptr(), 16),
                0
            );
            assert_eq!(
                crown_cbc_crypt(dec_stream, stream_dec_buf[16..].as_mut_ptr(), 16),
                0
            );
            assert_eq!(stream_dec_buf, plaintext);
            crown_cbc_free(dec_stream);

            // Decrypt in a single 32-byte call and verify exact plaintext recovery.
            assert_eq!(crown_cbc_crypt(dec, buf.as_mut_ptr(), buf.len()), 0);
            assert_eq!(buf, plaintext);

            crown_cbc_free(enc);
            crown_cbc_free(dec);

            // AES-192 and AES-256 round-trip (multi-call encrypt & decrypt).
            for key_slice in [&[0x19u8; 24][..], &[0x25u8; 32][..]] {
                let enc = crown_cbc_new_aes(
                    key_slice.as_ptr(),
                    key_slice.len(),
                    iv.as_ptr(),
                    iv.len(),
                    1,
                );
                let dec = crown_cbc_new_aes(
                    key_slice.as_ptr(),
                    key_slice.len(),
                    iv.as_ptr(),
                    iv.len(),
                    0,
                );
                assert!(!enc.is_null());
                assert!(!dec.is_null());
                assert_eq!(crown_cbc_block_size(enc), 16);

                let mut buf = plaintext;
                assert_eq!(crown_cbc_crypt(enc, buf[..16].as_mut_ptr(), 16), 0);
                assert_eq!(crown_cbc_crypt(enc, buf[16..].as_mut_ptr(), 16), 0);
                assert_ne!(buf, plaintext);

                assert_eq!(crown_cbc_crypt(dec, buf[..16].as_mut_ptr(), 16), 0);
                assert_eq!(crown_cbc_crypt(dec, buf[16..].as_mut_ptr(), 16), 0);
                assert_eq!(buf, plaintext);

                crown_cbc_free(enc);
                crown_cbc_free(dec);
            }
        }
    }

    #[test]
    fn aes_128_cbc_nist_sp_800_38a_f21_kat() {
        // NIST SP 800-38A Section F.2.1 CBC-AES128.Encrypt / F.2.2 Decrypt.
        let key: [u8; 16] = [
            0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf,
            0x4f, 0x3c,
        ];
        let iv: [u8; 16] = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f,
        ];
        let plaintext: [u8; 64] = [
            0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96, 0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93,
            0x17, 0x2a, 0xae, 0x2d, 0x8a, 0x57, 0x1e, 0x03, 0xac, 0x9c, 0x9e, 0xb7, 0x6f, 0xac,
            0x45, 0xaf, 0x8e, 0x51, 0x30, 0xc8, 0x1c, 0x46, 0xa3, 0x5c, 0xe4, 0x11, 0xe5, 0xfb,
            0xc1, 0x19, 0x1a, 0x0a, 0x52, 0xef, 0xf6, 0x9f, 0x24, 0x45, 0xdf, 0x4f, 0x9b, 0x17,
            0xad, 0x2b, 0x41, 0x7b, 0xe6, 0x6c, 0x37, 0x10,
        ];
        let expected_ciphertext: [u8; 64] = [
            0x76, 0x49, 0xab, 0xac, 0x81, 0x19, 0xb2, 0x46, 0xce, 0xe9, 0x8e, 0x9b, 0x12, 0xe9,
            0x19, 0x7d, 0x50, 0x86, 0xcb, 0x9b, 0x50, 0x72, 0x19, 0xee, 0x95, 0xdb, 0x11, 0x3a,
            0x91, 0x76, 0x78, 0xb2, 0x73, 0xbe, 0xd6, 0xb8, 0xe3, 0xc1, 0x74, 0x3b, 0x71, 0x16,
            0xe6, 0x9e, 0x22, 0x22, 0x95, 0x16, 0x3f, 0xf1, 0xca, 0xa1, 0x68, 0x1f, 0xac, 0x09,
            0x12, 0x0e, 0xca, 0x30, 0x75, 0x86, 0xe1, 0xa7,
        ];

        unsafe {
            let enc = crown_cbc_new_aes(key.as_ptr(), key.len(), iv.as_ptr(), iv.len(), 1);
            let dec = crown_cbc_new_aes(key.as_ptr(), key.len(), iv.as_ptr(), iv.len(), 0);
            assert!(!enc.is_null());
            assert!(!dec.is_null());

            let mut buf = plaintext;
            // Stream in 16 + 32 + 16 byte chunks.
            assert_eq!(crown_cbc_crypt(enc, buf[0..16].as_mut_ptr(), 16), 0);
            assert_eq!(crown_cbc_crypt(enc, buf[16..48].as_mut_ptr(), 32), 0);
            assert_eq!(crown_cbc_crypt(enc, buf[48..64].as_mut_ptr(), 16), 0);
            assert_eq!(buf, expected_ciphertext);

            // Stream decrypt in 32 + 16 + 16 byte chunks.
            assert_eq!(crown_cbc_crypt(dec, buf[0..32].as_mut_ptr(), 32), 0);
            assert_eq!(crown_cbc_crypt(dec, buf[32..48].as_mut_ptr(), 16), 0);
            assert_eq!(crown_cbc_crypt(dec, buf[48..64].as_mut_ptr(), 16), 0);
            assert_eq!(buf, plaintext);

            crown_cbc_free(enc);
            crown_cbc_free(dec);
        }
    }
}
