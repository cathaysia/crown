use super::*;
use zeroize::Zeroize;

/// Hand `v` to the caller.
///
/// An empty buffer is returned as `(NULL, 0)` so `crown_free_buf(NULL, 0)` is a no-op.
///
/// # Safety
/// `out_len`, when non-null, must be aligned and valid for writing a `usize`
/// (checked via [`ref_from_ptr_mut`]).
unsafe fn out_vec(v: Vec<u8>, out_len: *mut usize) -> *mut u8 {
    if v.is_empty() {
        // SAFETY: null and misaligned `out_len` are rejected and left untouched.
        if let Some(out_len) = unsafe { ref_from_ptr_mut(out_len) } {
            *out_len = 0;
        }
        return std::ptr::null_mut();
    }
    // SAFETY: null and misaligned `out_len` are rejected and left untouched.
    if let Some(out_len) = unsafe { ref_from_ptr_mut(out_len) } {
        *out_len = v.len();
    }
    let mut b = v.into_boxed_slice();
    let ptr = b.as_mut_ptr();
    std::mem::forget(b);
    ptr
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_aes_key_wrap(
    key: *const u8,
    key_len: usize,
    pt: *const u8,
    pt_len: usize,
    out_len: *mut usize,
) -> *mut u8 {
    crate::ffi_catch(move || unsafe {
        let key = match slice_from_raw_parts(key, key_len) {
            Some(s) => s,
            None => return std::ptr::null_mut(),
        };
        let pt = match slice_from_raw_parts(pt, pt_len) {
            Some(s) => s,
            None => return std::ptr::null_mut(),
        };
        match crown::hazmat::envelope::aes_key_wrap(key, pt) {
            Ok(v) => out_vec(v, out_len),
            Err(err) => {
                crate::set_last_crypto_error(&err);
                std::ptr::null_mut()
            }
        }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_aes_key_unwrap(
    key: *const u8,
    key_len: usize,
    ct: *const u8,
    ct_len: usize,
    out_len: *mut usize,
) -> *mut u8 {
    crate::ffi_catch(move || unsafe {
        let key = match slice_from_raw_parts(key, key_len) {
            Some(s) => s,
            None => return std::ptr::null_mut(),
        };
        let ct = match slice_from_raw_parts(ct, ct_len) {
            Some(s) => s,
            None => return std::ptr::null_mut(),
        };
        match crown::hazmat::envelope::aes_key_unwrap(key, ct) {
            Ok(v) => out_vec(v, out_len),
            Err(err) => {
                crate::set_last_crypto_error(&err);
                std::ptr::null_mut()
            }
        }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_aes_key_wrap_padded(
    key: *const u8,
    key_len: usize,
    pt: *const u8,
    pt_len: usize,
    out_len: *mut usize,
) -> *mut u8 {
    crate::ffi_catch(move || unsafe {
        let key = match slice_from_raw_parts(key, key_len) {
            Some(s) => s,
            None => return std::ptr::null_mut(),
        };
        let pt = match slice_from_raw_parts(pt, pt_len) {
            Some(s) => s,
            None => return std::ptr::null_mut(),
        };
        match crown::hazmat::envelope::aes_key_wrap_padded(key, pt) {
            Ok(v) => out_vec(v, out_len),
            Err(err) => {
                crate::set_last_crypto_error(&err);
                std::ptr::null_mut()
            }
        }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_aes_key_unwrap_padded(
    key: *const u8,
    key_len: usize,
    ct: *const u8,
    ct_len: usize,
    out_len: *mut usize,
) -> *mut u8 {
    crate::ffi_catch(move || unsafe {
        let key = match slice_from_raw_parts(key, key_len) {
            Some(s) => s,
            None => return std::ptr::null_mut(),
        };
        let ct = match slice_from_raw_parts(ct, ct_len) {
            Some(s) => s,
            None => return std::ptr::null_mut(),
        };
        match crown::hazmat::envelope::aes_key_unwrap_padded(key, ct) {
            Ok(v) => out_vec(v, out_len),
            Err(err) => {
                crate::set_last_crypto_error(&err);
                std::ptr::null_mut()
            }
        }
    })
}

/// FF1 decimal encrypt. Returns a newly allocated ASCII string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_ff1_encrypt_decimal(
    key: *const u8,
    key_len: usize,
    tweak: *const u8,
    tweak_len: usize,
    input: *const u8,
    input_len: usize,
    out_len: *mut usize,
) -> *mut u8 {
    crate::ffi_catch(move || unsafe {
        let key = match slice_from_raw_parts(key, key_len) {
            Some(s) => s,
            None => return std::ptr::null_mut(),
        };
        let tweak = match slice_from_raw_parts(tweak, tweak_len) {
            Some(s) => s,
            None => return std::ptr::null_mut(),
        };
        let raw = match slice_from_raw_parts(input, input_len) {
            Some(s) => s,
            None => return std::ptr::null_mut(),
        };
        let s = match std::str::from_utf8(raw) {
            Ok(s) => s,
            Err(err) => {
                crate::set_last_crypto_error(&crown::error::CryptoError::from(err));
                return std::ptr::null_mut();
            }
        };
        match crown::hazmat::envelope::ff1_encrypt_decimal(key, tweak, s) {
            Ok(v) => out_vec(v.into_bytes(), out_len),
            Err(err) => {
                crate::set_last_crypto_error(&err);
                std::ptr::null_mut()
            }
        }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_ff1_decrypt_decimal(
    key: *const u8,
    key_len: usize,
    tweak: *const u8,
    tweak_len: usize,
    input: *const u8,
    input_len: usize,
    out_len: *mut usize,
) -> *mut u8 {
    crate::ffi_catch(move || unsafe {
        let key = match slice_from_raw_parts(key, key_len) {
            Some(s) => s,
            None => return std::ptr::null_mut(),
        };
        let tweak = match slice_from_raw_parts(tweak, tweak_len) {
            Some(s) => s,
            None => return std::ptr::null_mut(),
        };
        let raw = match slice_from_raw_parts(input, input_len) {
            Some(s) => s,
            None => return std::ptr::null_mut(),
        };
        let s = match std::str::from_utf8(raw) {
            Ok(s) => s,
            Err(err) => {
                crate::set_last_crypto_error(&crown::error::CryptoError::from(err));
                return std::ptr::null_mut();
            }
        };
        match crown::hazmat::envelope::ff1_decrypt_decimal(key, tweak, s) {
            Ok(v) => out_vec(v.into_bytes(), out_len),
            Err(err) => {
                crate::set_last_crypto_error(&err);
                std::ptr::null_mut()
            }
        }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_free_buf(p: *mut u8, len: usize) {
    crate::ffi_catch(move || {
        if p.is_null() || len == 0 || len > isize::MAX as usize {
            return;
        }
        // SAFETY: `p` was allocated by `out_vec` with length and capacity `len`.
        unsafe {
            let mut buf = Vec::from_raw_parts(p, len, len);
            buf.zeroize();
            drop(buf);
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_out_vec_is_null_and_free_is_noop() {
        unsafe {
            let mut len = 99usize;
            let ptr = out_vec(Vec::new(), &mut len);
            assert!(ptr.is_null());
            assert_eq!(len, 0);
            crown_free_buf(ptr, len);
            crown_free_buf(std::ptr::null_mut(), 0);
            crown_free_buf(std::ptr::null_mut(), 4);
            crown_free_buf(std::ptr::null_mut(), isize::MAX as usize + 1);
        }
    }

    #[test]
    fn out_vec_round_trip_and_misaligned_length_is_ignored() {
        unsafe {
            let mut len = 0usize;
            let ptr = out_vec(vec![1, 2, 3], &mut len);
            assert_eq!(len, 3);
            assert_eq!(std::slice::from_raw_parts(ptr, len), &[1, 2, 3]);
            crown_free_buf(ptr, len);

            let mut storage = [0u8; 32];
            let misaligned = storage.as_mut_ptr().wrapping_add(1) as *mut usize;
            assert!(!misaligned.is_aligned());
            let ptr = out_vec(vec![9], misaligned);
            assert!(!ptr.is_null());
            assert_eq!(*ptr, 9);
            crown_free_buf(ptr, 1);
        }
    }
}
