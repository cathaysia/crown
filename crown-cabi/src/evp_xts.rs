use super::*;
use crown::hazmat::envelope::EvpXts;

pub struct Xts(EvpXts);

impl Xts {
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn crown_xts_new_aes(key: *const u8, key_len: usize) -> *mut Self {
        crate::ffi_catch(move || unsafe {
            let key_slice = match slice_from_raw_parts(key, key_len) {
                Some(s) => s,
                None => return std::ptr::null_mut(),
            };
            match EvpXts::new_aes_xts(key_slice) {
                Ok(x) => Box::into_raw(Box::new(Self(x))),
                Err(err) => {
                    crate::set_last_crypto_error(&err);
                    std::ptr::null_mut()
                }
            }
        })
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn crown_xts_new_sm4_gb(key: *const u8, key_len: usize) -> *mut Self {
        crate::ffi_catch(move || unsafe {
            let key_slice = match slice_from_raw_parts(key, key_len) {
                Some(s) => s,
                None => return std::ptr::null_mut(),
            };
            match EvpXts::new_sm4_xts_gb(key_slice) {
                Ok(x) => Box::into_raw(Box::new(Self(x))),
                Err(err) => {
                    crate::set_last_crypto_error(&err);
                    std::ptr::null_mut()
                }
            }
        })
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn crown_xts_new_sm4(key: *const u8, key_len: usize) -> *mut Self {
        crate::ffi_catch(move || unsafe {
            let key_slice = match slice_from_raw_parts(key, key_len) {
                Some(s) => s,
                None => return std::ptr::null_mut(),
            };
            match EvpXts::new_sm4_xts(key_slice) {
                Ok(x) => Box::into_raw(Box::new(Self(x))),
                Err(err) => {
                    crate::set_last_crypto_error(&err);
                    std::ptr::null_mut()
                }
            }
        })
    }

    /// Encrypt `data[..data_len]` in place using XTS mode with `tweak[..tweak_len]`.
    ///
    /// Returns `0` on success, or `-1` on error.
    ///
    /// # Safety
    /// - `xts` must be null or a valid `Xts` handle.
    /// - `tweak` must be valid for `tweak_len` readable bytes.
    /// - `data` must be valid for `data_len` writable bytes.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn crown_xts_encrypt(
        xts: *const Self,
        tweak: *const u8,
        tweak_len: usize,
        data: *mut u8,
        data_len: usize,
    ) -> i32 {
        crate::ffi_catch(move || {
            // SAFETY: caller guarantees `xts`, `tweak`, and `data` are valid for their lengths.
            let Some(xts) = (unsafe { ref_from_ptr(xts) }) else {
                return -1;
            };
            let Some(tweak) = (unsafe { slice_from_raw_parts(tweak, tweak_len) }) else {
                return -1;
            };
            let Some(data) = (unsafe { slice_from_raw_parts_mut(data, data_len) }) else {
                return -1;
            };
            match xts.0.encrypt(tweak, data) {
                Ok(()) => 0,
                Err(err) => {
                    crate::set_last_crypto_error(&err);
                    -1
                }
            }
        })
    }

    /// Decrypt `data[..data_len]` in place using XTS mode with `tweak[..tweak_len]`.
    ///
    /// Returns `0` on success, or `-1` on error.
    ///
    /// # Safety
    /// - `xts` must be null or a valid `Xts` handle.
    /// - `tweak` must be valid for `tweak_len` readable bytes.
    /// - `data` must be valid for `data_len` writable bytes.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn crown_xts_decrypt(
        xts: *const Self,
        tweak: *const u8,
        tweak_len: usize,
        data: *mut u8,
        data_len: usize,
    ) -> i32 {
        crate::ffi_catch(move || {
            // SAFETY: caller guarantees `xts`, `tweak`, and `data` are valid for their lengths.
            let Some(xts) = (unsafe { ref_from_ptr(xts) }) else {
                return -1;
            };
            let Some(tweak) = (unsafe { slice_from_raw_parts(tweak, tweak_len) }) else {
                return -1;
            };
            let Some(data) = (unsafe { slice_from_raw_parts_mut(data, data_len) }) else {
                return -1;
            };
            match xts.0.decrypt(tweak, data) {
                Ok(()) => 0,
                Err(err) => {
                    crate::set_last_crypto_error(&err);
                    -1
                }
            }
        })
    }

    /// Free an `Xts` handle. Passing null is a no-op.
    ///
    /// # Safety
    /// `this` must be null or a pointer returned by `crown_xts_new_*` that has not
    /// already been freed.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn crown_xts_free(this: *mut Self) {
        crate::ffi_catch(move || {
            if !this.is_null() {
                // SAFETY: caller transfers unique ownership of a live `Xts`.
                unsafe { drop(Box::from_raw(this)) };
            }
        })
    }
}
