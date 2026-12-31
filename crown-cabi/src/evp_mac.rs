use super::*;
use crown::core::Update;
use crown::envelope::EvpMac;
use crown::hazmat::envelope::EvpMacHazmatExt;

pub struct Mac {
    inner: Option<EvpMac>,
    output_len: usize,
}

impl Mac {
    fn boxed(inner: EvpMac, output_len: usize) -> *mut Self {
        Box::into_raw(Box::new(Self {
            inner: Some(inner),
            output_len,
        }))
    }

    /// Create a SipHash-2-4 MAC handle (`key_len == 16`, `output_len` 8 or 16).
    ///
    /// # Safety
    /// `key` must be valid for `key_len` readable bytes.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn crown_mac_new_siphash(
        key: *const u8,
        key_len: usize,
        output_len: usize,
    ) -> *mut Self {
        crate::ffi_catch(move || {
            // SAFETY: caller guarantees `key` is valid for `key_len` readable bytes.
            let Some(key) = (unsafe { slice_from_raw_parts(key, key_len) }) else {
                return std::ptr::null_mut();
            };
            match EvpMac::new_siphash(key, output_len) {
                Ok(m) => Self::boxed(m, output_len),
                Err(err) => {
                    crate::set_last_crypto_error(&err);
                    std::ptr::null_mut()
                }
            }
        })
    }

    /// Create a KMAC128 MAC handle with optional customization string `custom`.
    ///
    /// # Safety
    /// - `key` must be valid for `key_len` readable bytes.
    /// - `custom` must be valid for `custom_len` readable bytes (or null when `custom_len == 0`).
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn crown_mac_new_kmac128(
        key: *const u8,
        key_len: usize,
        custom: *const u8,
        custom_len: usize,
        output_len: usize,
    ) -> *mut Self {
        crate::ffi_catch(move || {
            if output_len > i32::MAX as usize {
                return std::ptr::null_mut();
            }
            // SAFETY: caller guarantees `key` and `custom` are valid for their lengths.
            let Some(key) = (unsafe { slice_from_raw_parts(key, key_len) }) else {
                return std::ptr::null_mut();
            };
            let Some(custom) = (unsafe { optional_slice(custom, custom_len) }) else {
                return std::ptr::null_mut();
            };
            match EvpMac::new_kmac128(key, custom, output_len) {
                Ok(m) => Self::boxed(m, output_len),
                Err(err) => {
                    crate::set_last_crypto_error(&err);
                    std::ptr::null_mut()
                }
            }
        })
    }

    /// Create a KMAC256 MAC handle with optional customization string `custom`.
    ///
    /// # Safety
    /// - `key` must be valid for `key_len` readable bytes.
    /// - `custom` must be valid for `custom_len` readable bytes (or null when `custom_len == 0`).
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn crown_mac_new_kmac256(
        key: *const u8,
        key_len: usize,
        custom: *const u8,
        custom_len: usize,
        output_len: usize,
    ) -> *mut Self {
        crate::ffi_catch(move || {
            if output_len > i32::MAX as usize {
                return std::ptr::null_mut();
            }
            // SAFETY: caller guarantees `key` and `custom` are valid for their lengths.
            let Some(key) = (unsafe { slice_from_raw_parts(key, key_len) }) else {
                return std::ptr::null_mut();
            };
            let Some(custom) = (unsafe { optional_slice(custom, custom_len) }) else {
                return std::ptr::null_mut();
            };
            match EvpMac::new_kmac256(key, custom, output_len) {
                Ok(m) => Self::boxed(m, output_len),
                Err(err) => {
                    crate::set_last_crypto_error(&err);
                    std::ptr::null_mut()
                }
            }
        })
    }

    /// Create an AES-CMAC handle (16-byte tag).
    ///
    /// # Safety
    /// `key` must be valid for `key_len` readable bytes.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn crown_mac_new_cmac_aes(key: *const u8, key_len: usize) -> *mut Self {
        crate::ffi_catch(move || {
            // SAFETY: caller guarantees `key` is valid for `key_len` readable bytes.
            let Some(key) = (unsafe { slice_from_raw_parts(key, key_len) }) else {
                return std::ptr::null_mut();
            };
            match EvpMac::new_cmac_aes(key) {
                Ok(m) => Self::boxed(m, 16),
                Err(err) => {
                    crate::set_last_crypto_error(&err);
                    std::ptr::null_mut()
                }
            }
        })
    }

    /// Create an AES-GMAC handle (12-byte IV, 16-byte tag).
    ///
    /// # Safety
    /// `key` and `iv` must be valid for `key_len` and `iv_len` readable bytes.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn crown_mac_new_gmac_aes(
        key: *const u8,
        key_len: usize,
        iv: *const u8,
        iv_len: usize,
    ) -> *mut Self {
        crate::ffi_catch(move || {
            // SAFETY: caller guarantees `key` and `iv` are valid for their lengths.
            let Some(key) = (unsafe { slice_from_raw_parts(key, key_len) }) else {
                return std::ptr::null_mut();
            };
            let Some(iv) = (unsafe { slice_from_raw_parts(iv, iv_len) }) else {
                return std::ptr::null_mut();
            };
            match EvpMac::new_gmac_aes(key, iv) {
                Ok(m) => Self::boxed(m, 16),
                Err(err) => {
                    crate::set_last_crypto_error(&err);
                    std::ptr::null_mut()
                }
            }
        })
    }

    /// Absorb `data[..len]` into the MAC state. Null `mac` or invalid `(NULL, len > 0)`
    /// inputs are ignored without modifying state.
    ///
    /// # Safety
    /// - `mac` must be null or a uniquely borrowed `Mac` handle.
    /// - `data` must be valid for `len` readable bytes (or null when `len == 0`).
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn crown_mac_write(mac: *mut Self, data: *const u8, len: usize) {
        crate::ffi_catch(move || {
            // SAFETY: caller guarantees `mac` is null or a valid uniquely borrowed handle,
            // and `data` is valid for `len` readable bytes when non-null.
            let Some(mac) = (unsafe { ref_from_ptr_mut(mac) }) else {
                return;
            };
            let Some(slice) = (unsafe { optional_slice(data, len) }) else {
                return;
            };
            if let Some(inner) = mac.inner.as_mut() {
                inner.update(slice);
            }
        })
    }

    /// Finalize the MAC and write the tag into `out[..out_len]`.
    ///
    /// Returns the tag length on success, or `-1` on error. If `out` is null or
    /// `out_len` is smaller than the MAC's output size, returns `-1` without
    /// consuming the MAC state so the caller may retry with a larger buffer.
    ///
    /// # Safety
    /// - `mac` must be null or a uniquely borrowed `Mac` handle.
    /// - `out` must be valid for `out_len` writable bytes.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn crown_mac_sum(mac: *mut Self, out: *mut u8, out_len: usize) -> i32 {
        crate::ffi_catch(move || {
            // SAFETY: caller guarantees `mac` is null or a valid uniquely borrowed handle.
            let Some(mac) = (unsafe { ref_from_ptr_mut(mac) }) else {
                return -1;
            };
            // Check output capacity before consuming `mac.inner`.
            if out.is_null() || out_len < mac.output_len || mac.output_len > i32::MAX as usize {
                return -1;
            }
            let Some(inner) = mac.inner.take() else {
                return -1;
            };
            let tag = inner.finalize();
            if out_len < tag.len() || tag.len() > i32::MAX as usize {
                return -1;
            }
            // SAFETY: `out` is non-null and caller guarantees at least `out_len >= tag.len()` writable bytes.
            unsafe {
                std::ptr::copy_nonoverlapping(tag.as_ptr(), out, tag.len());
            }
            tag.len() as i32
        })
    }

    /// Free a `Mac` handle. Passing null is a no-op.
    ///
    /// # Safety
    /// `this` must be null or a pointer returned by `crown_mac_new_*` that has not
    /// already been freed.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn crown_mac_free(this: *mut Self) {
        crate::ffi_catch(move || {
            if !this.is_null() {
                // SAFETY: caller transfers unique ownership of a live `Mac`.
                unsafe { drop(Box::from_raw(this)) };
            }
        })
    }
}
