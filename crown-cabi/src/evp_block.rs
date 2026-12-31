use super::*;
use crown::hazmat::envelope::EvpBlockCipher;
use crown::legacy::envelope::EvpBlockLegacyExt;

pub struct BlockCipher(EvpBlockCipher);

macro_rules! impl_block_cipher {
    (
        basic: [$(($c_fn:ident, $evp_fn:ident)),* $(,)?],
        rounds: [$(($rc_fn:ident, $rc_evp_fn:ident)),* $(,)?] $(,)?
    ) => {
        $(
            #[unsafe(no_mangle)]
            pub unsafe extern "C" fn $c_fn(
                key: *const u8,
                key_len: usize,
                iv: *const u8,
                iv_len: usize,
            ) -> *mut Self {
crate::ffi_catch(move || {
                unsafe {
                    let key_slice = match slice_from_raw_parts(key, key_len) {
                        Some(slice) => slice,
                        None => return std::ptr::null_mut(),
                    };
                    let iv_slice = match slice_from_raw_parts(iv, iv_len) {
                        Some(slice) => slice,
                        None => return std::ptr::null_mut(),
                    };

                    match EvpBlockCipher::$evp_fn(key_slice, iv_slice) {
                        Ok(cipher) => Box::into_raw(Box::new(Self(cipher))),
                        Err(err) => { crate::set_last_crypto_error(&err); std::ptr::null_mut() },
                    }
                }
            })
}
        )*
        $(
            #[unsafe(no_mangle)]
            pub unsafe extern "C" fn $rc_fn(
                key: *const u8,
                key_len: usize,
                iv: *const u8,
                iv_len: usize,
                rounds: *const usize,
            ) -> *mut Self {
crate::ffi_catch(move || {
                unsafe {
                    let key_slice = match slice_from_raw_parts(key, key_len) {
                        Some(slice) => slice,
                        None => return std::ptr::null_mut(),
                    };
                    let iv_slice = match slice_from_raw_parts(iv, iv_len) {
                        Some(slice) => slice,
                        None => return std::ptr::null_mut(),
                    };
                    let rounds_opt = option_from_ptr(rounds);

                    match EvpBlockCipher::$rc_evp_fn(key_slice, iv_slice, rounds_opt) {
                        Ok(cipher) => Box::into_raw(Box::new(Self(cipher))),
                        Err(err) => { crate::set_last_crypto_error(&err); std::ptr::null_mut() },
                    }
                }
            })
}
        )*
    };
}

impl BlockCipher {
    impl_block_cipher!(
        basic: [
            (crown_block_cipher_new_aes_cbc, new_aes_cbc),
            (crown_block_cipher_new_aria_cbc, new_aria_cbc),
            (crown_block_cipher_new_blowfish_cbc, new_blowfish_cbc),
            (crown_block_cipher_new_cast5_cbc, new_cast5_cbc),
            (crown_block_cipher_new_des_cbc, new_des_cbc),
            (crown_block_cipher_new_tripledes_cbc, new_tripledes_cbc),
            (crown_block_cipher_new_tea_cbc, new_tea_cbc),
            (crown_block_cipher_new_twofish_cbc, new_twofish_cbc),
            (crown_block_cipher_new_xtea_cbc, new_xtea_cbc),
            (crown_block_cipher_new_idea_cbc, new_idea_cbc),
            (crown_block_cipher_new_rc6_cbc, new_rc6_cbc),
            (crown_block_cipher_new_sm4_cbc, new_sm4_cbc),
            (crown_block_cipher_new_skipjack_cbc, new_skipjack_cbc),
            (crown_block_cipher_new_kasumi_cbc, new_kasumi_cbc),
            (crown_block_cipher_new_kseed_cbc, new_kseed_cbc),
            (crown_block_cipher_new_anubis_cbc, new_anubis_cbc),
            (crown_block_cipher_new_noekeon_cbc, new_noekeon_cbc),
            (crown_block_cipher_new_khazad_cbc, new_khazad_cbc),
            (crown_block_cipher_new_serpent_cbc, new_serpent_cbc),
            (crown_block_cipher_new_desx_cbc, new_desx_cbc),
        ],
        rounds: [
            (crown_block_cipher_new_rc2_cbc, new_rc2_cbc),
            (crown_block_cipher_new_rc5_cbc, new_rc5_cbc),
            (crown_block_cipher_new_camellia_cbc, new_camellia_cbc),
            (crown_block_cipher_new_multi2_cbc, new_multi2_cbc),
        ],
    );

    /// Encrypt `inout[..pos]` in place (with PKCS#7 padding) and write the
    /// resulting ciphertext length to `*output_len`.
    ///
    /// Returns `0` on success, or `-1` on error.
    ///
    /// # Safety
    /// - `cipher` must be null or a uniquely borrowed `BlockCipher` handle.
    /// - `inout` must be valid for `inout_len` writable bytes.
    /// - `output_len` must be valid for writing a `usize`.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn crown_block_cipher_encrypt(
        cipher: *mut Self,
        inout: *mut u8,
        inout_len: usize,
        pos: usize,
        output_len: *mut usize,
    ) -> i32 {
        crate::ffi_catch(move || {
            // SAFETY: caller guarantees `cipher` is null or a valid uniquely borrowed handle.
            let Some(cipher) = (unsafe { ref_from_ptr_mut(cipher) }) else {
                return -1;
            };
            if output_len.is_null() {
                return -1;
            }

            // SAFETY: caller guarantees `inout` is valid for `inout_len` writable bytes.
            let Some(inout_slice) = (unsafe { slice_from_raw_parts_mut(inout, inout_len) }) else {
                return -1;
            };

            match cipher.0.encrypt(inout_slice, pos) {
                Ok(len) => {
                    // SAFETY: `output_len` is non-null and valid for writing `usize`.
                    unsafe { *output_len = len };
                    0
                }
                Err(err) => {
                    crate::set_last_crypto_error(&err);
                    -1
                }
            }
        })
    }

    /// Decrypt `inout` in place (stripping PKCS#7 padding) and write the
    /// plaintext length to `*output_len`.
    ///
    /// Returns `0` on success, or `-1` on error.
    ///
    /// # Safety
    /// - `cipher` must be null or a uniquely borrowed `BlockCipher` handle.
    /// - `inout` must be valid for `inout_len` writable bytes.
    /// - `output_len` must be valid for writing a `usize`.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn crown_block_cipher_decrypt(
        cipher: *mut Self,
        inout: *mut u8,
        inout_len: usize,
        output_len: *mut usize,
    ) -> i32 {
        crate::ffi_catch(move || {
            // SAFETY: caller guarantees `cipher` is null or a valid uniquely borrowed handle.
            let Some(cipher) = (unsafe { ref_from_ptr_mut(cipher) }) else {
                return -1;
            };
            if output_len.is_null() {
                return -1;
            }

            // SAFETY: caller guarantees `inout` is valid for `inout_len` writable bytes.
            let Some(inout_slice) = (unsafe { slice_from_raw_parts_mut(inout, inout_len) }) else {
                return -1;
            };

            match cipher.0.decrypt(inout_slice) {
                Ok(len) => {
                    // SAFETY: `output_len` is non-null and valid for writing `usize`.
                    unsafe { *output_len = len };
                    0
                }
                Err(err) => {
                    crate::set_last_crypto_error(&err);
                    -1
                }
            }
        })
    }

    /// Free a `BlockCipher` handle. Passing null is a no-op.
    ///
    /// # Safety
    /// `cipher` must be null or a pointer returned by `crown_block_cipher_new_*`
    /// that has not already been freed.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn crown_block_cipher_free(cipher: *mut Self) {
        crate::ffi_catch(move || {
            if !cipher.is_null() {
                // SAFETY: caller transfers unique ownership of a live `BlockCipher`.
                unsafe {
                    let _ = Box::from_raw(cipher);
                }
            }
        })
    }
}
