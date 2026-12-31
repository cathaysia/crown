use super::*;
use crown::hazmat::envelope::EvpStreamCipher;
use crown::legacy::envelope::EvpStreamLegacyExt;

pub struct StreamCipher(EvpStreamCipher);

macro_rules! impl_stream_cipher {
    (
        basic: [$(($c_cfb:ident, $evp_cfb:ident, $c_ctr:ident, $evp_ctr:ident, $c_ofb:ident, $evp_ofb:ident)),* $(,)?],
        rounds: [$(($rc_cfb:ident, $revp_cfb:ident, $rc_ctr:ident, $revp_ctr:ident, $rc_ofb:ident, $revp_ofb:ident)),* $(,)?],
        special: [$($special:ident),* $(,)?] $(,)?
    ) => {
        $(
            #[unsafe(no_mangle)]
            pub unsafe extern "C" fn $c_cfb(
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

                    match EvpStreamCipher::$evp_cfb(key_slice, iv_slice) {
                        Ok(cipher) => Box::into_raw(Box::new(Self(cipher))),
                        Err(err) => { crate::set_last_crypto_error(&err); std::ptr::null_mut() },
                    }
                }
            })
}

            #[unsafe(no_mangle)]
            pub unsafe extern "C" fn $c_ctr(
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

                    match EvpStreamCipher::$evp_ctr(key_slice, iv_slice) {
                        Ok(cipher) => Box::into_raw(Box::new(Self(cipher))),
                        Err(err) => { crate::set_last_crypto_error(&err); std::ptr::null_mut() },
                    }
                }
            })
}

            #[unsafe(no_mangle)]
            pub unsafe extern "C" fn $c_ofb(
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

                    match EvpStreamCipher::$evp_ofb(key_slice, iv_slice) {
                        Ok(cipher) => Box::into_raw(Box::new(Self(cipher))),
                        Err(err) => { crate::set_last_crypto_error(&err); std::ptr::null_mut() },
                    }
                }
            })
}
        )*
        $(
            #[unsafe(no_mangle)]
            pub unsafe extern "C" fn $rc_cfb(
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

                    match EvpStreamCipher::$revp_cfb(key_slice, iv_slice, rounds_opt) {
                        Ok(cipher) => Box::into_raw(Box::new(Self(cipher))),
                        Err(err) => { crate::set_last_crypto_error(&err); std::ptr::null_mut() },
                    }
                }
            })
}

            #[unsafe(no_mangle)]
            pub unsafe extern "C" fn $rc_ctr(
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

                    match EvpStreamCipher::$revp_ctr(key_slice, iv_slice, rounds_opt) {
                        Ok(cipher) => Box::into_raw(Box::new(Self(cipher))),
                        Err(err) => { crate::set_last_crypto_error(&err); std::ptr::null_mut() },
                    }
                }
            })
}

            #[unsafe(no_mangle)]
            pub unsafe extern "C" fn $rc_ofb(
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

                    match EvpStreamCipher::$revp_ofb(key_slice, iv_slice, rounds_opt) {
                        Ok(cipher) => Box::into_raw(Box::new(Self(cipher))),
                        Err(err) => { crate::set_last_crypto_error(&err); std::ptr::null_mut() },
                    }
                }
            })
}
        )*
        $(
            impl_stream_cipher!(@special $special);
        )*
    };
    (@special rc4) => {
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn crown_stream_cipher_new_rc4(key: *const u8, key_len: usize) -> *mut Self {
crate::ffi_catch(move || {
            unsafe {
                let key_slice = match slice_from_raw_parts(key, key_len) {
                    Some(slice) => slice,
                    None => return std::ptr::null_mut(),
                };

                match EvpStreamCipher::new_rc4(key_slice) {
                    Ok(cipher) => Box::into_raw(Box::new(Self(cipher))),
                    Err(err) => { crate::set_last_crypto_error(&err); std::ptr::null_mut() },
                }
            }
        })
}
    };
    (@special salsa20) => {
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn crown_stream_cipher_new_salsa20(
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

                match EvpStreamCipher::new_salsa20(key_slice, iv_slice) {
                    Ok(cipher) => Box::into_raw(Box::new(Self(cipher))),
                    Err(err) => { crate::set_last_crypto_error(&err); std::ptr::null_mut() },
                }
            }
        })
}
    };
    (@special chacha20) => {
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn crown_stream_cipher_new_chacha20(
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

                match EvpStreamCipher::new_chacha20(key_slice, iv_slice) {
                    Ok(cipher) => Box::into_raw(Box::new(Self(cipher))),
                    Err(err) => { crate::set_last_crypto_error(&err); std::ptr::null_mut() },
                }
            }
        })
}
    };
    (@special rabbit) => {
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn crown_stream_cipher_new_rabbit(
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

                match EvpStreamCipher::new_rabbit(key_slice, iv_slice) {
                    Ok(cipher) => Box::into_raw(Box::new(Self(cipher))),
                    Err(err) => { crate::set_last_crypto_error(&err); std::ptr::null_mut() },
                }
            }
        })
}
    };
    (@special sosemanuk) => {
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn crown_stream_cipher_new_sosemanuk(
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

                match EvpStreamCipher::new_sosemanuk(key_slice, iv_slice) {
                    Ok(cipher) => Box::into_raw(Box::new(Self(cipher))),
                    Err(err) => { crate::set_last_crypto_error(&err); std::ptr::null_mut() },
                }
            }
        })
}
    };
    (@special sober128) => {
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn crown_stream_cipher_new_sober128(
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

                match EvpStreamCipher::new_sober128(key_slice, iv_slice) {
                    Ok(cipher) => Box::into_raw(Box::new(Self(cipher))),
                    Err(err) => { crate::set_last_crypto_error(&err); std::ptr::null_mut() },
                }
            }
        })
}
    };
}

impl StreamCipher {
    impl_stream_cipher!(
        basic: [
            (crown_stream_cipher_new_aes_cfb, new_aes_cfb, crown_stream_cipher_new_aes_ctr, new_aes_ctr, crown_stream_cipher_new_aes_ofb, new_aes_ofb),
            (crown_stream_cipher_new_aria_cfb, new_aria_cfb, crown_stream_cipher_new_aria_ctr, new_aria_ctr, crown_stream_cipher_new_aria_ofb, new_aria_ofb),
            (crown_stream_cipher_new_blowfish_cfb, new_blowfish_cfb, crown_stream_cipher_new_blowfish_ctr, new_blowfish_ctr, crown_stream_cipher_new_blowfish_ofb, new_blowfish_ofb),
            (crown_stream_cipher_new_cast5_cfb, new_cast5_cfb, crown_stream_cipher_new_cast5_ctr, new_cast5_ctr, crown_stream_cipher_new_cast5_ofb, new_cast5_ofb),
            (crown_stream_cipher_new_des_cfb, new_des_cfb, crown_stream_cipher_new_des_ctr, new_des_ctr, crown_stream_cipher_new_des_ofb, new_des_ofb),
            (crown_stream_cipher_new_tripledes_cfb, new_tripledes_cfb, crown_stream_cipher_new_tripledes_ctr, new_tripledes_ctr, crown_stream_cipher_new_tripledes_ofb, new_tripledes_ofb),
            (crown_stream_cipher_new_tea_cfb, new_tea_cfb, crown_stream_cipher_new_tea_ctr, new_tea_ctr, crown_stream_cipher_new_tea_ofb, new_tea_ofb),
            (crown_stream_cipher_new_twofish_cfb, new_twofish_cfb, crown_stream_cipher_new_twofish_ctr, new_twofish_ctr, crown_stream_cipher_new_twofish_ofb, new_twofish_ofb),
            (crown_stream_cipher_new_xtea_cfb, new_xtea_cfb, crown_stream_cipher_new_xtea_ctr, new_xtea_ctr, crown_stream_cipher_new_xtea_ofb, new_xtea_ofb),
            (crown_stream_cipher_new_idea_cfb, new_idea_cfb, crown_stream_cipher_new_idea_ctr, new_idea_ctr, crown_stream_cipher_new_idea_ofb, new_idea_ofb),
            (crown_stream_cipher_new_rc6_cfb, new_rc6_cfb, crown_stream_cipher_new_rc6_ctr, new_rc6_ctr, crown_stream_cipher_new_rc6_ofb, new_rc6_ofb),
            (crown_stream_cipher_new_sm4_cfb, new_sm4_cfb, crown_stream_cipher_new_sm4_ctr, new_sm4_ctr, crown_stream_cipher_new_sm4_ofb, new_sm4_ofb),
            (crown_stream_cipher_new_skipjack_cfb, new_skipjack_cfb, crown_stream_cipher_new_skipjack_ctr, new_skipjack_ctr, crown_stream_cipher_new_skipjack_ofb, new_skipjack_ofb),
            (crown_stream_cipher_new_kasumi_cfb, new_kasumi_cfb, crown_stream_cipher_new_kasumi_ctr, new_kasumi_ctr, crown_stream_cipher_new_kasumi_ofb, new_kasumi_ofb),
            (crown_stream_cipher_new_kseed_cfb, new_kseed_cfb, crown_stream_cipher_new_kseed_ctr, new_kseed_ctr, crown_stream_cipher_new_kseed_ofb, new_kseed_ofb),
            (crown_stream_cipher_new_anubis_cfb, new_anubis_cfb, crown_stream_cipher_new_anubis_ctr, new_anubis_ctr, crown_stream_cipher_new_anubis_ofb, new_anubis_ofb),
            (crown_stream_cipher_new_noekeon_cfb, new_noekeon_cfb, crown_stream_cipher_new_noekeon_ctr, new_noekeon_ctr, crown_stream_cipher_new_noekeon_ofb, new_noekeon_ofb),
            (crown_stream_cipher_new_khazad_cfb, new_khazad_cfb, crown_stream_cipher_new_khazad_ctr, new_khazad_ctr, crown_stream_cipher_new_khazad_ofb, new_khazad_ofb),
            (crown_stream_cipher_new_serpent_cfb, new_serpent_cfb, crown_stream_cipher_new_serpent_ctr, new_serpent_ctr, crown_stream_cipher_new_serpent_ofb, new_serpent_ofb),
        ],
        rounds: [
            (crown_stream_cipher_new_rc2_cfb, new_rc2_cfb, crown_stream_cipher_new_rc2_ctr, new_rc2_ctr, crown_stream_cipher_new_rc2_ofb, new_rc2_ofb),
            (crown_stream_cipher_new_rc5_cfb, new_rc5_cfb, crown_stream_cipher_new_rc5_ctr, new_rc5_ctr, crown_stream_cipher_new_rc5_ofb, new_rc5_ofb),
            (crown_stream_cipher_new_camellia_cfb, new_camellia_cfb, crown_stream_cipher_new_camellia_ctr, new_camellia_ctr, crown_stream_cipher_new_camellia_ofb, new_camellia_ofb),
            (crown_stream_cipher_new_multi2_cfb, new_multi2_cfb, crown_stream_cipher_new_multi2_ctr, new_multi2_ctr, crown_stream_cipher_new_multi2_ofb, new_multi2_ofb),
        ],
        special: [rc4, salsa20, chacha20, rabbit, sosemanuk, sober128],
    );

    /// Encrypt `inout[..len]` in place.
    ///
    /// Returns `0` on success, or `-1` on error (including null `cipher` or
    /// `(NULL, len > 0)`).
    ///
    /// # Safety
    /// - `cipher` must be null or a uniquely borrowed `StreamCipher` handle.
    /// - `inout` must be valid for `len` writable bytes (or null when `len == 0`).
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn crown_stream_cipher_encrypt(
        cipher: *mut Self,
        inout: *mut u8,
        len: usize,
    ) -> i32 {
        crate::ffi_catch(move || {
            // SAFETY: caller guarantees `cipher` is null or a valid uniquely borrowed handle.
            let Some(cipher) = (unsafe { ref_from_ptr_mut(cipher) }) else {
                return -1;
            };
            // SAFETY: caller guarantees `inout` is valid for `len` writable bytes when non-null.
            let Some(inout) = (unsafe { optional_slice_mut(inout, len) }) else {
                return -1;
            };
            if inout.is_empty() {
                return 0;
            }
            if cipher.0.encrypt(inout).is_err() {
                return -1;
            }

            0
        })
    }

    /// Decrypt `inout[..len]` in place.
    ///
    /// Returns `0` on success, or `-1` on error (including null `cipher` or
    /// `(NULL, len > 0)`).
    ///
    /// # Safety
    /// - `cipher` must be null or a uniquely borrowed `StreamCipher` handle.
    /// - `inout` must be valid for `len` writable bytes (or null when `len == 0`).
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn crown_stream_cipher_decrypt(
        cipher: *mut Self,
        inout: *mut u8,
        len: usize,
    ) -> i32 {
        crate::ffi_catch(move || {
            // SAFETY: caller guarantees `cipher` is null or a valid uniquely borrowed handle.
            let Some(cipher) = (unsafe { ref_from_ptr_mut(cipher) }) else {
                return -1;
            };
            // SAFETY: caller guarantees `inout` is valid for `len` writable bytes when non-null.
            let Some(inout) = (unsafe { optional_slice_mut(inout, len) }) else {
                return -1;
            };
            if inout.is_empty() {
                return 0;
            }
            if cipher.0.decrypt(inout).is_err() {
                return -1;
            }

            0
        })
    }

    /// Free a `StreamCipher` handle. Passing null is a no-op.
    ///
    /// # Safety
    /// `cipher` must be null or a pointer returned by `crown_stream_cipher_new_*`
    /// that has not already been freed.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn crown_stream_cipher_free(cipher: *mut Self) {
        crate::ffi_catch(move || {
            if !cipher.is_null() {
                // SAFETY: caller transfers unique ownership of a live `StreamCipher`.
                unsafe {
                    let _ = Box::from_raw(cipher);
                }
            }
        })
    }
}
