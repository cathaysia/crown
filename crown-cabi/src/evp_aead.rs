use super::*;
use crown::envelope::EvpAeadCipher;
use crown::hazmat::envelope::EvpAeadHazmatExt;
use crown::legacy::envelope::EvpAeadLegacyExt;

pub struct AeadCipher(EvpAeadCipher);

macro_rules! dispatch_eax {
    ($method:ident, $key:expr, $tag_size:expr, $nonce_size:expr $(, $rounds:expr)?) => {
        match $tag_size {
            1 => EvpAeadCipher::$method::<1>($key, $nonce_size $(, $rounds)?),
            2 => EvpAeadCipher::$method::<2>($key, $nonce_size $(, $rounds)?),
            3 => EvpAeadCipher::$method::<3>($key, $nonce_size $(, $rounds)?),
            4 => EvpAeadCipher::$method::<4>($key, $nonce_size $(, $rounds)?),
            5 => EvpAeadCipher::$method::<5>($key, $nonce_size $(, $rounds)?),
            6 => EvpAeadCipher::$method::<6>($key, $nonce_size $(, $rounds)?),
            7 => EvpAeadCipher::$method::<7>($key, $nonce_size $(, $rounds)?),
            8 => EvpAeadCipher::$method::<8>($key, $nonce_size $(, $rounds)?),
            9 => EvpAeadCipher::$method::<9>($key, $nonce_size $(, $rounds)?),
            10 => EvpAeadCipher::$method::<10>($key, $nonce_size $(, $rounds)?),
            11 => EvpAeadCipher::$method::<11>($key, $nonce_size $(, $rounds)?),
            12 => EvpAeadCipher::$method::<12>($key, $nonce_size $(, $rounds)?),
            13 => EvpAeadCipher::$method::<13>($key, $nonce_size $(, $rounds)?),
            14 => EvpAeadCipher::$method::<14>($key, $nonce_size $(, $rounds)?),
            15 => EvpAeadCipher::$method::<15>($key, $nonce_size $(, $rounds)?),
            16 => EvpAeadCipher::$method::<16>($key, $nonce_size $(, $rounds)?),
            _ => return std::ptr::null_mut(),
        }
    };
}

macro_rules! dispatch_ccm {
    ($method:ident, $key:expr, $tag_size:expr, $nonce_size:expr $(, $rounds:expr)?) => {
        match ($tag_size, $nonce_size) {
            (4, 7) => EvpAeadCipher::$method::<4, 7>($key $(, $rounds)?),
            (4, 8) => EvpAeadCipher::$method::<4, 8>($key $(, $rounds)?),
            (4, 9) => EvpAeadCipher::$method::<4, 9>($key $(, $rounds)?),
            (4, 10) => EvpAeadCipher::$method::<4, 10>($key $(, $rounds)?),
            (4, 11) => EvpAeadCipher::$method::<4, 11>($key $(, $rounds)?),
            (4, 12) => EvpAeadCipher::$method::<4, 12>($key $(, $rounds)?),
            (4, 13) => EvpAeadCipher::$method::<4, 13>($key $(, $rounds)?),
            (6, 7) => EvpAeadCipher::$method::<6, 7>($key $(, $rounds)?),
            (6, 8) => EvpAeadCipher::$method::<6, 8>($key $(, $rounds)?),
            (6, 9) => EvpAeadCipher::$method::<6, 9>($key $(, $rounds)?),
            (6, 10) => EvpAeadCipher::$method::<6, 10>($key $(, $rounds)?),
            (6, 11) => EvpAeadCipher::$method::<6, 11>($key $(, $rounds)?),
            (6, 12) => EvpAeadCipher::$method::<6, 12>($key $(, $rounds)?),
            (6, 13) => EvpAeadCipher::$method::<6, 13>($key $(, $rounds)?),
            (8, 7) => EvpAeadCipher::$method::<8, 7>($key $(, $rounds)?),
            (8, 8) => EvpAeadCipher::$method::<8, 8>($key $(, $rounds)?),
            (8, 9) => EvpAeadCipher::$method::<8, 9>($key $(, $rounds)?),
            (8, 10) => EvpAeadCipher::$method::<8, 10>($key $(, $rounds)?),
            (8, 11) => EvpAeadCipher::$method::<8, 11>($key $(, $rounds)?),
            (8, 12) => EvpAeadCipher::$method::<8, 12>($key $(, $rounds)?),
            (8, 13) => EvpAeadCipher::$method::<8, 13>($key $(, $rounds)?),
            (10, 7) => EvpAeadCipher::$method::<10, 7>($key $(, $rounds)?),
            (10, 8) => EvpAeadCipher::$method::<10, 8>($key $(, $rounds)?),
            (10, 9) => EvpAeadCipher::$method::<10, 9>($key $(, $rounds)?),
            (10, 10) => EvpAeadCipher::$method::<10, 10>($key $(, $rounds)?),
            (10, 11) => EvpAeadCipher::$method::<10, 11>($key $(, $rounds)?),
            (10, 12) => EvpAeadCipher::$method::<10, 12>($key $(, $rounds)?),
            (10, 13) => EvpAeadCipher::$method::<10, 13>($key $(, $rounds)?),
            (12, 7) => EvpAeadCipher::$method::<12, 7>($key $(, $rounds)?),
            (12, 8) => EvpAeadCipher::$method::<12, 8>($key $(, $rounds)?),
            (12, 9) => EvpAeadCipher::$method::<12, 9>($key $(, $rounds)?),
            (12, 10) => EvpAeadCipher::$method::<12, 10>($key $(, $rounds)?),
            (12, 11) => EvpAeadCipher::$method::<12, 11>($key $(, $rounds)?),
            (12, 12) => EvpAeadCipher::$method::<12, 12>($key $(, $rounds)?),
            (12, 13) => EvpAeadCipher::$method::<12, 13>($key $(, $rounds)?),
            (14, 7) => EvpAeadCipher::$method::<14, 7>($key $(, $rounds)?),
            (14, 8) => EvpAeadCipher::$method::<14, 8>($key $(, $rounds)?),
            (14, 9) => EvpAeadCipher::$method::<14, 9>($key $(, $rounds)?),
            (14, 10) => EvpAeadCipher::$method::<14, 10>($key $(, $rounds)?),
            (14, 11) => EvpAeadCipher::$method::<14, 11>($key $(, $rounds)?),
            (14, 12) => EvpAeadCipher::$method::<14, 12>($key $(, $rounds)?),
            (14, 13) => EvpAeadCipher::$method::<14, 13>($key $(, $rounds)?),
            (16, 7) => EvpAeadCipher::$method::<16, 7>($key $(, $rounds)?),
            (16, 8) => EvpAeadCipher::$method::<16, 8>($key $(, $rounds)?),
            (16, 9) => EvpAeadCipher::$method::<16, 9>($key $(, $rounds)?),
            (16, 10) => EvpAeadCipher::$method::<16, 10>($key $(, $rounds)?),
            (16, 11) => EvpAeadCipher::$method::<16, 11>($key $(, $rounds)?),
            (16, 12) => EvpAeadCipher::$method::<16, 12>($key $(, $rounds)?),
            (16, 13) => EvpAeadCipher::$method::<16, 13>($key $(, $rounds)?),
            _ => return std::ptr::null_mut(),
        }
    };
}

macro_rules! impl_aead_cipher {
    (
        basic: [$((
            $c_gcm:ident, $evp_gcm:ident,
            $c_ocb3:ident, $evp_ocb3:ident,
            $c_ccm:ident, $evp_ccm:ident,
            $c_eax:ident, $evp_eax:ident
        )),* $(,)?],
        rounds: [$((
            $rc_gcm:ident, $revp_gcm:ident,
            $rc_ccm:ident, $revp_ccm:ident,
            $rc_eax:ident, $revp_eax:ident
        )),* $(,)?],
        special: [$($special:ident),* $(,)?] $(,)?
    ) => {
        $(
            #[unsafe(no_mangle)]
            pub unsafe extern "C" fn $c_gcm(
                key: *const u8,
                key_len: usize,
            ) -> *mut Self {
crate::ffi_catch(move || {
                unsafe {
                    let key_slice = match slice_from_raw_parts(key, key_len) {
                        Some(slice) => slice,
                        None => return std::ptr::null_mut(),
                    };

                    match EvpAeadCipher::$evp_gcm(key_slice) {
                        Ok(cipher) => Box::into_raw(Box::new(Self(cipher))),
                        Err(_) => std::ptr::null_mut(),
                    }
                }
            })
}

            #[unsafe(no_mangle)]
            pub unsafe extern "C" fn $c_ocb3(
                key: *const u8,
                key_len: usize,
                tag_size: usize,
                nonce_size: usize,
            ) -> *mut Self {
crate::ffi_catch(move || {
                unsafe {
                    let key_slice = match slice_from_raw_parts(key, key_len) {
                        Some(slice) => slice,
                        None => return std::ptr::null_mut(),
                    };

                    let result = match (tag_size, nonce_size) {
                        (16, 12) => EvpAeadCipher::$evp_ocb3::<16, 12>(key_slice),
                        (16, 15) => EvpAeadCipher::$evp_ocb3::<16, 15>(key_slice),
                        _ => return std::ptr::null_mut(),
                    };

                    match result {
                        Ok(cipher) => Box::into_raw(Box::new(Self(cipher))),
                        Err(_) => std::ptr::null_mut(),
                    }
                }
            })
}

            #[unsafe(no_mangle)]
            pub unsafe extern "C" fn $c_ccm(
                key: *const u8,
                key_len: usize,
                tag_size: usize,
                nonce_size: usize,
            ) -> *mut Self {
crate::ffi_catch(move || {
                unsafe {
                    let key_slice = match slice_from_raw_parts(key, key_len) {
                        Some(slice) => slice,
                        None => return std::ptr::null_mut(),
                    };

                    let result = dispatch_ccm!($evp_ccm, key_slice, tag_size, nonce_size);

                    match result {
                        Ok(cipher) => Box::into_raw(Box::new(Self(cipher))),
                        Err(_) => std::ptr::null_mut(),
                    }
                }
            })
}

            #[unsafe(no_mangle)]
            pub unsafe extern "C" fn $c_eax(
                key: *const u8,
                key_len: usize,
                tag_size: usize,
                nonce_size: usize,
            ) -> *mut Self {
crate::ffi_catch(move || {
                unsafe {
                    let key_slice = match slice_from_raw_parts(key, key_len) {
                        Some(slice) => slice,
                        None => return std::ptr::null_mut(),
                    };

                    let result = dispatch_eax!($evp_eax, key_slice, tag_size, nonce_size);

                    match result {
                        Ok(cipher) => Box::into_raw(Box::new(Self(cipher))),
                        Err(_) => std::ptr::null_mut(),
                    }
                }
            })
}
        )*
        $(
            #[unsafe(no_mangle)]
            pub unsafe extern "C" fn $rc_gcm(
                key: *const u8,
                key_len: usize,
                rounds: *const usize,
            ) -> *mut Self {
crate::ffi_catch(move || {
                unsafe {
                    let key_slice = match slice_from_raw_parts(key, key_len) {
                        Some(slice) => slice,
                        None => return std::ptr::null_mut(),
                    };
                    let rounds_opt = option_from_ptr(rounds);

                    match EvpAeadCipher::$revp_gcm(key_slice, rounds_opt) {
                        Ok(cipher) => Box::into_raw(Box::new(Self(cipher))),
                        Err(_) => std::ptr::null_mut(),
                    }
                }
            })
}

            #[unsafe(no_mangle)]
            pub unsafe extern "C" fn $rc_ccm(
                key: *const u8,
                key_len: usize,
                tag_size: usize,
                nonce_size: usize,
                rounds: *const usize,
            ) -> *mut Self {
crate::ffi_catch(move || {
                unsafe {
                    let key_slice = match slice_from_raw_parts(key, key_len) {
                        Some(slice) => slice,
                        None => return std::ptr::null_mut(),
                    };
                    let rounds_opt = option_from_ptr(rounds);

                    let result = dispatch_ccm!($revp_ccm, key_slice, tag_size, nonce_size, rounds_opt);

                    match result {
                        Ok(cipher) => Box::into_raw(Box::new(Self(cipher))),
                        Err(_) => std::ptr::null_mut(),
                    }
                }
            })
}

            #[unsafe(no_mangle)]
            pub unsafe extern "C" fn $rc_eax(
                key: *const u8,
                key_len: usize,
                tag_size: usize,
                nonce_size: usize,
                rounds: *const usize,
            ) -> *mut Self {
crate::ffi_catch(move || {
                unsafe {
                    let key_slice = match slice_from_raw_parts(key, key_len) {
                        Some(slice) => slice,
                        None => return std::ptr::null_mut(),
                    };
                    let rounds_opt = option_from_ptr(rounds);

                    let result = dispatch_eax!($revp_eax, key_slice, tag_size, nonce_size, rounds_opt);

                    match result {
                        Ok(cipher) => Box::into_raw(Box::new(Self(cipher))),
                        Err(_) => std::ptr::null_mut(),
                    }
                }
            })
}
        )*
        $(
            impl_aead_cipher!(@special $special);
        )*
    };
    (@special chacha20_poly1305) => {
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn aead_cipher_new_chacha20_poly1305(
            key: *const u8,
            key_len: usize,
        ) -> *mut Self {
crate::ffi_catch(move || {
            unsafe {
                let key_slice = match slice_from_raw_parts(key, key_len) {
                    Some(slice) => slice,
                    None => return std::ptr::null_mut(),
                };

                match EvpAeadCipher::new_chacha20_poly1305(key_slice) {
                    Ok(cipher) => Box::into_raw(Box::new(Self(cipher))),
                    Err(_) => std::ptr::null_mut(),
                }
            }
        })
}
    };
    (@special xchacha20_poly1305) => {
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn aead_cipher_new_xchacha20_poly1305(
            key: *const u8,
            key_len: usize,
        ) -> *mut Self {
crate::ffi_catch(move || {
            unsafe {
                let key_slice = match slice_from_raw_parts(key, key_len) {
                    Some(slice) => slice,
                    None => return std::ptr::null_mut(),
                };

                match EvpAeadCipher::new_xchacha20_poly1305(key_slice) {
                    Ok(cipher) => Box::into_raw(Box::new(Self(cipher))),
                    Err(_) => std::ptr::null_mut(),
                }
            }
        })
}
    };
    (@special aes_gcm_siv) => {
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn aead_cipher_new_aes_gcm_siv(
            key: *const u8,
            key_len: usize,
        ) -> *mut Self {
crate::ffi_catch(move || {
            unsafe {
                let key_slice = match slice_from_raw_parts(key, key_len) {
                    Some(slice) => slice,
                    None => return std::ptr::null_mut(),
                };

                match EvpAeadCipher::new_aes_gcm_siv(key_slice) {
                    Ok(cipher) => Box::into_raw(Box::new(Self(cipher))),
                    Err(_) => std::ptr::null_mut(),
                }
            }
        })
}
    };
    (@special ascon_aead128) => {
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn aead_cipher_new_ascon_aead128(
            key: *const u8,
            key_len: usize,
        ) -> *mut Self {
crate::ffi_catch(move || {
            unsafe {
                let key_slice = match slice_from_raw_parts(key, key_len) {
                    Some(slice) => slice,
                    None => return std::ptr::null_mut(),
                };

                match EvpAeadCipher::new_ascon_aead128(key_slice) {
                    Ok(cipher) => Box::into_raw(Box::new(Self(cipher))),
                    Err(_) => std::ptr::null_mut(),
                }
            }
        })
}
    };
    (@special aes_siv) => {
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn aead_cipher_new_aes_siv(
            key: *const u8,
            key_len: usize,
        ) -> *mut Self {
crate::ffi_catch(move || {
            unsafe {
                let key_slice = match slice_from_raw_parts(key, key_len) {
                    Some(slice) => slice,
                    None => return std::ptr::null_mut(),
                };

                match EvpAeadCipher::new_aes_siv(key_slice) {
                    Ok(cipher) => Box::into_raw(Box::new(Self(cipher))),
                    Err(_) => std::ptr::null_mut(),
                }
            }
        })
}
    };
}

impl AeadCipher {
    impl_aead_cipher!(
        basic: [
            (aead_cipher_new_aes_gcm, new_aes_gcm, aead_cipher_new_aes_ocb3, new_aes_ocb3, aead_cipher_new_aes_ccm, new_aes_ccm, aead_cipher_new_aes_eax, new_aes_eax),
            (aead_cipher_new_aria_gcm, new_aria_gcm, aead_cipher_new_aria_ocb3, new_aria_ocb3, aead_cipher_new_aria_ccm, new_aria_ccm, aead_cipher_new_aria_eax, new_aria_eax),
            (aead_cipher_new_blowfish_gcm, new_blowfish_gcm, aead_cipher_new_blowfish_ocb3, new_blowfish_ocb3, aead_cipher_new_blowfish_ccm, new_blowfish_ccm, aead_cipher_new_blowfish_eax, new_blowfish_eax),
            (aead_cipher_new_cast5_gcm, new_cast5_gcm, aead_cipher_new_cast5_ocb3, new_cast5_ocb3, aead_cipher_new_cast5_ccm, new_cast5_ccm, aead_cipher_new_cast5_eax, new_cast5_eax),
            (aead_cipher_new_des_gcm, new_des_gcm, aead_cipher_new_des_ocb3, new_des_ocb3, aead_cipher_new_des_ccm, new_des_ccm, aead_cipher_new_des_eax, new_des_eax),
            (aead_cipher_new_tripledes_gcm, new_tripledes_gcm, aead_cipher_new_tripledes_ocb3, new_tripledes_ocb3, aead_cipher_new_tripledes_ccm, new_tripledes_ccm, aead_cipher_new_tripledes_eax, new_tripledes_eax),
            (aead_cipher_new_tea_gcm, new_tea_gcm, aead_cipher_new_tea_ocb3, new_tea_ocb3, aead_cipher_new_tea_ccm, new_tea_ccm, aead_cipher_new_tea_eax, new_tea_eax),
            (aead_cipher_new_twofish_gcm, new_twofish_gcm, aead_cipher_new_twofish_ocb3, new_twofish_ocb3, aead_cipher_new_twofish_ccm, new_twofish_ccm, aead_cipher_new_twofish_eax, new_twofish_eax),
            (aead_cipher_new_xtea_gcm, new_xtea_gcm, aead_cipher_new_xtea_ocb3, new_xtea_ocb3, aead_cipher_new_xtea_ccm, new_xtea_ccm, aead_cipher_new_xtea_eax, new_xtea_eax),
            (aead_cipher_new_rc6_gcm, new_rc6_gcm, aead_cipher_new_rc6_ocb3, new_rc6_ocb3, aead_cipher_new_rc6_ccm, new_rc6_ccm, aead_cipher_new_rc6_eax, new_rc6_eax),
            (aead_cipher_new_sm4_gcm, new_sm4_gcm, aead_cipher_new_sm4_ocb3, new_sm4_ocb3, aead_cipher_new_sm4_ccm, new_sm4_ccm, aead_cipher_new_sm4_eax, new_sm4_eax),
            (aead_cipher_new_skipjack_gcm, new_skipjack_gcm, aead_cipher_new_skipjack_ocb3, new_skipjack_ocb3, aead_cipher_new_skipjack_ccm, new_skipjack_ccm, aead_cipher_new_skipjack_eax, new_skipjack_eax),
            (aead_cipher_new_kasumi_gcm, new_kasumi_gcm, aead_cipher_new_kasumi_ocb3, new_kasumi_ocb3, aead_cipher_new_kasumi_ccm, new_kasumi_ccm, aead_cipher_new_kasumi_eax, new_kasumi_eax),
            (aead_cipher_new_kseed_gcm, new_kseed_gcm, aead_cipher_new_kseed_ocb3, new_kseed_ocb3, aead_cipher_new_kseed_ccm, new_kseed_ccm, aead_cipher_new_kseed_eax, new_kseed_eax),
            (aead_cipher_new_anubis_gcm, new_anubis_gcm, aead_cipher_new_anubis_ocb3, new_anubis_ocb3, aead_cipher_new_anubis_ccm, new_anubis_ccm, aead_cipher_new_anubis_eax, new_anubis_eax),
            (aead_cipher_new_noekeon_gcm, new_noekeon_gcm, aead_cipher_new_noekeon_ocb3, new_noekeon_ocb3, aead_cipher_new_noekeon_ccm, new_noekeon_ccm, aead_cipher_new_noekeon_eax, new_noekeon_eax),
            (aead_cipher_new_khazad_gcm, new_khazad_gcm, aead_cipher_new_khazad_ocb3, new_khazad_ocb3, aead_cipher_new_khazad_ccm, new_khazad_ccm, aead_cipher_new_khazad_eax, new_khazad_eax),
            (aead_cipher_new_serpent_gcm, new_serpent_gcm, aead_cipher_new_serpent_ocb3, new_serpent_ocb3, aead_cipher_new_serpent_ccm, new_serpent_ccm, aead_cipher_new_serpent_eax, new_serpent_eax),
            (aead_cipher_new_idea_gcm, new_idea_gcm, aead_cipher_new_idea_ocb3, new_idea_ocb3, aead_cipher_new_idea_ccm, new_idea_ccm, aead_cipher_new_idea_eax, new_idea_eax),
        ],
        rounds: [
            (aead_cipher_new_rc2_gcm, new_rc2_gcm, aead_cipher_new_rc2_ccm, new_rc2_ccm, aead_cipher_new_rc2_eax, new_rc2_eax),
            (aead_cipher_new_rc5_gcm, new_rc5_gcm, aead_cipher_new_rc5_ccm, new_rc5_ccm, aead_cipher_new_rc5_eax, new_rc5_eax),
            (aead_cipher_new_camellia_gcm, new_camellia_gcm, aead_cipher_new_camellia_ccm, new_camellia_ccm, aead_cipher_new_camellia_eax, new_camellia_eax),
            (aead_cipher_new_multi2_gcm, new_multi2_gcm, aead_cipher_new_multi2_ccm, new_multi2_ccm, aead_cipher_new_multi2_eax, new_multi2_eax),
        ],
        special: [chacha20_poly1305, xchacha20_poly1305, aes_gcm_siv, ascon_aead128, aes_siv],
    );

    /// Return the required nonce length in bytes, or `0` if `cipher` is null.
    ///
    /// # Safety
    /// `cipher` must be null or a valid pointer returned by `aead_cipher_new_*`.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn aead_cipher_nonce_size(cipher: *const Self) -> usize {
        crate::ffi_catch(move || {
            // SAFETY: caller guarantees `cipher` is null or a valid `AeadCipher` handle.
            let Some(cipher) = (unsafe { ref_from_ptr(cipher) }) else {
                return 0;
            };
            cipher.0.nonce_size()
        })
    }

    /// Return the authentication tag length in bytes, or `0` if `cipher` is null.
    ///
    /// # Safety
    /// `cipher` must be null or a valid pointer returned by `aead_cipher_new_*`.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn aead_cipher_tag_size(cipher: *const Self) -> usize {
        crate::ffi_catch(move || {
            // SAFETY: caller guarantees `cipher` is null or a valid `AeadCipher` handle.
            let Some(cipher) = (unsafe { ref_from_ptr(cipher) }) else {
                return 0;
            };
            cipher.0.tag_size()
        })
    }

    /// Encrypt `inout` in place and write the detached authentication tag to `tag`.
    ///
    /// Returns the tag length on success, or `-1` on invalid arguments (leaving
    /// `inout` unmodified if `tag` is null or smaller than `aead_cipher_tag_size`).
    ///
    /// # Safety
    /// - `cipher` must be null or a valid `AeadCipher` handle.
    /// - `inout` must be valid for `inout_len` writable bytes (or null when `inout_len == 0`).
    /// - `nonce` must be valid for `nonce_len` readable bytes.
    /// - `aad` must be valid for `aad_len` readable bytes (or null when `aad_len == 0`).
    /// - `tag` must be valid for `tag_len` writable bytes and must not overlap `inout`.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn aead_cipher_seal_in_place_separate_tag(
        cipher: *const Self,
        inout: *mut u8,
        inout_len: usize,
        nonce: *const u8,
        nonce_len: usize,
        aad: *const u8,
        aad_len: usize,
        tag: *mut u8,
        tag_len: usize,
    ) -> i32 {
        crate::ffi_catch(move || {
            // SAFETY: caller guarantees `cipher` is null or a valid `AeadCipher` handle.
            let Some(cipher) = (unsafe { ref_from_ptr(cipher) }) else {
                return -1;
            };
            // Validate tag buffer capacity before mutating `inout` in place.
            if tag.is_null() || tag_len < cipher.0.tag_size() {
                return -1;
            }

            // SAFETY: caller guarantees `inout`, `nonce`, and `aad` are valid for their lengths.
            let Some(inout_slice) = (unsafe { optional_slice_mut(inout, inout_len) }) else {
                return -1;
            };
            let Some(nonce_slice) = (unsafe { optional_slice(nonce, nonce_len) }) else {
                return -1;
            };
            let Some(aad_slice) = (unsafe { optional_slice(aad, aad_len) }) else {
                return -1;
            };

            let mac = match cipher
                .0
                .seal_in_place_separate_tag(inout_slice, nonce_slice, aad_slice)
            {
                Ok(mac) => mac,
                Err(_) => return -1,
            };

            if tag_len < mac.len() || mac.len() > i32::MAX as usize {
                return -1;
            }

            // SAFETY: `tag` is non-null and caller guarantees at least `tag_len >= mac.len()` writable bytes.
            unsafe { std::ptr::copy_nonoverlapping(mac.as_ptr(), tag, mac.len()) };
            mac.len() as i32
        })
    }

    /// Authenticate and decrypt `inout` in place using the detached `tag`.
    ///
    /// Returns `0` on success, or `-1` on authentication or argument failure.
    ///
    /// # Safety
    /// - `cipher` must be null or a valid `AeadCipher` handle.
    /// - `inout` must be valid for `inout_len` writable bytes (or null when `inout_len == 0`).
    /// - `tag` must be valid for `tag_len` readable bytes.
    /// - `nonce` must be valid for `nonce_len` readable bytes.
    /// - `aad` must be valid for `aad_len` readable bytes (or null when `aad_len == 0`).
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn aead_cipher_open_in_place_separate_tag(
        cipher: *const Self,
        inout: *mut u8,
        inout_len: usize,
        tag: *const u8,
        tag_len: usize,
        nonce: *const u8,
        nonce_len: usize,
        aad: *const u8,
        aad_len: usize,
    ) -> i32 {
        crate::ffi_catch(move || {
            // SAFETY: caller guarantees `cipher` is null or a valid `AeadCipher` handle.
            let Some(cipher) = (unsafe { ref_from_ptr(cipher) }) else {
                return -1;
            };
            if tag.is_null() {
                return -1;
            }

            // SAFETY: caller guarantees `inout`, `tag`, `nonce`, and `aad` are valid for their lengths.
            let Some(inout_slice) = (unsafe { optional_slice_mut(inout, inout_len) }) else {
                return -1;
            };
            let Some(tag_slice) = (unsafe { slice_from_raw_parts(tag, tag_len) }) else {
                return -1;
            };
            let Some(nonce_slice) = (unsafe { optional_slice(nonce, nonce_len) }) else {
                return -1;
            };
            let Some(aad_slice) = (unsafe { optional_slice(aad, aad_len) }) else {
                return -1;
            };

            match cipher.0.open_in_place_separate_tag(
                inout_slice,
                tag_slice,
                nonce_slice,
                aad_slice,
            ) {
                Ok(_) => 0,
                Err(_) => -1,
            }
        })
    }

    /// Free an `AeadCipher` handle. Passing null is a no-op.
    ///
    /// # Safety
    /// `cipher` must be null or a pointer returned by `aead_cipher_new_*` that
    /// has not already been freed.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn aead_cipher_free(cipher: *mut Self) {
        crate::ffi_catch(move || {
            if !cipher.is_null() {
                // SAFETY: caller transfers unique ownership of a live `AeadCipher`.
                unsafe {
                    let _ = Box::from_raw(cipher);
                }
            }
        })
    }
}
