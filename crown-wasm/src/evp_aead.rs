use crown::envelope::EvpAeadCipher;
use crown::hazmat::envelope::EvpAeadHazmatExt;
use crown::legacy::envelope::EvpAeadLegacyExt;
use wasm_bindgen::prelude::*;

#[wasm_bindgen]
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
            _ => return Err(JsValue::from_str("Unsupported tag size")),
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
            _ => return Err(JsValue::from_str("Unsupported tag_size/nonce_size combination")),
        }
    };
}

macro_rules! impl_aead_cipher {
    (
        basic: [$(($fn_gcm:ident, $fn_ocb3:ident, $fn_ccm:ident, $fn_eax:ident)),* $(,)?],
        rounds: [$(($rc_gcm:ident, $rc_ccm:ident, $rc_eax:ident)),* $(,)?],
        special: [$($special:ident),* $(,)?] $(,)?
    ) => {
        $(
            #[wasm_bindgen]
            impl AeadCipher {
                #[wasm_bindgen]
                pub fn $fn_gcm(key: &[u8]) -> Result<AeadCipher, JsValue> {
                    match EvpAeadCipher::$fn_gcm(key) {
                        Ok(cipher) => Ok(AeadCipher(cipher)),
                        Err(e) => Err(JsValue::from_str(&format!("Failed to create cipher: {:?}", e))),
                    }
                }
            }

            #[wasm_bindgen]
            impl AeadCipher {
                #[wasm_bindgen]
                pub fn $fn_ocb3(key: &[u8], tag_size: usize, nonce_size: usize) -> Result<AeadCipher, JsValue> {
                    let result = match (tag_size, nonce_size) {
                        (16, 12) => EvpAeadCipher::$fn_ocb3::<16, 12>(key),
                        (16, 15) => EvpAeadCipher::$fn_ocb3::<16, 15>(key),
                        _ => return Err(JsValue::from_str("Unsupported tag_size/nonce_size combination")),
                    };

                    match result {
                        Ok(cipher) => Ok(AeadCipher(cipher)),
                        Err(e) => Err(JsValue::from_str(&format!("Failed to create cipher: {:?}", e))),
                    }
                }
            }

            #[wasm_bindgen]
            impl AeadCipher {
                #[wasm_bindgen]
                pub fn $fn_ccm(key: &[u8], tag_size: usize, nonce_size: usize) -> Result<AeadCipher, JsValue> {
                    let result = dispatch_ccm!($fn_ccm, key, tag_size, nonce_size);

                    match result {
                        Ok(cipher) => Ok(AeadCipher(cipher)),
                        Err(e) => Err(JsValue::from_str(&format!("Failed to create cipher: {:?}", e))),
                    }
                }
            }

            #[wasm_bindgen]
            impl AeadCipher {
                #[wasm_bindgen]
                pub fn $fn_eax(key: &[u8], tag_size: usize, nonce_size: usize) -> Result<AeadCipher, JsValue> {
                    let result = dispatch_eax!($fn_eax, key, tag_size, nonce_size);

                    match result {
                        Ok(cipher) => Ok(AeadCipher(cipher)),
                        Err(e) => Err(JsValue::from_str(&format!("Failed to create cipher: {:?}", e))),
                    }
                }
            }
        )*
        $(
            #[wasm_bindgen]
            impl AeadCipher {
                #[wasm_bindgen]
                pub fn $rc_gcm(key: &[u8], rounds: Option<usize>) -> Result<AeadCipher, JsValue> {
                    match EvpAeadCipher::$rc_gcm(key, rounds) {
                        Ok(cipher) => Ok(AeadCipher(cipher)),
                        Err(e) => Err(JsValue::from_str(&format!("Failed to create cipher: {:?}", e))),
                    }
                }
            }

            #[wasm_bindgen]
            impl AeadCipher {
                #[wasm_bindgen]
                pub fn $rc_ccm(key: &[u8], tag_size: usize, nonce_size: usize, rounds: Option<usize>) -> Result<AeadCipher, JsValue> {
                    let result = dispatch_ccm!($rc_ccm, key, tag_size, nonce_size, rounds);

                    match result {
                        Ok(cipher) => Ok(AeadCipher(cipher)),
                        Err(e) => Err(JsValue::from_str(&format!("Failed to create cipher: {:?}", e))),
                    }
                }
            }

            #[wasm_bindgen]
            impl AeadCipher {
                #[wasm_bindgen]
                pub fn $rc_eax(key: &[u8], tag_size: usize, nonce_size: usize, rounds: Option<usize>) -> Result<AeadCipher, JsValue> {
                    let result = dispatch_eax!($rc_eax, key, tag_size, nonce_size, rounds);

                    match result {
                        Ok(cipher) => Ok(AeadCipher(cipher)),
                        Err(e) => Err(JsValue::from_str(&format!("Failed to create cipher: {:?}", e))),
                    }
                }
            }
        )*
        $(
            impl_aead_cipher!(@special $special);
        )*
    };
    (@special chacha20_poly1305) => {
        #[wasm_bindgen]
        impl AeadCipher {
            #[wasm_bindgen]
            pub fn new_chacha20_poly1305(key: &[u8]) -> Result<AeadCipher, JsValue> {
                match EvpAeadCipher::new_chacha20_poly1305(key) {
                    Ok(cipher) => Ok(AeadCipher(cipher)),
                    Err(e) => Err(JsValue::from_str(&format!("Failed to create cipher: {:?}", e))),
                }
            }
        }
    };
    (@special xchacha20_poly1305) => {
        #[wasm_bindgen]
        impl AeadCipher {
            #[wasm_bindgen]
            pub fn new_xchacha20_poly1305(key: &[u8]) -> Result<AeadCipher, JsValue> {
                match EvpAeadCipher::new_xchacha20_poly1305(key) {
                    Ok(cipher) => Ok(AeadCipher(cipher)),
                    Err(e) => Err(JsValue::from_str(&format!("Failed to create cipher: {:?}", e))),
                }
            }
        }
    };
    (@special aes_gcm_siv) => {
        #[wasm_bindgen]
        impl AeadCipher {
            #[wasm_bindgen]
            pub fn new_aes_gcm_siv(key: &[u8]) -> Result<AeadCipher, JsValue> {
                match EvpAeadCipher::new_aes_gcm_siv(key) {
                    Ok(cipher) => Ok(AeadCipher(cipher)),
                    Err(e) => Err(JsValue::from_str(&format!("Failed to create cipher: {:?}", e))),
                }
            }
        }
    };
    (@special ascon_aead128) => {
        #[wasm_bindgen]
        impl AeadCipher {
            #[wasm_bindgen]
            pub fn new_ascon_aead128(key: &[u8]) -> Result<AeadCipher, JsValue> {
                match EvpAeadCipher::new_ascon_aead128(key) {
                    Ok(cipher) => Ok(AeadCipher(cipher)),
                    Err(e) => Err(JsValue::from_str(&format!("Failed to create cipher: {:?}", e))),
                }
            }
        }
    };
    (@special aes_siv) => {
        #[wasm_bindgen]
        impl AeadCipher {
            #[wasm_bindgen]
            pub fn new_aes_siv(key: &[u8]) -> Result<AeadCipher, JsValue> {
                match EvpAeadCipher::new_aes_siv(key) {
                    Ok(cipher) => Ok(AeadCipher(cipher)),
                    Err(e) => Err(JsValue::from_str(&format!("Failed to create cipher: {:?}", e))),
                }
            }
        }
    };
}

impl_aead_cipher!(
    basic: [
        (new_aes_gcm, new_aes_ocb3, new_aes_ccm, new_aes_eax),
        (new_aria_gcm, new_aria_ocb3, new_aria_ccm, new_aria_eax),
        (new_blowfish_gcm, new_blowfish_ocb3, new_blowfish_ccm, new_blowfish_eax),
        (new_cast5_gcm, new_cast5_ocb3, new_cast5_ccm, new_cast5_eax),
        (new_des_gcm, new_des_ocb3, new_des_ccm, new_des_eax),
        (new_tripledes_gcm, new_tripledes_ocb3, new_tripledes_ccm, new_tripledes_eax),
        (new_tea_gcm, new_tea_ocb3, new_tea_ccm, new_tea_eax),
        (new_twofish_gcm, new_twofish_ocb3, new_twofish_ccm, new_twofish_eax),
        (new_xtea_gcm, new_xtea_ocb3, new_xtea_ccm, new_xtea_eax),
        (new_rc6_gcm, new_rc6_ocb3, new_rc6_ccm, new_rc6_eax),
        (new_sm4_gcm, new_sm4_ocb3, new_sm4_ccm, new_sm4_eax),
        (new_skipjack_gcm, new_skipjack_ocb3, new_skipjack_ccm, new_skipjack_eax),
        (new_kasumi_gcm, new_kasumi_ocb3, new_kasumi_ccm, new_kasumi_eax),
        (new_kseed_gcm, new_kseed_ocb3, new_kseed_ccm, new_kseed_eax),
        (new_anubis_gcm, new_anubis_ocb3, new_anubis_ccm, new_anubis_eax),
        (new_noekeon_gcm, new_noekeon_ocb3, new_noekeon_ccm, new_noekeon_eax),
        (new_khazad_gcm, new_khazad_ocb3, new_khazad_ccm, new_khazad_eax),
        (new_serpent_gcm, new_serpent_ocb3, new_serpent_ccm, new_serpent_eax),
        (new_idea_gcm, new_idea_ocb3, new_idea_ccm, new_idea_eax),
    ],
    rounds: [
        (new_rc2_gcm, new_rc2_ccm, new_rc2_eax),
        (new_rc5_gcm, new_rc5_ccm, new_rc5_eax),
        (new_camellia_gcm, new_camellia_ccm, new_camellia_eax),
        (new_multi2_gcm, new_multi2_ccm, new_multi2_eax),
    ],
    special: [chacha20_poly1305, xchacha20_poly1305, aes_gcm_siv, ascon_aead128, aes_siv],
);

#[wasm_bindgen]
impl AeadCipher {
    #[wasm_bindgen]
    pub fn nonce_size(&self) -> usize {
        self.0.nonce_size()
    }

    #[wasm_bindgen]
    pub fn tag_size(&self) -> usize {
        self.0.tag_size()
    }

    #[wasm_bindgen]
    pub fn seal_in_place_separate_tag(
        &self,
        data: &mut [u8],
        nonce: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, JsValue> {
        match self.0.seal_in_place_separate_tag(data, nonce, aad) {
            Ok(tag) => Ok(tag),
            Err(e) => Err(JsValue::from_str(&format!("Encryption failed: {:?}", e))),
        }
    }

    #[wasm_bindgen]
    pub fn open_in_place_separate_tag(
        &self,
        data: &mut [u8],
        tag: &[u8],
        nonce: &[u8],
        aad: &[u8],
    ) -> Result<(), JsValue> {
        match self.0.open_in_place_separate_tag(data, tag, nonce, aad) {
            Ok(_) => Ok(()),
            Err(e) => Err(JsValue::from_str(&format!("Decryption failed: {:?}", e))),
        }
    }
}
