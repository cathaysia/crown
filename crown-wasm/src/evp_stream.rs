use crown::hazmat::envelope::EvpStreamCipher;
use crown::legacy::envelope::EvpStreamLegacyExt;
use wasm_bindgen::prelude::*;

#[wasm_bindgen]
pub struct StreamCipher(EvpStreamCipher);

macro_rules! impl_stream_cipher {
    (
        basic: [$(($fn_cfb:ident, $fn_ctr:ident, $fn_ofb:ident)),* $(,)?],
        rounds: [$(($rc_cfb:ident, $rc_ctr:ident, $rc_ofb:ident)),* $(,)?],
        special: [$($special:ident),* $(,)?] $(,)?
    ) => {
        $(
            #[wasm_bindgen]
            impl StreamCipher {
                #[wasm_bindgen]
                pub fn $fn_cfb(key: &[u8], iv: &[u8]) -> Result<StreamCipher, JsValue> {
                    match EvpStreamCipher::$fn_cfb(key, iv) {
                        Ok(cipher) => Ok(StreamCipher(cipher)),
                        Err(e) => Err(JsValue::from_str(&format!("Failed to create cipher: {:?}", e))),
                    }
                }

                #[wasm_bindgen]
                pub fn $fn_ctr(key: &[u8], iv: &[u8]) -> Result<StreamCipher, JsValue> {
                    match EvpStreamCipher::$fn_ctr(key, iv) {
                        Ok(cipher) => Ok(StreamCipher(cipher)),
                        Err(e) => Err(JsValue::from_str(&format!("Failed to create cipher: {:?}", e))),
                    }
                }

                #[wasm_bindgen]
                pub fn $fn_ofb(key: &[u8], iv: &[u8]) -> Result<StreamCipher, JsValue> {
                    match EvpStreamCipher::$fn_ofb(key, iv) {
                        Ok(cipher) => Ok(StreamCipher(cipher)),
                        Err(e) => Err(JsValue::from_str(&format!("Failed to create cipher: {:?}", e))),
                    }
                }
            }
        )*
        $(
            #[wasm_bindgen]
            impl StreamCipher {
                #[wasm_bindgen]
                pub fn $rc_cfb(key: &[u8], iv: &[u8], rounds: Option<usize>) -> Result<StreamCipher, JsValue> {
                    match EvpStreamCipher::$rc_cfb(key, iv, rounds) {
                        Ok(cipher) => Ok(StreamCipher(cipher)),
                        Err(e) => Err(JsValue::from_str(&format!("Failed to create cipher: {:?}", e))),
                    }
                }

                #[wasm_bindgen]
                pub fn $rc_ctr(key: &[u8], iv: &[u8], rounds: Option<usize>) -> Result<StreamCipher, JsValue> {
                    match EvpStreamCipher::$rc_ctr(key, iv, rounds) {
                        Ok(cipher) => Ok(StreamCipher(cipher)),
                        Err(e) => Err(JsValue::from_str(&format!("Failed to create cipher: {:?}", e))),
                    }
                }

                #[wasm_bindgen]
                pub fn $rc_ofb(key: &[u8], iv: &[u8], rounds: Option<usize>) -> Result<StreamCipher, JsValue> {
                    match EvpStreamCipher::$rc_ofb(key, iv, rounds) {
                        Ok(cipher) => Ok(StreamCipher(cipher)),
                        Err(e) => Err(JsValue::from_str(&format!("Failed to create cipher: {:?}", e))),
                    }
                }
            }
        )*
        $(
            impl_stream_cipher!(@special $special);
        )*
    };
    (@special rc4) => {
        #[wasm_bindgen]
        impl StreamCipher {
            #[wasm_bindgen]
            pub fn new_rc4(key: &[u8]) -> Result<StreamCipher, JsValue> {
                match EvpStreamCipher::new_rc4(key) {
                    Ok(cipher) => Ok(StreamCipher(cipher)),
                    Err(e) => Err(JsValue::from_str(&format!("Failed to create cipher: {:?}", e))),
                }
            }
        }
    };
    (@special salsa20) => {
        #[wasm_bindgen]
        impl StreamCipher {
            #[wasm_bindgen]
            pub fn new_salsa20(key: &[u8], iv: &[u8]) -> Result<StreamCipher, JsValue> {
                match EvpStreamCipher::new_salsa20(key, iv) {
                    Ok(cipher) => Ok(StreamCipher(cipher)),
                    Err(e) => Err(JsValue::from_str(&format!("Failed to create cipher: {:?}", e))),
                }
            }
        }
    };
    (@special chacha20) => {
        #[wasm_bindgen]
        impl StreamCipher {
            #[wasm_bindgen]
            pub fn new_chacha20(key: &[u8], iv: &[u8]) -> Result<StreamCipher, JsValue> {
                match EvpStreamCipher::new_chacha20(key, iv) {
                    Ok(cipher) => Ok(StreamCipher(cipher)),
                    Err(e) => Err(JsValue::from_str(&format!("Failed to create cipher: {:?}", e))),
                }
            }
        }
    };
    (@special rabbit) => {
        #[wasm_bindgen]
        impl StreamCipher {
            #[wasm_bindgen]
            pub fn new_rabbit(key: &[u8], iv: &[u8]) -> Result<StreamCipher, JsValue> {
                match EvpStreamCipher::new_rabbit(key, iv) {
                    Ok(cipher) => Ok(StreamCipher(cipher)),
                    Err(e) => Err(JsValue::from_str(&format!("Failed to create cipher: {:?}", e))),
                }
            }
        }
    };
    (@special sosemanuk) => {
        #[wasm_bindgen]
        impl StreamCipher {
            #[wasm_bindgen]
            pub fn new_sosemanuk(key: &[u8], iv: &[u8]) -> Result<StreamCipher, JsValue> {
                match EvpStreamCipher::new_sosemanuk(key, iv) {
                    Ok(cipher) => Ok(StreamCipher(cipher)),
                    Err(e) => Err(JsValue::from_str(&format!("Failed to create cipher: {:?}", e))),
                }
            }
        }
    };
    (@special sober128) => {
        #[wasm_bindgen]
        impl StreamCipher {
            #[wasm_bindgen]
            pub fn new_sober128(key: &[u8], iv: &[u8]) -> Result<StreamCipher, JsValue> {
                match EvpStreamCipher::new_sober128(key, iv) {
                    Ok(cipher) => Ok(StreamCipher(cipher)),
                    Err(e) => Err(JsValue::from_str(&format!("Failed to create cipher: {:?}", e))),
                }
            }
        }
    };
}

impl_stream_cipher!(
    basic: [
        (new_aes_cfb, new_aes_ctr, new_aes_ofb),
        (new_aria_cfb, new_aria_ctr, new_aria_ofb),
        (new_blowfish_cfb, new_blowfish_ctr, new_blowfish_ofb),
        (new_cast5_cfb, new_cast5_ctr, new_cast5_ofb),
        (new_des_cfb, new_des_ctr, new_des_ofb),
        (new_tripledes_cfb, new_tripledes_ctr, new_tripledes_ofb),
        (new_tea_cfb, new_tea_ctr, new_tea_ofb),
        (new_twofish_cfb, new_twofish_ctr, new_twofish_ofb),
        (new_xtea_cfb, new_xtea_ctr, new_xtea_ofb),
        (new_idea_cfb, new_idea_ctr, new_idea_ofb),
        (new_rc6_cfb, new_rc6_ctr, new_rc6_ofb),
        (new_sm4_cfb, new_sm4_ctr, new_sm4_ofb),
        (new_skipjack_cfb, new_skipjack_ctr, new_skipjack_ofb),
        (new_kasumi_cfb, new_kasumi_ctr, new_kasumi_ofb),
        (new_kseed_cfb, new_kseed_ctr, new_kseed_ofb),
        (new_anubis_cfb, new_anubis_ctr, new_anubis_ofb),
        (new_noekeon_cfb, new_noekeon_ctr, new_noekeon_ofb),
        (new_khazad_cfb, new_khazad_ctr, new_khazad_ofb),
        (new_serpent_cfb, new_serpent_ctr, new_serpent_ofb),
    ],
    rounds: [
        (new_rc2_cfb, new_rc2_ctr, new_rc2_ofb),
        (new_rc5_cfb, new_rc5_ctr, new_rc5_ofb),
        (new_camellia_cfb, new_camellia_ctr, new_camellia_ofb),
        (new_multi2_cfb, new_multi2_ctr, new_multi2_ofb),
    ],
    special: [rc4, salsa20, chacha20, rabbit, sosemanuk, sober128],
);

#[wasm_bindgen]
impl StreamCipher {
    #[wasm_bindgen]
    pub fn encrypt(&mut self, data: &mut [u8]) -> Result<(), JsValue> {
        match self.0.encrypt(data) {
            Ok(_) => Ok(()),
            Err(e) => Err(JsValue::from_str(&format!("Encryption failed: {:?}", e))),
        }
    }

    #[wasm_bindgen]
    pub fn decrypt(&mut self, data: &mut [u8]) -> Result<(), JsValue> {
        match self.0.decrypt(data) {
            Ok(_) => Ok(()),
            Err(e) => Err(JsValue::from_str(&format!("Decryption failed: {:?}", e))),
        }
    }
}
