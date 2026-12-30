use crown::hazmat::envelope::EvpBlockCipher;
use crown::legacy::envelope::EvpBlockLegacyExt;
use wasm_bindgen::prelude::*;

#[wasm_bindgen]
pub struct BlockCipher(EvpBlockCipher);

macro_rules! impl_block_cipher {
    (
        basic: [$($fn_cbc:ident),* $(,)?],
        rounds: [$($rc_fn_cbc:ident),* $(,)?] $(,)?
    ) => {
        $(
            #[wasm_bindgen]
            impl BlockCipher {
                #[wasm_bindgen]
                pub fn $fn_cbc(key: &[u8], iv: &[u8]) -> Result<BlockCipher, JsValue> {
                    match EvpBlockCipher::$fn_cbc(key, iv) {
                        Ok(cipher) => Ok(BlockCipher(cipher)),
                        Err(e) => Err(JsValue::from_str(&format!("Failed to create cipher: {:?}", e))),
                    }
                }
            }
        )*
        $(
            #[wasm_bindgen]
            impl BlockCipher {
                #[wasm_bindgen]
                pub fn $rc_fn_cbc(key: &[u8], iv: &[u8], rounds: Option<usize>) -> Result<BlockCipher, JsValue> {
                    match EvpBlockCipher::$rc_fn_cbc(key, iv, rounds) {
                        Ok(cipher) => Ok(BlockCipher(cipher)),
                        Err(e) => Err(JsValue::from_str(&format!("Failed to create cipher: {:?}", e))),
                    }
                }
            }
        )*
    };
}

impl_block_cipher!(
    basic: [
        new_aes_cbc, new_aria_cbc, new_blowfish_cbc, new_cast5_cbc, new_des_cbc,
        new_tripledes_cbc, new_tea_cbc, new_twofish_cbc, new_xtea_cbc, new_idea_cbc,
        new_rc6_cbc, new_sm4_cbc, new_skipjack_cbc, new_kasumi_cbc, new_kseed_cbc,
        new_anubis_cbc, new_noekeon_cbc, new_khazad_cbc, new_serpent_cbc, new_desx_cbc
    ],
    rounds: [new_rc2_cbc, new_rc5_cbc, new_camellia_cbc, new_multi2_cbc],
);

#[wasm_bindgen]
impl BlockCipher {
    #[wasm_bindgen]
    pub fn encrypt(&mut self, data: &mut [u8], pos: usize) -> Result<usize, JsValue> {
        match self.0.encrypt(data, pos) {
            Ok(len) => Ok(len),
            Err(e) => Err(JsValue::from_str(&format!("Encryption failed: {:?}", e))),
        }
    }

    #[wasm_bindgen]
    pub fn decrypt(&mut self, data: &mut [u8]) -> Result<usize, JsValue> {
        match self.0.decrypt(data) {
            Ok(len) => Ok(len),
            Err(e) => Err(JsValue::from_str(&format!("Decryption failed: {:?}", e))),
        }
    }
}
