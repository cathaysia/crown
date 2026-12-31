use crown::ml_kem::{MlKemPrivateKey, MlKemPublicKey, MlKemVariant};
use wasm_bindgen::prelude::*;

fn variant_of(bits: u32) -> Result<MlKemVariant, JsValue> {
    match bits {
        512 => Ok(MlKemVariant::MlKem512),
        768 => Ok(MlKemVariant::MlKem768),
        1024 => Ok(MlKemVariant::MlKem1024),
        _ => Err(JsValue::from_str("variant must be 512/768/1024")),
    }
}

/// Returns `public || private`.
#[wasm_bindgen]
pub fn ml_kem_keygen(variant: u32, seed: &[u8]) -> Result<Vec<u8>, JsValue> {
    let var = variant_of(variant)?;
    let s: &[u8; 64] = seed
        .try_into()
        .map_err(|_| JsValue::from_str("seed must be 64 bytes"))?;
    let sk =
        MlKemPrivateKey::from_seed(var, s).map_err(|e| JsValue::from_str(&format!("{:?}", e)))?;
    let pk = sk.public_key();
    let secret = zeroize::Zeroizing::new(sk.to_bytes().to_vec());
    let mut out = pk.to_bytes().to_vec();
    out.extend_from_slice(&secret);
    Ok(out)
}

/// Returns `ciphertext || shared_secret`.
#[wasm_bindgen]
pub fn ml_kem_encapsulate(variant: u32, public: &[u8], message: &[u8]) -> Result<Vec<u8>, JsValue> {
    let var = variant_of(variant)?;
    let m: &[u8; 32] = message
        .try_into()
        .map_err(|_| JsValue::from_str("message must be 32 bytes"))?;
    let pk = MlKemPublicKey::from_bytes(var, public)
        .map_err(|e| JsValue::from_str(&format!("{:?}", e)))?;
    let (ct, ss) = pk
        .encapsulate_deterministic(m)
        .map_err(|e| JsValue::from_str(&format!("{:?}", e)))?;
    let shared = zeroize::Zeroizing::new(ss.as_bytes().to_vec());
    let mut out = ct;
    out.extend_from_slice(&shared);
    Ok(out)
}

#[wasm_bindgen]
pub fn ml_kem_decapsulate(
    variant: u32,
    private: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, JsValue> {
    let var = variant_of(variant)?;
    let sk = MlKemPrivateKey::from_bytes(var, private)
        .map_err(|e| JsValue::from_str(&format!("{:?}", e)))?;
    let shared = sk
        .decapsulate(ciphertext)
        .map_err(|e| JsValue::from_str(&format!("{:?}", e)))?;
    let shared = zeroize::Zeroizing::new(shared.as_bytes().to_vec());
    Ok(shared.to_vec())
}
