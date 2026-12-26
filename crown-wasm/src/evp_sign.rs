use crown::ed25519::{Ed25519PrivateKey, Ed25519PublicKey, Ed25519Signature};
use wasm_bindgen::prelude::*;

struct WasmRng;

impl crown::rng::Rng for WasmRng {
    fn fill_bytes(&mut self, out: &mut [u8]) {
        let _ = getrandom::fill(out);
    }
}

#[wasm_bindgen]
pub fn ed25519_keygen() -> Result<Vec<u8>, JsValue> {
    let sk = Ed25519PrivateKey::generate(&mut WasmRng);
    let pk = sk.public_key();
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(sk.to_bytes().as_slice());
    out.extend_from_slice(pk.as_bytes());
    Ok(out)
}

#[wasm_bindgen]
pub fn ed25519_sign(secret: &[u8], msg: &[u8]) -> Result<Vec<u8>, JsValue> {
    let sk = Ed25519PrivateKey::from_slice(secret)
        .map_err(|_| JsValue::from_str("secret must be 32 bytes"))?;
    Ok(sk.sign(msg).to_bytes().to_vec())
}

#[wasm_bindgen]
pub fn ed25519_verify(public: &[u8], msg: &[u8], sig: &[u8]) -> Result<bool, JsValue> {
    let pk = Ed25519PublicKey::from_slice(public)
        .map_err(|_| JsValue::from_str("bad key/signature length"))?;
    let sg = Ed25519Signature::from_slice(sig)
        .map_err(|_| JsValue::from_str("bad key/signature length"))?;
    Ok(pk.verify(msg, &sg).is_ok())
}
