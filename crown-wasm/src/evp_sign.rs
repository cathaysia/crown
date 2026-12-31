use crown::ed25519::{Ed25519PrivateKey, Ed25519PublicKey, Ed25519Signature};
use wasm_bindgen::prelude::*;

struct WasmRng;

impl crown::rng::CryptoRng for WasmRng {
    fn try_fill_bytes(&mut self, out: &mut [u8]) -> crown::error::CryptoResult<()> {
        getrandom::fill(out).map_err(|_| crown::error::CryptoError::RngError)
    }
}

#[wasm_bindgen]
pub fn ed25519_keygen() -> Result<Vec<u8>, JsValue> {
    let sk =
        Ed25519PrivateKey::generate(&mut WasmRng).map_err(|e| JsValue::from_str(&e.to_string()))?;
    let pk = sk.public_key();
    let secret = zeroize::Zeroizing::new(*sk.to_bytes());
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(secret.as_slice());
    out.extend_from_slice(pk.as_bytes());
    Ok(out)
}

#[wasm_bindgen]
pub fn ed25519_sign(secret: &[u8], msg: &[u8]) -> Result<Vec<u8>, JsValue> {
    let secret = zeroize::Zeroizing::new(secret.to_vec());
    let sk = Ed25519PrivateKey::from_slice(&secret)
        .map_err(|_| JsValue::from_str("secret must be 32 bytes"))?;
    Ok(sk.sign(msg).to_bytes().to_vec())
}

#[wasm_bindgen]
pub fn ed25519_verify(public: &[u8], msg: &[u8], sig: &[u8]) -> Result<bool, JsValue> {
    let pk = Ed25519PublicKey::from_slice(public)
        .map_err(|_| JsValue::from_str("bad key/signature length"))?;
    let sg = Ed25519Signature::from_slice(sig)
        .map_err(|_| JsValue::from_str("bad key/signature length"))?;
    Ok(pk.verify_strict(msg, &sg).is_ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ed25519_wasm_keygen_sign_verify() {
        let kp = ed25519_keygen().unwrap();
        assert_eq!(kp.len(), 64);
        let (sk, pk) = kp.split_at(32);
        let msg = b"crown wasm ed25519";
        let mut sig = ed25519_sign(sk, msg).unwrap();
        assert_eq!(sig.len(), 64);
        assert!(ed25519_verify(pk, msg, &sig).unwrap());

        sig[0] ^= 0x01;
        assert!(!ed25519_verify(pk, msg, &sig).unwrap());
    }
}
