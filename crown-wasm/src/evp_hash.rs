use crown::core::{ExtendableOutput, Update, XofReader};
use crown::envelope::EvpHash;
use crown::hash::sha3::{self, Shake, ShakeReader};
use crown::hash::{Hash as CrownHash, HashUser};
use crown::hazmat::envelope::EvpHashHazmatExt;
use crown::legacy::envelope::EvpHashLegacyExt;
use wasm_bindgen::prelude::*;

#[derive(Clone, Copy)]
enum XofKind {
    Shake128,
    Shake256,
}

impl XofKind {
    fn new_state(self) -> XofState {
        match self {
            XofKind::Shake128 => XofState::Absorbing128(sha3::new_shake128()),
            XofKind::Shake256 => XofState::Absorbing256(sha3::new_shake256()),
        }
    }

    fn size(self) -> usize {
        match self {
            XofKind::Shake128 => 32,
            XofKind::Shake256 => 64,
        }
    }

    fn block_size(self) -> usize {
        match self {
            XofKind::Shake128 => 168,
            XofKind::Shake256 => 136,
        }
    }
}

enum XofState {
    Absorbing128(Shake<32>),
    Absorbing256(Shake<64>),
    Squeezing(ShakeReader),
}

impl XofState {
    fn update(&mut self, data: &[u8]) -> bool {
        match self {
            XofState::Absorbing128(xof) => {
                xof.update(data);
                true
            }
            XofState::Absorbing256(xof) => {
                xof.update(data);
                true
            }
            XofState::Squeezing(_) => false,
        }
    }

    fn squeeze(&mut self, buf: &mut [u8]) {
        match self {
            XofState::Absorbing128(xof) => {
                let mut reader = xof.clone().finalize_xof();
                reader.squeeze(buf);
                *self = XofState::Squeezing(reader);
            }
            XofState::Absorbing256(xof) => {
                let mut reader = xof.clone().finalize_xof();
                reader.squeeze(buf);
                *self = XofState::Squeezing(reader);
            }
            XofState::Squeezing(reader) => reader.squeeze(buf),
        }
    }

    fn sum(&mut self, default_len: usize) -> Vec<u8> {
        match self {
            XofState::Absorbing128(xof) => xof.sum().to_vec(),
            XofState::Absorbing256(xof) => xof.sum().to_vec(),
            XofState::Squeezing(reader) => {
                let mut out = vec![0u8; default_len];
                reader.clone().squeeze(&mut out);
                out
            }
        }
    }
}

enum WasmHashInner {
    Digest {
        hash: EvpHash,
        cached: Option<(Vec<u8>, usize)>,
    },
    Xof {
        kind: XofKind,
        state: Box<XofState>,
    },
}

#[wasm_bindgen]
pub struct Hash(WasmHashInner);

impl Hash {
    fn from_digest(hash: EvpHash) -> Self {
        Self(WasmHashInner::Digest { hash, cached: None })
    }

    fn from_xof(kind: XofKind) -> Self {
        Self(WasmHashInner::Xof {
            kind,
            state: Box::new(kind.new_state()),
        })
    }
}

macro_rules! impl_hash_methods {
    (
        normal: [$(($fn_new:ident, $fn_hmac:ident)),* $(,)?],
        xof: [$(($xof_fn:ident, $xof_hmac_fn:ident, $xof_kind:ident)),* $(,)?],
        variant: [$($var_fn:ident),* $(,)?] $(,)?
    ) => {
        $(
            #[wasm_bindgen]
            impl Hash {
                #[wasm_bindgen]
                pub fn $fn_new() -> Result<Hash, JsValue> {
                    match EvpHash::$fn_new() {
                        Ok(hash) => Ok(Hash::from_digest(hash)),
                        Err(e) => Err(JsValue::from_str(&format!("Failed to create hash: {:?}", e))),
                    }
                }

                #[wasm_bindgen]
                pub fn $fn_hmac(key: &[u8]) -> Result<Hash, JsValue> {
                    match EvpHash::$fn_hmac(key) {
                        Ok(hash) => Ok(Hash::from_digest(hash)),
                        Err(e) => Err(JsValue::from_str(&format!("Failed to create HMAC: {:?}", e))),
                    }
                }
            }
        )*
        $(
            #[wasm_bindgen]
            impl Hash {
                #[wasm_bindgen]
                pub fn $xof_fn() -> Result<Hash, JsValue> {
                    Ok(Hash::from_xof(XofKind::$xof_kind))
                }

                #[wasm_bindgen]
                pub fn $xof_hmac_fn(key: &[u8]) -> Result<Hash, JsValue> {
                    match EvpHash::$xof_hmac_fn(key) {
                        Ok(hash) => Ok(Hash::from_digest(hash)),
                        Err(e) => Err(JsValue::from_str(&format!("Failed to create HMAC: {:?}", e))),
                    }
                }
            }
        )*
        $(
            #[wasm_bindgen]
            impl Hash {
                #[wasm_bindgen]
                pub fn $var_fn(key: Option<Vec<u8>>, output_len: usize) -> Result<Hash, JsValue> {
                    let key_opt = key.as_ref().map(|k| k.as_slice());
                    match EvpHash::$var_fn(key_opt, output_len) {
                        Ok(hash) => Ok(Hash::from_digest(hash)),
                        Err(e) => Err(JsValue::from_str(&format!("Failed to create hash: {:?}", e))),
                    }
                }
            }
        )*
    };
}

impl_hash_methods!(
    normal: [
        (new_md2, new_md2_hmac),
        (new_md4, new_md4_hmac),
        (new_md5, new_md5_hmac),
        (new_sha1, new_sha1_hmac),
        (new_sha224, new_sha224_hmac),
        (new_sha256, new_sha256_hmac),
        (new_sha384, new_sha384_hmac),
        (new_sha512, new_sha512_hmac),
        (new_sha512_224, new_sha512_224_hmac),
        (new_sha512_256, new_sha512_256_hmac),
        (new_sha3_224, new_sha3_224_hmac),
        (new_sha3_256, new_sha3_256_hmac),
        (new_sha3_384, new_sha3_384_hmac),
        (new_sha3_512, new_sha3_512_hmac),
        (new_sm3, new_sm3_hmac),
        (new_md5_sha1, new_md5_sha1_hmac),
        (new_ripemd160, new_ripemd160_hmac),
        (new_mdc2, new_mdc2_hmac),
        (new_whirlpool, new_whirlpool_hmac),
    ],
    xof: [
        (new_shake128, new_shake128_hmac, Shake128),
        (new_shake256, new_shake256_hmac, Shake256),
    ],
    variant: [new_blake2s, new_blake2b],
);

#[wasm_bindgen]
impl Hash {
    #[wasm_bindgen]
    pub fn write(&mut self, data: &[u8]) -> Result<usize, JsValue> {
        match &mut self.0 {
            WasmHashInner::Digest { hash, cached } => {
                hash.update(data);
                *cached = None;
                Ok(data.len())
            }
            WasmHashInner::Xof { state, .. } => {
                if state.update(data) {
                    Ok(data.len())
                } else {
                    Err(JsValue::from_str("XOF already finalized for squeezing"))
                }
            }
        }
    }

    #[wasm_bindgen]
    pub fn flush(&mut self) -> Result<(), JsValue> {
        Ok(())
    }

    #[wasm_bindgen]
    pub fn read(&mut self, buf: &mut [u8]) -> Result<usize, JsValue> {
        match &mut self.0 {
            WasmHashInner::Digest { hash, cached } => {
                let (output, pos) = cached.get_or_insert_with(|| (hash.sum(), 0));
                let remaining = output.len().saturating_sub(*pos);
                let to_read = buf.len().min(remaining);
                buf[..to_read].copy_from_slice(&output[*pos..*pos + to_read]);
                *pos += to_read;
                Ok(to_read)
            }
            WasmHashInner::Xof { state, .. } => {
                state.squeeze(buf);
                Ok(buf.len())
            }
        }
    }

    #[wasm_bindgen]
    pub fn sum(&mut self) -> Vec<u8> {
        match &mut self.0 {
            WasmHashInner::Digest { hash, .. } => hash.sum(),
            WasmHashInner::Xof { kind, state } => state.sum(kind.size()),
        }
    }

    #[wasm_bindgen]
    pub fn reset(&mut self) {
        match &mut self.0 {
            WasmHashInner::Digest { hash, cached } => {
                hash.reset();
                *cached = None;
            }
            WasmHashInner::Xof { kind, state } => {
                **state = kind.new_state();
            }
        }
    }

    #[wasm_bindgen]
    pub fn size(&self) -> usize {
        match &self.0 {
            WasmHashInner::Digest { hash, .. } => hash.size(),
            WasmHashInner::Xof { kind, .. } => kind.size(),
        }
    }

    #[wasm_bindgen]
    pub fn block_size(&self) -> usize {
        match &self.0 {
            WasmHashInner::Digest { hash, .. } => hash.block_size(),
            WasmHashInner::Xof { kind, .. } => kind.block_size(),
        }
    }
}
