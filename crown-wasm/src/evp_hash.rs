use crown::core::{ExtendableOutput, Update, XofReader};
use crown::envelope::EvpHash;
use crown::hash::sha3::{self, Shake, ShakeReader};
use crown::hash::{Hash as CrownHash, HashUser};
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
        normal: [$($normal:ident),* $(,)?],
        xof: [$(($xof_name:ident, $xof_kind:ident)),* $(,)?],
        variant: [$($variant:ident),* $(,)?] $(,)?
    ) => {
        $(
            paste::paste! {
                #[wasm_bindgen]
                impl Hash {
                    #[wasm_bindgen]
                    pub fn [<new_ $normal:lower>]() -> Result<Hash, JsValue> {
                        match EvpHash::[<new_ $normal:lower>]() {
                            Ok(hash) => Ok(Hash::from_digest(hash)),
                            Err(e) => Err(JsValue::from_str(&format!("Failed to create hash: {:?}", e))),
                        }
                    }

                    #[wasm_bindgen]
                    pub fn [<new_ $normal:lower _hmac>](key: &[u8]) -> Result<Hash, JsValue> {
                        match EvpHash::[<new_ $normal:lower _hmac>](key) {
                            Ok(hash) => Ok(Hash::from_digest(hash)),
                            Err(e) => Err(JsValue::from_str(&format!("Failed to create HMAC: {:?}", e))),
                        }
                    }
                }
            }
        )*
        $(
            paste::paste! {
                #[wasm_bindgen]
                impl Hash {
                    #[wasm_bindgen]
                    pub fn [<new_ $xof_name:lower>]() -> Result<Hash, JsValue> {
                        Ok(Hash::from_xof(XofKind::$xof_kind))
                    }

                    #[wasm_bindgen]
                    pub fn [<new_ $xof_name:lower _hmac>](key: &[u8]) -> Result<Hash, JsValue> {
                        match EvpHash::[<new_ $xof_name:lower _hmac>](key) {
                            Ok(hash) => Ok(Hash::from_digest(hash)),
                            Err(e) => Err(JsValue::from_str(&format!("Failed to create HMAC: {:?}", e))),
                        }
                    }
                }
            }
        )*
        $(
            paste::paste! {
                #[wasm_bindgen]
                impl Hash {
                    #[wasm_bindgen]
                    pub fn [<new_ $variant:lower>](key: Option<Vec<u8>>, output_len: usize) -> Result<Hash, JsValue> {
                        let key_opt = key.as_ref().map(|k| k.as_slice());
                        match EvpHash::[<new_ $variant:lower>](key_opt, output_len) {
                            Ok(hash) => Ok(Hash::from_digest(hash)),
                            Err(e) => Err(JsValue::from_str(&format!("Failed to create hash: {:?}", e))),
                        }
                    }
                }
            }
        )*
    };
}

impl_hash_methods!(
    normal: [
        md2, md4, md5, sha1, sha224, sha256, sha384, sha512,
        sha512_224, sha512_256, sha3_224, sha3_256, sha3_384,
        sha3_512, sm3, md5_sha1, ripemd160, mdc2, whirlpool
    ],
    xof: [
        (shake128, Shake128),
        (shake256, Shake256),
    ],
    variant: [blake2s, blake2b],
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
