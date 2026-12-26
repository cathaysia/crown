use super::*;
use crown::core::{ExtendableOutput, Update, XofReader};
use crown::envelope::EvpHash;
use crown::hash::sha3::{self, Shake, ShakeReader};
use crown::hash::{Hash as CrownHash, HashUser};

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

enum FfiHashInner {
    Digest {
        hash: EvpHash,
        cached: Option<(Vec<u8>, usize)>,
    },
    Xof {
        kind: XofKind,
        state: Box<XofState>,
    },
}

pub struct Hash(FfiHashInner);

impl Hash {
    fn from_digest(hash: EvpHash) -> Self {
        Self(FfiHashInner::Digest { hash, cached: None })
    }

    fn from_xof(kind: XofKind) -> Self {
        Self(FfiHashInner::Xof {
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
                #[unsafe(no_mangle)]
                pub unsafe extern "C" fn [<hash_new_ $normal:lower>]() -> *mut Self {
                    match EvpHash::[<new_ $normal:lower>]() {
                        Ok(hash) => Box::into_raw(Box::new(Self::from_digest(hash))),
                        Err(_) => std::ptr::null_mut(),
                    }
                }

                #[unsafe(no_mangle)]
                pub unsafe extern "C" fn [<hash_new_ $normal:lower _hmac>](
                    key: *const u8,
                    key_len: usize
                ) -> *mut Self {
                    unsafe {
                        let key_slice = match slice_from_raw_parts(key, key_len) {
                            Some(slice) => slice,
                            None => return std::ptr::null_mut(),
                        };

                        match EvpHash::[<new_ $normal:lower _hmac>](key_slice) {
                            Ok(hash) => Box::into_raw(Box::new(Self::from_digest(hash))),
                            Err(_) => std::ptr::null_mut(),
                        }
                    }
                }
            }
        )*
        $(
            paste::paste! {
                #[unsafe(no_mangle)]
                pub unsafe extern "C" fn [<hash_new_ $xof_name:lower>]() -> *mut Self {
                    Box::into_raw(Box::new(Self::from_xof(XofKind::$xof_kind)))
                }

                #[unsafe(no_mangle)]
                pub unsafe extern "C" fn [<hash_new_ $xof_name:lower _hmac>](
                    key: *const u8,
                    key_len: usize
                ) -> *mut Self {
                    unsafe {
                        let key_slice = match slice_from_raw_parts(key, key_len) {
                            Some(slice) => slice,
                            None => return std::ptr::null_mut(),
                        };

                        match EvpHash::[<new_ $xof_name:lower _hmac>](key_slice) {
                            Ok(hash) => Box::into_raw(Box::new(Self::from_digest(hash))),
                            Err(_) => std::ptr::null_mut(),
                        }
                    }
                }
            }
        )*
        $(
            paste::paste! {
                #[unsafe(no_mangle)]
                pub unsafe extern "C" fn [<hash_new_ $variant:lower>](
                    key: *const u8,
                    key_len: usize,
                    output_len: usize
                ) -> *mut Self {
                    unsafe {
                        let key_opt = if key.is_null() {
                            None
                        } else {
                            slice_from_raw_parts(key, key_len)
                        };

                        match EvpHash::[<new_ $variant:lower>](key_opt, output_len) {
                            Ok(hash) => Box::into_raw(Box::new(Self::from_digest(hash))),
                            Err(_) => std::ptr::null_mut(),
                        }
                    }
                }
            }
        )*
    };
}

impl Hash {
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

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn hash_write(&mut self, data: *const u8, len: usize) -> i32 {
        if data.is_null() || len == 0 {
            return 0;
        }

        let data_slice = unsafe { std::slice::from_raw_parts(data, len) };
        match &mut self.0 {
            FfiHashInner::Digest { hash, cached } => {
                hash.update(data_slice);
                *cached = None;
                len as i32
            }
            FfiHashInner::Xof { state, .. } => {
                if state.update(data_slice) {
                    len as i32
                } else {
                    -1
                }
            }
        }
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn hash_flush(&mut self) -> i32 {
        0
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn hash_read(&mut self, buf: *mut u8, len: usize) -> i32 {
        if buf.is_null() || len == 0 {
            return 0;
        }

        let buf_slice = unsafe { std::slice::from_raw_parts_mut(buf, len) };
        match &mut self.0 {
            FfiHashInner::Digest { hash, cached } => {
                let (output, pos) = cached.get_or_insert_with(|| (hash.sum(), 0));
                let remaining = output.len().saturating_sub(*pos);
                let to_read = buf_slice.len().min(remaining);
                buf_slice[..to_read].copy_from_slice(&output[*pos..*pos + to_read]);
                *pos += to_read;
                to_read as i32
            }
            FfiHashInner::Xof { state, .. } => {
                state.squeeze(buf_slice);
                buf_slice.len() as i32
            }
        }
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn hash_sum(&mut self, output: *mut u8, output_len: usize) -> i32 {
        if output.is_null() {
            return -1;
        }

        let result = match &mut self.0 {
            FfiHashInner::Digest { hash, .. } => hash.sum(),
            FfiHashInner::Xof { kind, state } => state.sum(kind.size()),
        };
        if output_len < result.len() {
            return -1;
        }

        let output_slice = unsafe { std::slice::from_raw_parts_mut(output, output_len) };
        output_slice[..result.len()].copy_from_slice(&result);
        result.len() as i32
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn hash_reset(&mut self) {
        match &mut self.0 {
            FfiHashInner::Digest { hash, cached } => {
                hash.reset();
                *cached = None;
            }
            FfiHashInner::Xof { kind, state } => {
                **state = kind.new_state();
            }
        }
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn hash_size(&self) -> usize {
        match &self.0 {
            FfiHashInner::Digest { hash, .. } => hash.size(),
            FfiHashInner::Xof { kind, .. } => kind.size(),
        }
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn hash_block_size(&self) -> usize {
        match &self.0 {
            FfiHashInner::Digest { hash, .. } => hash.block_size(),
            FfiHashInner::Xof { kind, .. } => kind.block_size(),
        }
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn hash_free(hash: *mut Self) {
        if !hash.is_null() {
            unsafe {
                let _ = Box::from_raw(hash);
            }
        }
    }
}
