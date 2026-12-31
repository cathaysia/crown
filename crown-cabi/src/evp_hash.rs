use super::*;
use crown::core::{ExtendableOutput, Update, XofReader};
use crown::envelope::EvpHash;
use crown::hash::sha3::{self, Shake, ShakeReader};
use crown::hash::{Hash as CrownHash, HashUser};
use crown::hazmat::envelope::EvpHashHazmatExt;
use crown::legacy::envelope::EvpHashLegacyExt;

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
        normal: [$(($c_fn:ident, $evp_fn:ident, $c_hmac_fn:ident, $evp_hmac_fn:ident)),* $(,)?],
        xof: [$(($c_xof_fn:ident, $c_xof_hmac_fn:ident, $evp_xof_hmac_fn:ident, $xof_kind:ident)),* $(,)?],
        variant: [$(($c_var_fn:ident, $evp_var_fn:ident)),* $(,)?] $(,)?
    ) => {
        $(
            #[unsafe(no_mangle)]
            pub unsafe extern "C" fn $c_fn() -> *mut Self {
crate::ffi_catch(move || {
                match EvpHash::$evp_fn() {
                    Ok(hash) => Box::into_raw(Box::new(Self::from_digest(hash))),
                    Err(err) => { crate::set_last_crypto_error(&err); std::ptr::null_mut() },
                }
            })
}

            #[unsafe(no_mangle)]
            pub unsafe extern "C" fn $c_hmac_fn(
                key: *const u8,
                key_len: usize,
            ) -> *mut Self {
crate::ffi_catch(move || {
                unsafe {
                    let key_slice = match slice_from_raw_parts(key, key_len) {
                        Some(slice) => slice,
                        None => return std::ptr::null_mut(),
                    };

                    match EvpHash::$evp_hmac_fn(key_slice) {
                        Ok(hash) => Box::into_raw(Box::new(Self::from_digest(hash))),
                        Err(err) => { crate::set_last_crypto_error(&err); std::ptr::null_mut() },
                    }
                }
            })
}
        )*
        $(
            #[unsafe(no_mangle)]
            pub unsafe extern "C" fn $c_xof_fn() -> *mut Self {
crate::ffi_catch(move || {
                Box::into_raw(Box::new(Self::from_xof(XofKind::$xof_kind)))
            })
}

            #[unsafe(no_mangle)]
            pub unsafe extern "C" fn $c_xof_hmac_fn(
                key: *const u8,
                key_len: usize,
            ) -> *mut Self {
crate::ffi_catch(move || {
                unsafe {
                    let key_slice = match slice_from_raw_parts(key, key_len) {
                        Some(slice) => slice,
                        None => return std::ptr::null_mut(),
                    };

                    match EvpHash::$evp_xof_hmac_fn(key_slice) {
                        Ok(hash) => Box::into_raw(Box::new(Self::from_digest(hash))),
                        Err(err) => { crate::set_last_crypto_error(&err); std::ptr::null_mut() },
                    }
                }
            })
}
        )*
        $(
            #[unsafe(no_mangle)]
            pub unsafe extern "C" fn $c_var_fn(
                key: *const u8,
                key_len: usize,
                output_len: usize,
            ) -> *mut Self {
crate::ffi_catch(move || {
                unsafe {
                    let key_opt = if key.is_null() {
                        if key_len != 0 {
                            return std::ptr::null_mut();
                        }
                        None
                    } else {
                        match slice_from_raw_parts(key, key_len) {
                            Some(slice) => Some(slice),
                            None => return std::ptr::null_mut(),
                        }
                    };

                    match EvpHash::$evp_var_fn(key_opt, output_len) {
                        Ok(hash) => Box::into_raw(Box::new(Self::from_digest(hash))),
                        Err(err) => { crate::set_last_crypto_error(&err); std::ptr::null_mut() },
                    }
                }
            })
}
        )*
    };
}

impl Hash {
    impl_hash_methods!(
        normal: [
            (crown_hash_new_md2, new_md2, crown_hash_new_md2_hmac, new_md2_hmac),
            (crown_hash_new_md4, new_md4, crown_hash_new_md4_hmac, new_md4_hmac),
            (crown_hash_new_md5, new_md5, crown_hash_new_md5_hmac, new_md5_hmac),
            (crown_hash_new_sha1, new_sha1, crown_hash_new_sha1_hmac, new_sha1_hmac),
            (crown_hash_new_sha224, new_sha224, crown_hash_new_sha224_hmac, new_sha224_hmac),
            (crown_hash_new_sha256, new_sha256, crown_hash_new_sha256_hmac, new_sha256_hmac),
            (crown_hash_new_sha384, new_sha384, crown_hash_new_sha384_hmac, new_sha384_hmac),
            (crown_hash_new_sha512, new_sha512, crown_hash_new_sha512_hmac, new_sha512_hmac),
            (crown_hash_new_sha512_224, new_sha512_224, crown_hash_new_sha512_224_hmac, new_sha512_224_hmac),
            (crown_hash_new_sha512_256, new_sha512_256, crown_hash_new_sha512_256_hmac, new_sha512_256_hmac),
            (crown_hash_new_sha3_224, new_sha3_224, crown_hash_new_sha3_224_hmac, new_sha3_224_hmac),
            (crown_hash_new_sha3_256, new_sha3_256, crown_hash_new_sha3_256_hmac, new_sha3_256_hmac),
            (crown_hash_new_sha3_384, new_sha3_384, crown_hash_new_sha3_384_hmac, new_sha3_384_hmac),
            (crown_hash_new_sha3_512, new_sha3_512, crown_hash_new_sha3_512_hmac, new_sha3_512_hmac),
            (crown_hash_new_sm3, new_sm3, crown_hash_new_sm3_hmac, new_sm3_hmac),
            (crown_hash_new_md5_sha1, new_md5_sha1, crown_hash_new_md5_sha1_hmac, new_md5_sha1_hmac),
            (crown_hash_new_ripemd160, new_ripemd160, crown_hash_new_ripemd160_hmac, new_ripemd160_hmac),
            (crown_hash_new_mdc2, new_mdc2, crown_hash_new_mdc2_hmac, new_mdc2_hmac),
            (crown_hash_new_whirlpool, new_whirlpool, crown_hash_new_whirlpool_hmac, new_whirlpool_hmac),
        ],
        xof: [
            (crown_hash_new_shake128, crown_hash_new_shake128_hmac, new_shake128_hmac, Shake128),
            (crown_hash_new_shake256, crown_hash_new_shake256_hmac, new_shake256_hmac, Shake256),
        ],
        variant: [
            (crown_hash_new_blake2s, new_blake2s),
            (crown_hash_new_blake2b, new_blake2b),
        ],
    );

    /// Absorb `data[..len]` into the running hash or XOF state.
    ///
    /// Returns the number of bytes absorbed on success, or `-1` on error
    /// (including null `hash`, `(NULL, len > 0)`, `len > i32::MAX`, or writing
    /// to an XOF that has already entered its squeezing phase).
    ///
    /// # Safety
    /// - `hash` must be null or a uniquely borrowed `Hash` handle.
    /// - `data` must be valid for `len` readable bytes (or null when `len == 0`).
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn crown_hash_write(hash: *mut Self, data: *const u8, len: usize) -> i32 {
        crate::ffi_catch(move || {
            // SAFETY: caller guarantees `hash` is null or a valid uniquely borrowed handle.
            let Some(hash) = (unsafe { ref_from_ptr_mut(hash) }) else {
                return -1;
            };
            if len > i32::MAX as usize {
                return -1;
            }
            // SAFETY: caller guarantees `data` is valid for `len` readable bytes when non-null.
            let Some(data_slice) = (unsafe { optional_slice(data, len) }) else {
                return -1;
            };
            match &mut hash.0 {
                FfiHashInner::Digest { hash, cached } => {
                    if !data_slice.is_empty() {
                        hash.update(data_slice);
                        *cached = None;
                    }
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
        })
    }

    /// Flush the hash writer (no-op for valid handles). Returns `0` on success
    /// or `-1` if `hash` is null.
    ///
    /// # Safety
    /// `hash` must be null or a uniquely borrowed `Hash` handle.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn crown_hash_flush(hash: *mut Self) -> i32 {
        crate::ffi_catch(move || {
            if hash.is_null() {
                return -1;
            }
            0
        })
    }

    /// Read digest bytes (or squeeze XOF bytes) into `buf[..len]`.
    ///
    /// Returns the number of bytes written on success, or `-1` on error
    /// (including null `hash`, `(NULL, len > 0)`, or `len > i32::MAX`).
    ///
    /// # Safety
    /// - `hash` must be null or a uniquely borrowed `Hash` handle.
    /// - `buf` must be valid for `len` writable bytes (or null when `len == 0`).
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn crown_hash_read(hash: *mut Self, buf: *mut u8, len: usize) -> i32 {
        crate::ffi_catch(move || {
            // SAFETY: caller guarantees `hash` is null or a valid uniquely borrowed handle.
            let Some(hash) = (unsafe { ref_from_ptr_mut(hash) }) else {
                return -1;
            };
            if len > i32::MAX as usize {
                return -1;
            }
            // SAFETY: caller guarantees `buf` is valid for `len` writable bytes when non-null.
            let Some(buf_slice) = (unsafe { optional_slice_mut(buf, len) }) else {
                return -1;
            };
            if buf_slice.is_empty() {
                return 0;
            }
            match &mut hash.0 {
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
        })
    }

    /// Compute the current digest into `output[..output_len]`.
    ///
    /// Returns the digest length in bytes on success, or `-1` on error.
    ///
    /// # Safety
    /// - `hash` must be null or a uniquely borrowed `Hash` handle.
    /// - `output` must be valid for `output_len` writable bytes.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn crown_hash_sum(
        hash: *mut Self,
        output: *mut u8,
        output_len: usize,
    ) -> i32 {
        crate::ffi_catch(move || {
            // SAFETY: caller guarantees `hash` is null or a valid uniquely borrowed handle.
            let Some(hash) = (unsafe { ref_from_ptr_mut(hash) }) else {
                return -1;
            };
            if output.is_null() {
                return -1;
            }

            let result = match &mut hash.0 {
                FfiHashInner::Digest { hash, .. } => hash.sum(),
                FfiHashInner::Xof { kind, state } => state.sum(kind.size()),
            };
            if output_len < result.len() || result.len() > i32::MAX as usize {
                return -1;
            }

            // SAFETY: `output` is non-null and caller guarantees at least `output_len >= result.len()` writable bytes.
            unsafe { std::ptr::copy_nonoverlapping(result.as_ptr(), output, result.len()) };
            result.len() as i32
        })
    }

    /// Reset the hash or XOF state to its initial state. Passing null is a no-op.
    ///
    /// # Safety
    /// `hash` must be null or a uniquely borrowed `Hash` handle.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn crown_hash_reset(hash: *mut Self) {
        crate::ffi_catch(move || {
            // SAFETY: caller guarantees `hash` is null or a valid uniquely borrowed handle.
            let Some(hash) = (unsafe { ref_from_ptr_mut(hash) }) else {
                return;
            };
            match &mut hash.0 {
                FfiHashInner::Digest { hash, cached } => {
                    hash.reset();
                    *cached = None;
                }
                FfiHashInner::Xof { kind, state } => {
                    **state = kind.new_state();
                }
            }
        })
    }

    /// Return the digest output size in bytes, or `0` if `hash` is null.
    ///
    /// # Safety
    /// `hash` must be null or a valid `Hash` handle.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn crown_hash_size(hash: *const Self) -> usize {
        crate::ffi_catch(move || {
            // SAFETY: caller guarantees `hash` is null or a valid `Hash` handle.
            let Some(hash) = (unsafe { ref_from_ptr(hash) }) else {
                return 0;
            };
            match &hash.0 {
                FfiHashInner::Digest { hash, .. } => hash.size(),
                FfiHashInner::Xof { kind, .. } => kind.size(),
            }
        })
    }

    /// Return the hash internal block size in bytes, or `0` if `hash` is null.
    ///
    /// # Safety
    /// `hash` must be null or a valid `Hash` handle.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn crown_hash_block_size(hash: *const Self) -> usize {
        crate::ffi_catch(move || {
            // SAFETY: caller guarantees `hash` is null or a valid `Hash` handle.
            let Some(hash) = (unsafe { ref_from_ptr(hash) }) else {
                return 0;
            };
            match &hash.0 {
                FfiHashInner::Digest { hash, .. } => hash.block_size(),
                FfiHashInner::Xof { kind, .. } => kind.block_size(),
            }
        })
    }

    /// Free a `Hash` handle. Passing null is a no-op.
    ///
    /// # Safety
    /// `hash` must be null or a pointer returned by `crown_hash_new_*` that has not
    /// already been freed.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn crown_hash_free(hash: *mut Self) {
        crate::ffi_catch(move || {
            if !hash.is_null() {
                // SAFETY: caller transfers unique ownership of a live `Hash`.
                unsafe {
                    let _ = Box::from_raw(hash);
                }
            }
        })
    }
}
