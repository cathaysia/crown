use super::*;

fn variant_mldsa(bits: u32) -> Option<crown::ml_dsa::MlDsaVariant> {
    use crown::ml_dsa::MlDsaVariant;
    match bits {
        44 => Some(MlDsaVariant::MlDsa44),
        65 => Some(MlDsaVariant::MlDsa65),
        87 => Some(MlDsaVariant::MlDsa87),
        _ => None,
    }
}

fn variant_slh(name: &str) -> Option<crown::slh_dsa::SlhDsaVariant> {
    crown::slh_dsa::SlhDsaVariant::from_name(name)
}

/// ML-DSA key generation from a 32-byte seed (`variant`: 44, 65, or 87).
///
/// `public_len` and `private_len` are input-output capacity parameters:
/// - Returns `-1` if `public_len` or `private_len` is null, or on invalid input.
/// - Returns `-2` if `public` or `private` is null or either capacity is too
///   small, writing both required lengths without writing to either buffer.
/// - Returns `0` on success.
///
/// # Safety
/// - `seed` must be valid for `seed_len` readable bytes.
/// - `public_len` and `private_len` must be valid for reading and writing `usize`.
/// - When non-null, `public` and `private` must be valid for writing at least
///   `*public_len` and `*private_len` bytes respectively.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_ml_dsa_keygen(
    variant: u32,
    seed: *const u8,
    seed_len: usize,
    public: *mut u8,
    public_len: *mut usize,
    private: *mut u8,
    private_len: *mut usize,
) -> i32 {
    crate::ffi_catch(move || {
        if public_len.is_null() || private_len.is_null() {
            return -1;
        }
        let Some(var) = variant_mldsa(variant) else {
            return -1;
        };
        // SAFETY: caller guarantees `seed` is valid for `seed_len` readable bytes.
        let Some(seed) = (unsafe { slice_from_raw_parts(seed, seed_len) }) else {
            return -1;
        };
        let Ok(s) = <&[u8; 32]>::try_from(seed) else {
            return -1;
        };
        let sk = match crown::ml_dsa::MlDsaPrivateKey::from_seed(var, s) {
            Ok(v) => v,
            Err(err) => {
                crate::set_last_crypto_error(&err);
                return -1;
            }
        };
        let pk = sk.public_key();
        let pkb = pk.to_bytes();
        let skb = sk.to_bytes();
        // SAFETY: caller guarantees `public`/`private` hold `*public_len`/`*private_len` writable bytes.
        unsafe { write_two_buffers(&pkb, public, public_len, &skb, private, private_len) }
    })
}

/// Sign `msg` with context `ctx` using ML-DSA (`variant`: 44, 65, or 87).
///
/// `sig_len` is an input-output capacity parameter:
/// - Returns `-1` if `sig_len` is null or any input is invalid (including
///   `(NULL, len > 0)` for `msg` or `ctx`).
/// - Returns `-2` if `sig` is null or `*sig_len` is too small, writing the
///   required signature length to `*sig_len` without writing to `sig`.
/// - Returns `0` on success.
///
/// # Safety
/// - `private` must be valid for `private_len` readable bytes.
/// - `msg` and `ctx` must be valid for `msg_len` and `ctx_len` readable bytes
///   (or null when their respective length is `0`).
/// - `sig_len` must be valid for reading and writing `usize`.
/// - When non-null, `sig` must be valid for writing at least `*sig_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_ml_dsa_sign(
    variant: u32,
    private: *const u8,
    private_len: usize,
    msg: *const u8,
    msg_len: usize,
    ctx: *const u8,
    ctx_len: usize,
    sig: *mut u8,
    sig_len: *mut usize,
) -> i32 {
    crate::ffi_catch(move || {
        if sig_len.is_null() {
            return -1;
        }
        let Some(var) = variant_mldsa(variant) else {
            return -1;
        };
        use crown::ml_dsa::MlDsaPrivateKey;
        // SAFETY: caller guarantees `private`, `msg`, and `ctx` are valid for their lengths.
        let Some(skb) = (unsafe { slice_from_raw_parts(private, private_len) }) else {
            return -1;
        };
        let sk = match MlDsaPrivateKey::from_bytes(var, skb) {
            Ok(v) => v,
            Err(err) => {
                crate::set_last_crypto_error(&err);
                return -1;
            }
        };
        let Some(msg) = (unsafe { optional_slice(msg, msg_len) }) else {
            return -1;
        };
        let Some(ctx) = (unsafe { optional_slice(ctx, ctx_len) }) else {
            return -1;
        };
        let out = match sk.sign(msg, ctx, None) {
            Ok(v) => v,
            Err(err) => {
                crate::set_last_crypto_error(&err);
                return -1;
            }
        };
        // SAFETY: caller guarantees `sig` holds `*sig_len` writable bytes when non-null.
        unsafe { write_buffer(&out, sig, sig_len) }
    })
}

/// Verify an ML-DSA signature (`variant`: 44, 65, or 87).
///
/// Returns `1` if valid, `0` if authentication fails, or `-1` on invalid
/// arguments (including `(NULL, len > 0)` for `msg` or `ctx`).
///
/// # Safety
/// - `public` and `sig` must be valid for `public_len` and `sig_len` readable bytes.
/// - `msg` and `ctx` must be valid for `msg_len` and `ctx_len` readable bytes
///   (or null when their respective length is `0`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_ml_dsa_verify(
    variant: u32,
    public: *const u8,
    public_len: usize,
    msg: *const u8,
    msg_len: usize,
    ctx: *const u8,
    ctx_len: usize,
    sig: *const u8,
    sig_len: usize,
) -> i32 {
    crate::ffi_catch(move || {
        let Some(var) = variant_mldsa(variant) else {
            return -1;
        };
        use crown::ml_dsa::MlDsaPublicKey;
        // SAFETY: caller guarantees `public`, `msg`, `ctx`, and `sig` are valid for their lengths.
        let Some(pkb) = (unsafe { slice_from_raw_parts(public, public_len) }) else {
            return -1;
        };
        let pk = match MlDsaPublicKey::from_bytes(var, pkb) {
            Ok(v) => v,
            Err(err) => {
                crate::set_last_crypto_error(&err);
                return -1;
            }
        };
        let Some(msg) = (unsafe { optional_slice(msg, msg_len) }) else {
            return -1;
        };
        let Some(ctx) = (unsafe { optional_slice(ctx, ctx_len) }) else {
            return -1;
        };
        let Some(sig) = (unsafe { slice_from_raw_parts(sig, sig_len) }) else {
            return -1;
        };
        match pk.verify(msg, ctx, sig) {
            Ok(()) => 1,
            Err(crown::error::CryptoError::AuthenticationFailed) => 0,
            Err(err) => {
                crate::set_last_crypto_error(&err);
                -1
            }
        }
    })
}

/// SLH-DSA key generation (`name` e.g. `"SLH-DSA-SHA2-128s"`, `seed` is `3n` bytes).
///
/// `public_len` and `private_len` are input-output capacity parameters:
/// - Returns `-1` if `public_len` or `private_len` is null, or on invalid input.
/// - Returns `-2` if `public` or `private` is null or either capacity is too
///   small, writing both required lengths without writing to either buffer.
/// - Returns `0` on success.
///
/// # Safety
/// - `name` and `seed` must be valid for `name_len` and `seed_len` readable bytes.
/// - `public_len` and `private_len` must be valid for reading and writing `usize`.
/// - When non-null, `public` and `private` must be valid for writing at least
///   `*public_len` and `*private_len` bytes respectively.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_slh_dsa_keygen(
    name: *const u8,
    name_len: usize,
    seed: *const u8,
    seed_len: usize,
    public: *mut u8,
    public_len: *mut usize,
    private: *mut u8,
    private_len: *mut usize,
) -> i32 {
    crate::ffi_catch(move || {
        if public_len.is_null() || private_len.is_null() {
            return -1;
        }
        // SAFETY: caller guarantees `name` and `seed` are valid for their lengths.
        let Some(name_bytes) = (unsafe { slice_from_raw_parts(name, name_len) }) else {
            return -1;
        };
        let Ok(name) = std::str::from_utf8(name_bytes) else {
            return -1;
        };
        let Some(var) = variant_slh(name) else {
            return -1;
        };
        let Some(seed) = (unsafe { slice_from_raw_parts(seed, seed_len) }) else {
            return -1;
        };
        let sk = match crown::slh_dsa::SlhDsaPrivateKey::from_seed(var, seed) {
            Ok(v) => v,
            Err(err) => {
                crate::set_last_crypto_error(&err);
                return -1;
            }
        };
        let pk = sk.public_key();
        let pkb = pk.to_bytes();
        let skb = sk.to_bytes();
        // SAFETY: caller guarantees `public`/`private` hold `*public_len`/`*private_len` writable bytes.
        unsafe { write_two_buffers(pkb, public, public_len, skb, private, private_len) }
    })
}

/// Sign `msg` with context `ctx` using SLH-DSA (`name` e.g. `"SLH-DSA-SHA2-128s"`).
///
/// `sig_len` is an input-output capacity parameter:
/// - Returns `-1` if `sig_len` is null or any input is invalid (including
///   `(NULL, len > 0)` for `msg` or `ctx`).
/// - Returns `-2` if `sig` is null or `*sig_len` is too small, writing the
///   required signature length to `*sig_len` without writing to `sig`.
/// - Returns `0` on success.
///
/// # Safety
/// - `name` and `private` must be valid for `name_len` and `private_len` readable bytes.
/// - `msg` and `ctx` must be valid for `msg_len` and `ctx_len` readable bytes
///   (or null when their respective length is `0`).
/// - `sig_len` must be valid for reading and writing `usize`.
/// - When non-null, `sig` must be valid for writing at least `*sig_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_slh_dsa_sign(
    name: *const u8,
    name_len: usize,
    private: *const u8,
    private_len: usize,
    msg: *const u8,
    msg_len: usize,
    ctx: *const u8,
    ctx_len: usize,
    sig: *mut u8,
    sig_len: *mut usize,
) -> i32 {
    crate::ffi_catch(move || {
        if sig_len.is_null() {
            return -1;
        }
        // SAFETY: caller guarantees `name`, `private`, `msg`, and `ctx` are valid for their lengths.
        let Some(name_bytes) = (unsafe { slice_from_raw_parts(name, name_len) }) else {
            return -1;
        };
        let Ok(name) = std::str::from_utf8(name_bytes) else {
            return -1;
        };
        let Some(var) = variant_slh(name) else {
            return -1;
        };
        use crown::slh_dsa::SlhDsaPrivateKey;
        let Some(skb) = (unsafe { slice_from_raw_parts(private, private_len) }) else {
            return -1;
        };
        let sk = match SlhDsaPrivateKey::from_bytes(var, skb) {
            Ok(v) => v,
            Err(err) => {
                crate::set_last_crypto_error(&err);
                return -1;
            }
        };
        let Some(msg) = (unsafe { optional_slice(msg, msg_len) }) else {
            return -1;
        };
        let Some(ctx) = (unsafe { optional_slice(ctx, ctx_len) }) else {
            return -1;
        };
        let out = match sk.sign(msg, ctx, false) {
            Ok(v) => v,
            Err(err) => {
                crate::set_last_crypto_error(&err);
                return -1;
            }
        };
        // SAFETY: caller guarantees `sig` holds `*sig_len` writable bytes when non-null.
        unsafe { write_buffer(&out, sig, sig_len) }
    })
}

/// Verify an SLH-DSA signature (`name` e.g. `"SLH-DSA-SHA2-128s"`).
///
/// Returns `1` if valid, `0` if authentication fails, or `-1` on invalid
/// arguments (including `(NULL, len > 0)` for `msg` or `ctx`).
///
/// # Safety
/// - `name`, `public`, and `sig` must be valid for their respective lengths.
/// - `msg` and `ctx` must be valid for `msg_len` and `ctx_len` readable bytes
///   (or null when their respective length is `0`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_slh_dsa_verify(
    name: *const u8,
    name_len: usize,
    public: *const u8,
    public_len: usize,
    msg: *const u8,
    msg_len: usize,
    ctx: *const u8,
    ctx_len: usize,
    sig: *const u8,
    sig_len: usize,
) -> i32 {
    crate::ffi_catch(move || {
        // SAFETY: caller guarantees `name`, `public`, `msg`, `ctx`, and `sig` are valid for their lengths.
        let Some(name_bytes) = (unsafe { slice_from_raw_parts(name, name_len) }) else {
            return -1;
        };
        let Ok(name) = std::str::from_utf8(name_bytes) else {
            return -1;
        };
        let Some(var) = variant_slh(name) else {
            return -1;
        };
        use crown::slh_dsa::SlhDsaPublicKey;
        let Some(pkb) = (unsafe { slice_from_raw_parts(public, public_len) }) else {
            return -1;
        };
        let pk = match SlhDsaPublicKey::from_bytes(var, pkb) {
            Ok(v) => v,
            Err(err) => {
                crate::set_last_crypto_error(&err);
                return -1;
            }
        };
        let Some(msg) = (unsafe { optional_slice(msg, msg_len) }) else {
            return -1;
        };
        let Some(ctx) = (unsafe { optional_slice(ctx, ctx_len) }) else {
            return -1;
        };
        let Some(sig) = (unsafe { slice_from_raw_parts(sig, sig_len) }) else {
            return -1;
        };
        match pk.verify(msg, ctx, sig, false) {
            Ok(()) => 1,
            Err(crown::error::CryptoError::AuthenticationFailed) => 0,
            Err(err) => {
                crate::set_last_crypto_error(&err);
                -1
            }
        }
    })
}
