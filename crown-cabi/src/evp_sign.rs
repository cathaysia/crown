use super::*;
use crate::math::OsRng;
use crown::ed25519::{Ed25519PrivateKey, Ed25519PublicKey, Ed25519Signature};

/// Ed25519 keygen. Writes 32-byte seed to `seed`, 32-byte public to `public`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_ed25519_keygen(seed: *mut u8, public: *mut u8) -> i32 {
    crate::ffi_catch(move || {
        if seed.is_null() || public.is_null() {
            return -1;
        }
        let Ok(sk) = Ed25519PrivateKey::generate(&mut OsRng) else {
            return -1;
        };
        let sk_bytes = zeroize::Zeroizing::new(*sk.to_bytes());
        let pk = sk.public_key();
        unsafe {
            std::ptr::copy_nonoverlapping(sk_bytes.as_ptr(), seed, 32);
            std::ptr::copy_nonoverlapping(pk.as_bytes().as_ptr(), public, 32);
        }
        0
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_ed25519_sign(
    secret: *const u8,
    secret_len: usize,
    msg: *const u8,
    msg_len: usize,
    sig: *mut u8,
) -> i32 {
    crate::ffi_catch(move || {
        if sig.is_null() {
            return -1;
        }
        unsafe {
            let Some(secret) = slice_from_raw_parts(secret, secret_len) else {
                return -1;
            };
            let Ok(sk) = Ed25519PrivateKey::from_slice(secret) else {
                return -1;
            };
            let Some(msg) = optional_slice(msg, msg_len) else {
                return -1;
            };
            let out = sk.sign(msg);
            std::ptr::copy_nonoverlapping(out.as_bytes().as_ptr(), sig, 64);
        }
        0
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_ed25519_verify(
    public: *const u8,
    public_len: usize,
    msg: *const u8,
    msg_len: usize,
    sig: *const u8,
    sig_len: usize,
) -> i32 {
    crate::ffi_catch(move || unsafe {
        let Some(public) = slice_from_raw_parts(public, public_len) else {
            return -1;
        };
        let Ok(pk) = Ed25519PublicKey::from_slice(public) else {
            return -1;
        };
        let Some(msg) = optional_slice(msg, msg_len) else {
            return -1;
        };
        let Some(sig) = slice_from_raw_parts(sig, sig_len) else {
            return -1;
        };
        let Ok(sg) = Ed25519Signature::from_slice(sig) else {
            return -1;
        };
        if pk.verify(msg, &sg).is_ok() {
            1
        } else {
            0
        }
    })
}

/// Strict Ed25519 verification. Same ABI as `crown_ed25519_verify`, but rejects
/// non-canonical and small-order points via `verify_strict`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_ed25519_verify_strict(
    public: *const u8,
    public_len: usize,
    msg: *const u8,
    msg_len: usize,
    sig: *const u8,
    sig_len: usize,
) -> i32 {
    crate::ffi_catch(move || unsafe {
        let Some(public) = slice_from_raw_parts(public, public_len) else {
            return -1;
        };
        let Ok(pk) = Ed25519PublicKey::from_slice(public) else {
            return -1;
        };
        let Some(msg) = optional_slice(msg, msg_len) else {
            return -1;
        };
        let Some(sig) = slice_from_raw_parts(sig, sig_len) else {
            return -1;
        };
        let Ok(sg) = Ed25519Signature::from_slice(sig) else {
            return -1;
        };
        if pk.verify_strict(msg, &sg).is_ok() {
            1
        } else {
            0
        }
    })
}

use crown::ed448::{Ed448PrivateKey, Ed448PublicKey, Ed448Signature};

fn ed448_context<'a>(ptr: *const u8, len: usize) -> Result<&'a [u8], i32> {
    match unsafe { optional_bytes(ptr, len) } {
        Ok(Some(bytes)) => Ok(bytes),
        Ok(None) => Ok(&[]),
        Err(()) => Err(-1),
    }
}

/// Ed448 keygen. Writes a 57-byte seed to `seed` and a 57-byte public key to `public`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_ed448_keygen(seed: *mut u8, public: *mut u8) -> i32 {
    crate::ffi_catch(move || {
        if seed.is_null() || public.is_null() {
            return crate::fail(crate::CROWN_ERR_NULL, b"null pointer\0");
        }
        let Ok(sk) = Ed448PrivateKey::generate(&mut OsRng) else {
            return crate::fail(crate::CROWN_ERR_RNG, b"random number generator failure\0");
        };
        let sk_bytes = zeroize::Zeroizing::new(*sk.to_bytes());
        let pk = sk.public_key();
        unsafe {
            std::ptr::copy_nonoverlapping(sk_bytes.as_ptr(), seed, sk_bytes.len());
            std::ptr::copy_nonoverlapping(pk.as_bytes().as_ptr(), public, pk.as_bytes().len());
        }
        0
    })
}

/// Ed448 sign. `context` may be `NULL, 0` for the empty context (at most 255 bytes).
/// Writes a 114-byte signature to `sig`.
///
/// # Safety
/// `secret` is a 57-byte seed. `sig` must be writable for 114 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_ed448_sign(
    secret: *const u8,
    secret_len: usize,
    msg: *const u8,
    msg_len: usize,
    context: *const u8,
    context_len: usize,
    sig: *mut u8,
) -> i32 {
    crate::ffi_catch(move || {
        if sig.is_null() {
            return crate::fail(crate::CROWN_ERR_NULL, b"null pointer\0");
        }
        unsafe {
            let Some(secret) = slice_from_raw_parts(secret, secret_len) else {
                return -1;
            };
            let Ok(sk) = Ed448PrivateKey::from_slice(secret) else {
                return crate::fail(crate::CROWN_ERR_INVALID_KEY, b"invalid key\0");
            };
            let Some(msg) = optional_slice(msg, msg_len) else {
                return -1;
            };
            let Ok(context) = ed448_context(context, context_len) else {
                return -1;
            };
            let Ok(out) = sk.sign(msg, context) else {
                return crate::fail(crate::CROWN_ERR_INVALID_ARGUMENT, b"invalid parameter\0");
            };
            std::ptr::copy_nonoverlapping(out.as_bytes().as_ptr(), sig, out.as_bytes().len());
        }
        0
    })
}

#[allow(clippy::too_many_arguments)]
fn ed448_verify(
    strict: bool,
    public: *const u8,
    public_len: usize,
    msg: *const u8,
    msg_len: usize,
    context: *const u8,
    context_len: usize,
    sig: *const u8,
    sig_len: usize,
) -> i32 {
    let Some(public) = (unsafe { slice_from_raw_parts(public, public_len) }) else {
        return -1;
    };
    let Ok(pk) = Ed448PublicKey::from_slice(public) else {
        return crate::fail(crate::CROWN_ERR_INVALID_KEY, b"invalid key\0");
    };
    let Some(msg) = (unsafe { optional_slice(msg, msg_len) }) else {
        return -1;
    };
    let Ok(context) = ed448_context(context, context_len) else {
        return -1;
    };
    let Some(sig) = (unsafe { slice_from_raw_parts(sig, sig_len) }) else {
        return -1;
    };
    let Ok(sg) = Ed448Signature::from_slice(sig) else {
        return crate::fail(
            crate::CROWN_ERR_INVALID_LENGTH,
            b"invalid signature length\0",
        );
    };
    let result = if strict {
        pk.verify_strict(msg, context, &sg)
    } else {
        pk.verify(msg, context, &sg)
    };
    match result {
        Ok(()) => 1,
        Err(err) => {
            crate::ffi_error::set_last_crypto_error(&err);
            0
        }
    }
}

/// Ed448 verify. Returns 1 when valid, 0 on mismatch, -1 on error.
///
/// # Safety
/// Pointers follow the usual null/length rules. `NULL, 0` context is empty.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_ed448_verify(
    public: *const u8,
    public_len: usize,
    msg: *const u8,
    msg_len: usize,
    context: *const u8,
    context_len: usize,
    sig: *const u8,
    sig_len: usize,
) -> i32 {
    crate::ffi_catch(move || {
        ed448_verify(
            false,
            public,
            public_len,
            msg,
            msg_len,
            context,
            context_len,
            sig,
            sig_len,
        )
    })
}

/// Strict Ed448 verify (rejects small-order points). Same return codes as [`crown_ed448_verify`].
///
/// # Safety
/// Same as [`crown_ed448_verify`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_ed448_verify_strict(
    public: *const u8,
    public_len: usize,
    msg: *const u8,
    msg_len: usize,
    context: *const u8,
    context_len: usize,
    sig: *const u8,
    sig_len: usize,
) -> i32 {
    crate::ffi_catch(move || {
        ed448_verify(
            true,
            public,
            public_len,
            msg,
            msg_len,
            context,
            context_len,
            sig,
            sig_len,
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ed25519_cabi_keygen_sign_verify() {
        unsafe {
            let (mut seed, mut pk) = ([0u8; 32], [0u8; 32]);
            assert_eq!(crown_ed25519_keygen(seed.as_mut_ptr(), pk.as_mut_ptr()), 0);

            let msg = b"crown cabi ed25519";
            let mut sig = [0u8; 64];
            assert_eq!(
                crown_ed25519_sign(
                    seed.as_ptr(),
                    seed.len(),
                    msg.as_ptr(),
                    msg.len(),
                    sig.as_mut_ptr(),
                ),
                0
            );
            assert_eq!(
                crown_ed25519_verify(
                    pk.as_ptr(),
                    pk.len(),
                    msg.as_ptr(),
                    msg.len(),
                    sig.as_ptr(),
                    sig.len(),
                ),
                1
            );
            assert_eq!(
                crown_ed25519_verify_strict(
                    pk.as_ptr(),
                    pk.len(),
                    msg.as_ptr(),
                    msg.len(),
                    sig.as_ptr(),
                    sig.len(),
                ),
                1
            );

            sig[0] ^= 0x01;
            assert_eq!(
                crown_ed25519_verify(
                    pk.as_ptr(),
                    pk.len(),
                    msg.as_ptr(),
                    msg.len(),
                    sig.as_ptr(),
                    sig.len(),
                ),
                0
            );
        }
    }

    #[test]
    fn ed448_cabi_keygen_sign_verify() {
        unsafe {
            let (mut seed, mut pk) = ([0u8; 57], [0u8; 57]);
            assert_eq!(crown_ed448_keygen(seed.as_mut_ptr(), pk.as_mut_ptr()), 0);
            assert_eq!(
                crown_ed448_keygen(std::ptr::null_mut(), pk.as_mut_ptr()),
                -1
            );

            let msg = b"crown cabi ed448";
            let mut sig = [0u8; 114];
            assert_eq!(
                crown_ed448_sign(
                    seed.as_ptr(),
                    seed.len(),
                    msg.as_ptr(),
                    msg.len(),
                    std::ptr::null(),
                    0,
                    sig.as_mut_ptr(),
                ),
                0
            );
            assert_eq!(
                crown_ed448_verify(
                    pk.as_ptr(),
                    pk.len(),
                    msg.as_ptr(),
                    msg.len(),
                    std::ptr::null(),
                    0,
                    sig.as_ptr(),
                    sig.len(),
                ),
                1
            );
            assert_eq!(
                crown_ed448_verify_strict(
                    pk.as_ptr(),
                    pk.len(),
                    msg.as_ptr(),
                    msg.len(),
                    std::ptr::null(),
                    0,
                    sig.as_ptr(),
                    sig.len(),
                ),
                1
            );
            sig[0] ^= 1;
            assert_eq!(
                crown_ed448_verify(
                    pk.as_ptr(),
                    pk.len(),
                    msg.as_ptr(),
                    msg.len(),
                    std::ptr::null(),
                    0,
                    sig.as_ptr(),
                    sig.len(),
                ),
                0
            );
            assert_eq!(
                crown_ed448_verify(
                    pk.as_ptr(),
                    pk.len(),
                    msg.as_ptr(),
                    msg.len(),
                    std::ptr::null(),
                    4,
                    sig.as_ptr(),
                    sig.len(),
                ),
                -1
            );
        }
    }
}
