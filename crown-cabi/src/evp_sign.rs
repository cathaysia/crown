use super::*;
use crate::math::OsRng;
use crown::ed25519::{Ed25519PrivateKey, Ed25519PublicKey, Ed25519Signature};

/// Ed25519 keygen. Writes 32-byte seed to `seed`, 32-byte public to `public`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ed25519_keygen(seed: *mut u8, public: *mut u8) -> i32 {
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
pub unsafe extern "C" fn ed25519_sign(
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
pub unsafe extern "C" fn ed25519_verify(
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

/// Strict Ed25519 verification. Same ABI as `ed25519_verify`, but rejects
/// non-canonical and small-order points via `verify_strict`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ed25519_verify_strict(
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ed25519_cabi_keygen_sign_verify() {
        unsafe {
            let (mut seed, mut pk) = ([0u8; 32], [0u8; 32]);
            assert_eq!(ed25519_keygen(seed.as_mut_ptr(), pk.as_mut_ptr()), 0);

            let msg = b"crown cabi ed25519";
            let mut sig = [0u8; 64];
            assert_eq!(
                ed25519_sign(
                    seed.as_ptr(),
                    seed.len(),
                    msg.as_ptr(),
                    msg.len(),
                    sig.as_mut_ptr(),
                ),
                0
            );
            assert_eq!(
                ed25519_verify(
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
                ed25519_verify_strict(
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
                ed25519_verify(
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
}
