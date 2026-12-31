//! C ABI for big numbers, finite-field Diffie-Hellman and the OS random
//! source. These are the "math" primitives a protocol stack (for example an
//! SSH library) needs on top of the EVP-style surface exported by the other
//! modules.

use super::*;
use crown::hazmat::dh;
use crown::internal::bn::Bn;
use zeroize::Zeroize;

/// Reject multi-megabyte inputs that would pin the process in `Bn` arithmetic.
const MAX_BN_INPUT_BYTES: usize = 4096;

/// Opaque big number handle.
pub struct BnHandle(Bn);

impl Drop for BnHandle {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// OS random source backed by `crown::rng::fill_os_random`.
pub(crate) struct OsRng;

impl crown::rng::CryptoRng for OsRng {
    fn try_fill_bytes(&mut self, out: &mut [u8]) -> crown::error::CryptoResult<()> {
        crown::rng::fill_os_random(out)
    }
}

/// Fill `len` bytes with cryptographically secure random data.
///
/// Returns 0 on success, -1 on failure.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_random(buf: *mut u8, len: usize) -> i32 {
    crate::ffi_catch(move || {
        if buf.is_null() && len != 0 {
            return -1;
        }
        if len == 0 {
            return 0;
        }
        let Some(out) = (unsafe { slice_from_raw_parts_mut(buf, len) }) else {
            return -1;
        };
        match crown::rng::fill_os_random(out) {
            Ok(()) => 0,
            Err(err) => {
                crate::set_last_crypto_error(&err);
                -1
            }
        }
    })
}

/// Allocate a big number with the value zero.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_bn_new() -> *mut BnHandle {
    crate::ffi_catch(move || Box::into_raw(Box::new(BnHandle(Bn::from_u32(0)))))
}

/// Release a big number. NULL is ignored.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_bn_free(bn: *mut BnHandle) {
    crate::ffi_catch(move || {
        if !bn.is_null() {
            drop(unsafe { Box::from_raw(bn) });
        }
    })
}

/// Allocate a big number from a big-endian byte string (leading zeros are
/// accepted). Returns NULL on a NULL input.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_bn_from_bin(bin: *const u8, len: usize) -> *mut BnHandle {
    crate::ffi_catch(move || {
        if len > MAX_BN_INPUT_BYTES {
            return std::ptr::null_mut();
        }
        let Some(bytes) = (unsafe { slice_from_raw_parts(bin, len) }) else {
            return std::ptr::null_mut();
        };
        Box::into_raw(Box::new(BnHandle(Bn::from_be_bytes(bytes))))
    })
}

/// Replace the value of `bn` with the big-endian integer in `bin`.
///
/// Returns 0 on success, -1 on a NULL argument.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_bn_set_from_bin(
    bn: *mut BnHandle,
    bin: *const u8,
    len: usize,
) -> i32 {
    crate::ffi_catch(move || {
        // SAFETY: `bn` is a caller-owned handle; null and misaligned pointers are rejected.
        let Some(bn) = (unsafe { ref_from_ptr_mut(bn) }) else {
            return -1;
        };
        let Some(bytes) = (unsafe { slice_from_raw_parts(bin, len) }) else {
            return -1;
        };
        bn.0 = Bn::from_be_bytes(bytes);
        0
    })
}

/// Write the minimal big-endian encoding (no leading zeros, nothing at all
/// for zero) into `out`, which must hold at least `crown_bn_bytes` bytes.
///
/// Returns the number of bytes written, or 0 if the value does not fit (or
/// `out` is NULL) — matching `BN_bn2bin`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_bn_to_bin(
    bn: *const BnHandle,
    out: *mut u8,
    out_len: usize,
) -> usize {
    crate::ffi_catch(move || {
        // SAFETY: `bn` is a caller-owned handle; null and misaligned pointers are rejected.
        let Some(bn) = (unsafe { ref_from_ptr(bn) }) else {
            return 0;
        };
        if out.is_null() {
            return 0;
        }
        let bytes = bn.0.to_be_bytes();
        if bytes.len() > out_len {
            return 0;
        }
        unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), out, bytes.len()) };
        bytes.len()
    })
}

/// Number of significant bits (0 for zero).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_bn_bits(bn: *const BnHandle) -> usize {
    crate::ffi_catch(move || {
        // SAFETY: `bn` is a caller-owned handle; null and misaligned pointers are rejected.
        let Some(bn) = (unsafe { ref_from_ptr(bn) }) else {
            return 0;
        };
        bn.0.bit_len()
    })
}

/// Number of bytes needed for the minimal big-endian encoding (0 for zero).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_bn_bytes(bn: *const BnHandle) -> usize {
    crate::ffi_catch(move || {
        // SAFETY: `bn` is a caller-owned handle; null and misaligned pointers are rejected.
        let Some(bn) = (unsafe { ref_from_ptr(bn) }) else {
            return 0;
        };
        bn.0.byte_len()
    })
}

/// Set the value to a 32-bit word. Returns 0 on success.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_bn_set_word(bn: *mut BnHandle, word: u32) -> i32 {
    crate::ffi_catch(move || {
        // SAFETY: `bn` is a caller-owned handle; null and misaligned pointers are rejected.
        let Some(bn) = (unsafe { ref_from_ptr_mut(bn) }) else {
            return -1;
        };
        bn.0 = Bn::from_u32(word);
        0
    })
}

/// `a - b`. Returns NULL when the result would be negative or an argument is
/// NULL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_bn_sub(a: *const BnHandle, b: *const BnHandle) -> *mut BnHandle {
    crate::ffi_catch(move || {
        // SAFETY: both handles are caller-owned; null and misaligned pointers are rejected.
        let (Some(a), Some(b)) = (unsafe { (ref_from_ptr(a), ref_from_ptr(b)) }) else {
            return std::ptr::null_mut();
        };
        match a.0.sub(&b.0) {
            Ok(v) => Box::into_raw(Box::new(BnHandle(v))),
            Err(err) => {
                crate::set_last_crypto_error(&err);
                std::ptr::null_mut()
            }
        }
    })
}

/// Copy the value of `src` into `dst`. Returns 0 on success, -1 on a NULL
/// argument.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_bn_copy(dst: *mut BnHandle, src: *const BnHandle) -> i32 {
    crate::ffi_catch(move || {
        // SAFETY: both handles are caller-owned; null and misaligned pointers are rejected.
        let (Some(dst), Some(src)) = (unsafe { (ref_from_ptr_mut(dst), ref_from_ptr(src)) }) else {
            return -1;
        };
        let bytes = src.0.to_be_bytes();
        dst.0 = Bn::from_be_bytes(&bytes);
        0
    })
}

/// Compare two big numbers: -1 if `a < b`, 0 if equal, 1 if `a > b`.
/// Returns -2 on a NULL argument.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_bn_cmp(a: *const BnHandle, b: *const BnHandle) -> i32 {
    crate::ffi_catch_or(-2, move || {
        // SAFETY: both handles are caller-owned; null and misaligned pointers are rejected.
        let (Some(a), Some(b)) = (unsafe { (ref_from_ptr(a), ref_from_ptr(b)) }) else {
            return -2;
        };
        let (a, b) = (&a.0, &b.0);
        if a.lt(b) {
            -1
        } else if b.lt(a) {
            1
        } else {
            0
        }
    })
}

/// Generate a Diffie-Hellman key pair for the group `(p, g)`: writes the
/// private exponent to `*out_private` and `g^x mod p` to `*out_public`.
///
/// Both outputs are freshly allocated and owned by the caller. Returns 0 on
/// success, -1 on failure.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_dh_key_pair(
    p: *const BnHandle,
    g: *const BnHandle,
    out_private: *mut *mut BnHandle,
    out_public: *mut *mut BnHandle,
) -> i32 {
    crate::ffi_catch(move || {
        // SAFETY: inputs and output slots are caller-owned; null and misaligned pointers are rejected.
        let (Some(p), Some(g), Some(out_private), Some(out_public)) = (unsafe {
            (
                ref_from_ptr(p),
                ref_from_ptr(g),
                ref_from_ptr_mut(out_private),
                ref_from_ptr_mut(out_public),
            )
        }) else {
            return -1;
        };
        let p_bytes = p.0.to_be_bytes();
        let g_bytes = g.0.to_be_bytes();
        let Ok(params) = dh::DhParams::from_components(&p_bytes, &g_bytes) else {
            return -1;
        };
        let Ok(sk) = dh::DhPrivateKey::generate(params, &mut OsRng) else {
            return -1;
        };
        let pk = sk.public_key();
        let x_bytes = sk.to_bytes();
        let x = Bn::from_be_bytes(&x_bytes);
        let y = Bn::from_be_bytes(&pk.to_bytes());
        *out_private = Box::into_raw(Box::new(BnHandle(x)));
        *out_public = Box::into_raw(Box::new(BnHandle(y)));
        0
    })
}

/// Compute the shared secret `peer^private mod p` and store it in
/// `*out_secret`. Returns 0 on success, -1 on failure.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_dh_secret(
    private: *const BnHandle,
    peer: *const BnHandle,
    p: *const BnHandle,
    out_secret: *mut *mut BnHandle,
) -> i32 {
    crate::ffi_catch(move || {
        // SAFETY: inputs and the output slot are caller-owned; null and misaligned pointers are rejected.
        let (Some(private), Some(peer), Some(p), Some(out_secret)) = (unsafe {
            (
                ref_from_ptr(private),
                ref_from_ptr(peer),
                ref_from_ptr(p),
                ref_from_ptr_mut(out_secret),
            )
        }) else {
            return -1;
        };
        let p_bytes = p.0.to_be_bytes();
        let Ok(params) = dh::DhParams::from_components(&p_bytes, &[2]) else {
            return -1;
        };
        let priv_bytes = zeroize::Zeroizing::new(private.0.to_be_bytes());
        let Ok(sk) = dh::DhPrivateKey::from_bytes(params.clone(), &priv_bytes) else {
            return -1;
        };
        let peer_bytes = peer.0.to_be_bytes();
        let Ok(peer_pk) = dh::DhPublicKey::from_bytes(params, &peer_bytes) else {
            return -1;
        };
        let Ok(shared) = sk.diffie_hellman(&peer_pk) else {
            return -1;
        };
        let shared_bytes = zeroize::Zeroizing::new(shared.as_bytes().to_vec());
        let bn = Bn::from_be_bytes(&shared_bytes);
        *out_secret = Box::into_raw(Box::new(BnHandle(bn)));
        0
    })
}

/// Validate a peer's DH public value: 1 when `1 < f < p - 1`, else 0.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_dh_validate(f: *const BnHandle, p: *const BnHandle) -> i32 {
    crate::ffi_catch_or(0, move || {
        // SAFETY: both handles are caller-owned; null and misaligned pointers are rejected.
        let (Some(f), Some(p)) = (unsafe { (ref_from_ptr(f), ref_from_ptr(p)) }) else {
            return 0;
        };
        let (f, p) = (&f.0, &p.0);
        if f.is_zero() || f.is_one() {
            return 0;
        }
        let one = Bn::one();
        let Ok(pm1) = p.sub(&one) else {
            return 0;
        };
        if !f.lt(&pm1) {
            return 0;
        }
        1
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn random_and_bn_round_trip() {
        unsafe {
            assert_eq!(crown_random(std::ptr::null_mut(), 0), 0);
            assert_eq!(crown_random(std::ptr::null_mut(), 16), -1);

            let mut buf = [0u8; 32];
            assert_eq!(crown_random(buf.as_mut_ptr(), buf.len()), 0);
            assert!(buf.iter().any(|&b| b != 0));

            let input = [0x01u8, 0x23, 0x45, 0x67];
            let bn = crown_bn_from_bin(input.as_ptr(), input.len());
            assert!(!bn.is_null());
            assert_eq!(crown_bn_bytes(bn), input.len());

            let mut out = [0u8; 4];
            assert_eq!(crown_bn_to_bin(bn, out.as_mut_ptr(), out.len()), 4);
            assert_eq!(out, input);
            crown_bn_free(bn);

            assert!(crown_bn_from_bin(input.as_ptr(), MAX_BN_INPUT_BYTES + 1).is_null());
        }
    }
}
