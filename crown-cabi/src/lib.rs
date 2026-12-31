#![allow(clippy::missing_safety_doc)]
#![deny(unsafe_op_in_unsafe_fn)]

pub mod cbc;
pub mod evp_aead;
pub mod evp_block;
pub mod evp_hash;
pub mod evp_hpke;
pub mod evp_kdf;
pub mod evp_kem;
pub mod evp_mac;
pub mod evp_misc;
pub mod evp_pki;
pub mod evp_pq_sign;
pub mod evp_sign;
pub mod evp_stream;
pub mod evp_xts;
pub mod math;
pub mod pkey;

pub(crate) mod ffi_error;
pub use ffi_error::CROWN_ABI_VERSION;
pub(crate) use ffi_error::{
    clear_last_error, fail, last_error_code, last_error_message, set_last_crypto_error,
    set_last_error, CROWN_ERR_GENERIC, CROWN_ERR_INVALID_ARGUMENT, CROWN_ERR_INVALID_KEY,
    CROWN_ERR_INVALID_LENGTH, CROWN_ERR_NULL, CROWN_ERR_PANIC, CROWN_ERR_RNG,
    CROWN_ERR_UNSUPPORTED,
};

/// `CROWN_VERSION_MAJOR` / `MINOR` / `PATCH` live in `crown.h` and match
/// [`crown_version`] (`0.35.0`). `CROWN_ABI_VERSION` is the stable C ABI generation.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_abi_version() -> u32 {
    CROWN_ABI_VERSION
}

/// Most recent error code on this thread (`0` when the last call succeeded).
///
/// Negative values are `CROWN_ERR_*` operational codes. Positive values are
/// OpenSSL-style `X509_V_ERR_*` codes from certificate path validation.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_last_error_code() -> i32 {
    last_error_code()
}

/// Static NUL-terminated UTF-8 message for [`crown_last_error_code`].
///
/// Never returns null. The empty string means no error is recorded. The
/// pointer remains valid for the process lifetime.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_last_error_message() -> *const std::os::raw::c_char {
    last_error_message()
}

/// Clear this thread's last error code and message.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crown_clear_error() {
    clear_last_error();
}

/// Convert a non-null `(ptr, len)` pair into a shared byte slice, rejecting
/// null pointers and lengths exceeding `isize::MAX`.
///
/// # Safety
/// When `ptr` is non-null and `len <= isize::MAX`, `ptr` must be valid for
/// reading `len` initialized bytes for lifetime `'a`.
pub(crate) unsafe fn slice_from_raw_parts<'a>(ptr: *const u8, len: usize) -> Option<&'a [u8]> {
    if ptr.is_null() {
        set_last_error(CROWN_ERR_NULL, b"null pointer\0");
        None
    } else if len > isize::MAX as usize {
        set_last_error(CROWN_ERR_INVALID_LENGTH, b"length exceeds isize::MAX\0");
        None
    } else {
        // SAFETY: caller guarantees `ptr` is valid for `len` initialized bytes;
        // null pointers and sizes exceeding `isize::MAX` are rejected above.
        unsafe { Some(std::slice::from_raw_parts(ptr, len)) }
    }
}

/// Convert a non-null `(ptr, len)` pair into a mutable byte slice, rejecting
/// null pointers and lengths exceeding `isize::MAX`.
///
/// # Safety
/// When `ptr` is non-null and `len <= isize::MAX`, `ptr` must be valid and
/// uniquely borrowed for reading and writing `len` initialized bytes for
/// lifetime `'a`.
pub(crate) unsafe fn slice_from_raw_parts_mut<'a>(
    ptr: *mut u8,
    len: usize,
) -> Option<&'a mut [u8]> {
    if ptr.is_null() {
        set_last_error(CROWN_ERR_NULL, b"null pointer\0");
        None
    } else if len > isize::MAX as usize {
        set_last_error(CROWN_ERR_INVALID_LENGTH, b"length exceeds isize::MAX\0");
        None
    } else {
        // SAFETY: caller guarantees `ptr` is valid and uniquely borrowed for `len` bytes;
        // null pointers and sizes exceeding `isize::MAX` are rejected above.
        unsafe { Some(std::slice::from_raw_parts_mut(ptr, len)) }
    }
}

/// Convert a nullable `(ptr, len)` pair into a shared byte slice, accepting
/// `(NULL, 0)` as `&[]` while rejecting `(NULL, len > 0)` and lengths
/// exceeding `isize::MAX`.
///
/// # Safety
/// When `ptr` is non-null and `len <= isize::MAX`, `ptr` must be valid for
/// reading `len` initialized bytes for lifetime `'a`.
pub(crate) unsafe fn optional_slice<'a>(ptr: *const u8, len: usize) -> Option<&'a [u8]> {
    if ptr.is_null() {
        if len == 0 {
            Some(&[])
        } else {
            set_last_error(CROWN_ERR_NULL, b"null pointer with nonzero length\0");
            None
        }
    } else {
        // SAFETY: caller guarantees `ptr` is valid for `len` initialized bytes.
        unsafe { slice_from_raw_parts(ptr, len) }
    }
}

/// Convert a nullable `(ptr, len)` pair into a mutable byte slice, accepting
/// `(NULL, 0)` as `&mut []` while rejecting `(NULL, len > 0)` and lengths
/// exceeding `isize::MAX`.
///
/// # Safety
/// When `ptr` is non-null and `len <= isize::MAX`, `ptr` must be valid and
/// uniquely borrowed for reading and writing `len` initialized bytes for
/// lifetime `'a`.
pub(crate) unsafe fn optional_slice_mut<'a>(ptr: *mut u8, len: usize) -> Option<&'a mut [u8]> {
    if ptr.is_null() {
        if len == 0 {
            Some(&mut [])
        } else {
            set_last_error(CROWN_ERR_NULL, b"null pointer with nonzero length\0");
            None
        }
    } else {
        // SAFETY: caller guarantees `ptr` is valid and uniquely borrowed for `len` bytes.
        unsafe { slice_from_raw_parts_mut(ptr, len) }
    }
}

/// Read an optional `Copy` value from a nullable pointer.
///
/// # Safety
/// When `ptr` is non-null, it must be properly aligned and valid for reading a
/// value of type `T`.
pub(crate) unsafe fn option_from_ptr<T>(ptr: *const T) -> Option<T>
where
    T: Copy,
{
    if ptr.is_null() {
        None
    } else {
        // SAFETY: caller guarantees `ptr` is valid and aligned for reading `T`.
        unsafe { Some(*ptr) }
    }
}

/// Borrow an opaque handle from a nullable `*const T`.
///
/// # Safety
/// When `ptr` is non-null, it must point to a live, properly aligned `T` that
/// is not mutated concurrently for lifetime `'a`.
pub(crate) unsafe fn ref_from_ptr<'a, T>(ptr: *const T) -> Option<&'a T> {
    if ptr.is_null() {
        set_last_error(CROWN_ERR_NULL, b"null pointer\0");
        None
    } else if !ptr.is_aligned() {
        set_last_error(CROWN_ERR_INVALID_ARGUMENT, b"misaligned pointer\0");
        None
    } else {
        // SAFETY: caller guarantees `ptr` is valid and readable for `'a`.
        // Null and misaligned pointers are rejected above.
        unsafe { Some(&*ptr) }
    }
}

/// Mutably borrow an opaque handle from a nullable `*mut T`.
///
/// # Safety
/// When `ptr` is non-null, it must point to a live, properly aligned, uniquely
/// borrowed `T` for lifetime `'a`.
pub(crate) unsafe fn ref_from_ptr_mut<'a, T>(ptr: *mut T) -> Option<&'a mut T> {
    if ptr.is_null() {
        set_last_error(CROWN_ERR_NULL, b"null pointer\0");
        None
    } else if !ptr.is_aligned() {
        set_last_error(CROWN_ERR_INVALID_ARGUMENT, b"misaligned pointer\0");
        None
    } else {
        // SAFETY: caller guarantees `ptr` is valid and uniquely borrowed for `'a`.
        // Null and misaligned pointers are rejected above.
        unsafe { Some(&mut *ptr) }
    }
}

/// Distinguish an omitted buffer from an explicit one.
///
/// - `(NULL, 0)` is `Ok(None)` (argument omitted: no detached payload, default SM2 ID).
/// - `(non-null, len)` is `Ok(Some(slice))`, including an explicit empty slice when `len == 0`.
/// - `(NULL, len > 0)` and `len > isize::MAX` are `Err(())`.
///
/// # Safety
/// When `ptr` is non-null and `len <= isize::MAX`, `ptr` must be valid for reading
/// `len` initialized bytes for lifetime `'a`.
pub(crate) unsafe fn optional_bytes<'a>(
    ptr: *const u8,
    len: usize,
) -> Result<Option<&'a [u8]>, ()> {
    if ptr.is_null() {
        if len == 0 {
            Ok(None)
        } else {
            set_last_error(CROWN_ERR_NULL, b"null pointer with nonzero length\0");
            Err(())
        }
    } else if len > isize::MAX as usize {
        set_last_error(CROWN_ERR_INVALID_LENGTH, b"length exceeds isize::MAX\0");
        Err(())
    } else if !ptr.is_aligned() {
        set_last_error(CROWN_ERR_INVALID_ARGUMENT, b"misaligned pointer\0");
        Err(())
    } else {
        // SAFETY: caller guarantees `ptr` is valid for `len` initialized bytes.
        Ok(Some(unsafe { std::slice::from_raw_parts(ptr, len) }))
    }
}

/// Write `data` into a caller-owned buffer using the query-capacity protocol:
/// - If `out_len` is null, returns `-1`.
/// - If `out` is null or `*out_len < data.len()`, writes `data.len()` into
///   `*out_len` and returns `-2` without writing to `out`.
/// - Otherwise copies `data` into `out`, writes `data.len()` into `*out_len`,
///   and returns `0`.
///
/// # Safety
/// - When `out_len` is non-null, it must be valid and aligned for reading and
///   writing a `usize`.
/// - When `out` is non-null, it must be valid for writing at least `*out_len`
///   bytes and must not overlap `data`.
pub(crate) unsafe fn write_buffer(data: &[u8], out: *mut u8, out_len: *mut usize) -> i32 {
    if out_len.is_null() {
        return fail(CROWN_ERR_NULL, b"null output length\0");
    }
    let needed = data.len();
    // SAFETY: `out_len` is non-null and valid for reading/writing `usize`;
    // `out` is only written when non-null and `*out_len >= needed`.
    unsafe {
        if out.is_null() || *out_len < needed {
            *out_len = needed;
            return -2;
        }
        if needed > 0 {
            std::ptr::copy_nonoverlapping(data.as_ptr(), out, needed);
        }
        *out_len = needed;
    }
    0
}

/// Atomically write two buffers using the query-capacity protocol:
/// - If either `*_len` pointer is null, returns `-1`.
/// - If either output buffer is null or has capacity smaller than required,
///   writes BOTH required lengths into `*first_len` and `*second_len` and
///   returns `-2` without copying into either output buffer.
/// - Otherwise copies both buffers, writes exact lengths, and returns `0`.
///
/// # Safety
/// - When non-null, `first_len` and `second_len` must be valid for reading and
///   writing a `usize`.
/// - When non-null, `first_out` / `second_out` must be valid for writing at
///   least `*first_len` / `*second_len` bytes and must not overlap `first` or
///   `second`.
pub(crate) unsafe fn write_two_buffers(
    first: &[u8],
    first_out: *mut u8,
    first_len: *mut usize,
    second: &[u8],
    second_out: *mut u8,
    second_len: *mut usize,
) -> i32 {
    if first_len.is_null() || second_len.is_null() {
        return fail(CROWN_ERR_NULL, b"null output length\0");
    }
    let first_needed = first.len();
    let second_needed = second.len();
    // SAFETY: `first_len` and `second_len` are non-null and valid for reading
    // and writing; neither output buffer is written unless both are non-null
    // and large enough for their respective payloads.
    unsafe {
        if first_out.is_null()
            || second_out.is_null()
            || *first_len < first_needed
            || *second_len < second_needed
        {
            *first_len = first_needed;
            *second_len = second_needed;
            return -2;
        }
        if first_needed > 0 {
            std::ptr::copy_nonoverlapping(first.as_ptr(), first_out, first_needed);
        }
        if second_needed > 0 {
            std::ptr::copy_nonoverlapping(second.as_ptr(), second_out, second_needed);
        }
        *first_len = first_needed;
        *second_len = second_needed;
    }
    0
}

pub(crate) trait FfiFallback {
    fn ffi_fallback() -> Self;
}

impl FfiFallback for () {
    #[inline]
    fn ffi_fallback() {}
}

impl FfiFallback for i32 {
    #[inline]
    fn ffi_fallback() -> Self {
        -1
    }
}

impl FfiFallback for i64 {
    #[inline]
    fn ffi_fallback() -> Self {
        -1
    }
}

impl FfiFallback for u32 {
    #[inline]
    fn ffi_fallback() -> Self {
        u32::MAX
    }
}

impl FfiFallback for usize {
    #[inline]
    fn ffi_fallback() -> Self {
        0
    }
}

impl<T> FfiFallback for *mut T {
    #[inline]
    fn ffi_fallback() -> Self {
        std::ptr::null_mut()
    }
}

/// Execute an `extern "C"` body inside [`std::panic::catch_unwind`], converting
/// any unexpected panic into the C ABI error sentinel for `R` instead of
/// unwinding across the foreign ABI boundary (which is immediate UB in Rust).
#[inline]
pub(crate) fn ffi_catch<R: FfiFallback, F: FnOnce() -> R>(f: F) -> R {
    clear_last_error();
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)) {
        Ok(value) => value,
        Err(_) => {
            set_last_error(CROWN_ERR_PANIC, b"panic across the C ABI boundary\0");
            R::ffi_fallback()
        }
    }
}

/// Execute an `extern "C"` body inside [`std::panic::catch_unwind`] with an
/// explicit error sentinel (for boolean `0`-on-error or tri-state `-2`-on-error
/// functions).
#[inline]
pub(crate) fn ffi_catch_or<R, F: FnOnce() -> R>(fallback: R, f: F) -> R {
    clear_last_error();
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)) {
        Ok(value) => value,
        Err(_) => {
            set_last_error(CROWN_ERR_PANIC, b"panic across the C ABI boundary\0");
            fallback
        }
    }
}

#[cfg(test)]
mod ffi_boundary_tests {
    use super::*;

    #[test]
    fn raw_slice_helpers_reject_null_and_oversized_lengths() {
        let mut byte = 0x42u8;
        let oversize = (isize::MAX as usize) + 1;

        unsafe {
            assert!(slice_from_raw_parts(std::ptr::null(), 0).is_none());
            assert!(slice_from_raw_parts(&byte, oversize).is_none());
            assert!(slice_from_raw_parts(&byte, usize::MAX).is_none());
            assert_eq!(slice_from_raw_parts(&byte, 1), Some(&[0x42u8][..]));

            assert!(slice_from_raw_parts_mut(std::ptr::null_mut(), 0).is_none());
            assert!(slice_from_raw_parts_mut(&mut byte, oversize).is_none());
            assert!(slice_from_raw_parts_mut(&mut byte, usize::MAX).is_none());
            assert_eq!(
                slice_from_raw_parts_mut(&mut byte, 1).map(|s| &*s),
                Some(&[0x42u8][..])
            );
        }
    }

    #[test]
    fn ffi_catch_intercepts_panics_and_returns_c_error_sentinels() {
        assert_eq!(ffi_catch::<i32, _>(|| panic!("boom")), -1);
        unsafe {
            assert_eq!(crown_last_error_code(), CROWN_ERR_PANIC);
            assert!(!crown_last_error_message().is_null());
        }
        assert_eq!(ffi_catch::<i64, _>(|| panic!("boom")), -1);
        assert_eq!(ffi_catch::<u32, _>(|| panic!("boom")), u32::MAX);
        assert_eq!(ffi_catch::<usize, _>(|| panic!("boom")), 0);
        assert!(ffi_catch::<*mut u8, _>(|| panic!("boom")).is_null());
        ffi_catch::<(), _>(|| panic!("boom"));

        assert_eq!(ffi_catch_or(0i32, || panic!("verify boom")), 0);
        assert_eq!(ffi_catch_or(-2i32, || panic!("cmp boom")), -2);
    }

    #[test]
    fn optional_slice_helpers_accept_null_zero_and_reject_null_nonzero() {
        let mut byte = 0x5Au8;
        let oversize = (isize::MAX as usize) + 1;

        unsafe {
            assert_eq!(optional_slice(std::ptr::null(), 0), Some(&[][..]));
            assert!(optional_slice(std::ptr::null(), 1).is_none());
            assert!(optional_slice(&byte, oversize).is_none());
            assert_eq!(optional_slice(&byte, 1), Some(&[0x5Au8][..]));

            assert_eq!(
                optional_slice_mut(std::ptr::null_mut(), 0).map(|s| &*s),
                Some(&[][..])
            );
            assert!(optional_slice_mut(std::ptr::null_mut(), 1).is_none());
            assert!(optional_slice_mut(&mut byte, oversize).is_none());
            assert_eq!(
                optional_slice_mut(&mut byte, 1).map(|s| &*s),
                Some(&[0x5Au8][..])
            );
        }
    }

    #[test]
    fn null_handles_rejected_on_all_19_converted_cabi_functions() {
        use crate::evp_aead::AeadCipher;
        use crate::evp_block::BlockCipher;
        use crate::evp_hash::Hash;
        use crate::evp_mac::Mac;
        use crate::evp_stream::StreamCipher;
        use crate::evp_xts::Xts;

        let mut buf = [0xAAu8; 64];
        let nonce = [0x11u8; 12];
        let mut tag = [0xBBu8; 16];
        let tweak = [0x22u8; 16];
        let mut out_len = 0usize;

        unsafe {
            // evp_aead (4)
            assert_eq!(
                AeadCipher::crown_aead_cipher_nonce_size(std::ptr::null()),
                0
            );
            assert_eq!(AeadCipher::crown_aead_cipher_tag_size(std::ptr::null()), 0);
            assert_eq!(
                AeadCipher::crown_aead_cipher_seal_in_place_separate_tag(
                    std::ptr::null(),
                    buf.as_mut_ptr(),
                    16,
                    nonce.as_ptr(),
                    nonce.len(),
                    std::ptr::null(),
                    0,
                    tag.as_mut_ptr(),
                    tag.len(),
                ),
                -1
            );
            assert_eq!(
                AeadCipher::crown_aead_cipher_open_in_place_separate_tag(
                    std::ptr::null(),
                    buf.as_mut_ptr(),
                    16,
                    tag.as_ptr(),
                    tag.len(),
                    nonce.as_ptr(),
                    nonce.len(),
                    std::ptr::null(),
                    0,
                ),
                -1
            );

            // evp_block (2)
            assert_eq!(
                BlockCipher::crown_block_cipher_encrypt(
                    std::ptr::null_mut(),
                    buf.as_mut_ptr(),
                    buf.len(),
                    16,
                    &mut out_len,
                ),
                -1
            );
            assert_eq!(
                BlockCipher::crown_block_cipher_decrypt(
                    std::ptr::null_mut(),
                    buf.as_mut_ptr(),
                    32,
                    &mut out_len,
                ),
                -1
            );

            // evp_hash (7)
            assert_eq!(
                Hash::crown_hash_write(std::ptr::null_mut(), buf.as_ptr(), 16),
                -1
            );
            assert_eq!(
                Hash::crown_hash_write(std::ptr::null_mut(), std::ptr::null(), 0),
                -1
            );
            assert_eq!(Hash::crown_hash_flush(std::ptr::null_mut()), -1);
            assert_eq!(
                Hash::crown_hash_read(std::ptr::null_mut(), buf.as_mut_ptr(), 16),
                -1
            );
            assert_eq!(
                Hash::crown_hash_sum(std::ptr::null_mut(), buf.as_mut_ptr(), 32),
                -1
            );
            Hash::crown_hash_reset(std::ptr::null_mut());
            assert_eq!(Hash::crown_hash_size(std::ptr::null()), 0);
            assert_eq!(Hash::crown_hash_block_size(std::ptr::null()), 0);

            // evp_mac (2)
            Mac::crown_mac_write(std::ptr::null_mut(), buf.as_ptr(), 16);
            assert_eq!(
                Mac::crown_mac_sum(std::ptr::null_mut(), buf.as_mut_ptr(), 16),
                -1
            );

            // evp_stream (2)
            assert_eq!(
                StreamCipher::crown_stream_cipher_encrypt(
                    std::ptr::null_mut(),
                    buf.as_mut_ptr(),
                    16
                ),
                -1
            );
            assert_eq!(
                StreamCipher::crown_stream_cipher_decrypt(
                    std::ptr::null_mut(),
                    buf.as_mut_ptr(),
                    16
                ),
                -1
            );

            // evp_xts (2)
            assert_eq!(
                Xts::crown_xts_encrypt(
                    std::ptr::null(),
                    tweak.as_ptr(),
                    tweak.len(),
                    buf.as_mut_ptr(),
                    32,
                ),
                -1
            );
            assert_eq!(
                Xts::crown_xts_decrypt(
                    std::ptr::null(),
                    tweak.as_ptr(),
                    tweak.len(),
                    buf.as_mut_ptr(),
                    32,
                ),
                -1
            );
        }

        // Buffers were never touched by any rejected call.
        assert_eq!(buf, [0xAAu8; 64]);
        assert_eq!(tag, [0xBBu8; 16]);
    }

    #[test]
    fn aead_undersized_tag_leaves_plaintext_unmodified_and_rejects_null_nonzero() {
        use crate::evp_aead::AeadCipher;

        let key = [0x42u8; 16];
        let nonce = [0x24u8; 12];
        let original = *b"sensitive plaintext payload 1234";

        unsafe {
            let cipher = AeadCipher::crown_aead_cipher_new_aes_gcm(key.as_ptr(), key.len());
            assert!(!cipher.is_null());
            assert_eq!(AeadCipher::crown_aead_cipher_nonce_size(cipher), 12);
            assert_eq!(AeadCipher::crown_aead_cipher_tag_size(cipher), 16);

            // Undersized tag buffer must fail BEFORE encrypting `inout` in place.
            let mut inout = original;
            let mut short_tag = [0xCCu8; 15];
            assert_eq!(
                AeadCipher::crown_aead_cipher_seal_in_place_separate_tag(
                    cipher,
                    inout.as_mut_ptr(),
                    inout.len(),
                    nonce.as_ptr(),
                    nonce.len(),
                    std::ptr::null(),
                    0,
                    short_tag.as_mut_ptr(),
                    short_tag.len(),
                ),
                -1
            );
            assert_eq!(inout, original);
            assert_eq!(short_tag, [0xCCu8; 15]);

            // NULL aad or inout with non-zero length must fail without touching `inout`.
            let mut tag = [0u8; 16];
            assert_eq!(
                AeadCipher::crown_aead_cipher_seal_in_place_separate_tag(
                    cipher,
                    inout.as_mut_ptr(),
                    inout.len(),
                    nonce.as_ptr(),
                    nonce.len(),
                    std::ptr::null(),
                    8,
                    tag.as_mut_ptr(),
                    tag.len(),
                ),
                -1
            );
            assert_eq!(inout, original);

            assert_eq!(
                AeadCipher::crown_aead_cipher_seal_in_place_separate_tag(
                    cipher,
                    std::ptr::null_mut(),
                    8,
                    nonce.as_ptr(),
                    nonce.len(),
                    std::ptr::null(),
                    0,
                    tag.as_mut_ptr(),
                    tag.len(),
                ),
                -1
            );

            // Valid seal with `(NULL, 0)` AAD succeeds, then open rejects `(NULL, >0)` AAD.
            assert_eq!(
                AeadCipher::crown_aead_cipher_seal_in_place_separate_tag(
                    cipher,
                    inout.as_mut_ptr(),
                    inout.len(),
                    nonce.as_ptr(),
                    nonce.len(),
                    std::ptr::null(),
                    0,
                    tag.as_mut_ptr(),
                    tag.len(),
                ),
                16
            );
            assert_ne!(inout, original);

            assert_eq!(
                AeadCipher::crown_aead_cipher_open_in_place_separate_tag(
                    cipher,
                    inout.as_mut_ptr(),
                    inout.len(),
                    tag.as_ptr(),
                    tag.len(),
                    nonce.as_ptr(),
                    nonce.len(),
                    std::ptr::null(),
                    4,
                ),
                -1
            );
            assert_eq!(
                AeadCipher::crown_aead_cipher_open_in_place_separate_tag(
                    cipher,
                    std::ptr::null_mut(),
                    4,
                    tag.as_ptr(),
                    tag.len(),
                    nonce.as_ptr(),
                    nonce.len(),
                    std::ptr::null(),
                    0,
                ),
                -1
            );

            // Valid open recovers exact plaintext.
            assert_eq!(
                AeadCipher::crown_aead_cipher_open_in_place_separate_tag(
                    cipher,
                    inout.as_mut_ptr(),
                    inout.len(),
                    tag.as_ptr(),
                    tag.len(),
                    nonce.as_ptr(),
                    nonce.len(),
                    std::ptr::null(),
                    0,
                ),
                0
            );
            assert_eq!(inout, original);

            // Empty `(NULL, 0)` plaintext + `(NULL, 0)` AAD round-trip.
            let mut empty_tag = [0u8; 16];
            assert_eq!(
                AeadCipher::crown_aead_cipher_seal_in_place_separate_tag(
                    cipher,
                    std::ptr::null_mut(),
                    0,
                    nonce.as_ptr(),
                    nonce.len(),
                    std::ptr::null(),
                    0,
                    empty_tag.as_mut_ptr(),
                    empty_tag.len(),
                ),
                16
            );
            assert_eq!(
                AeadCipher::crown_aead_cipher_open_in_place_separate_tag(
                    cipher,
                    std::ptr::null_mut(),
                    0,
                    empty_tag.as_ptr(),
                    empty_tag.len(),
                    nonce.as_ptr(),
                    nonce.len(),
                    std::ptr::null(),
                    0,
                ),
                0
            );

            AeadCipher::crown_aead_cipher_free(cipher);
        }
    }

    #[test]
    fn mac_undersized_sum_preserves_state_and_null_nonzero_rejected() {
        use crate::evp_mac::Mac;
        use crown::core::Update;
        use crown::envelope::EvpMac;

        let key = [0x33u8; 16];
        let msg = b"crown cabi mac hardening";

        let mut expected_mac = EvpMac::new_cmac_aes(&key).unwrap();
        expected_mac.update(msg);
        let expected_tag = expected_mac.finalize();

        unsafe {
            // KMAC rejects `(NULL, >0)` custom string.
            assert!(
                Mac::crown_mac_new_kmac128(key.as_ptr(), key.len(), std::ptr::null(), 5, 32)
                    .is_null()
            );
            assert!(
                Mac::crown_mac_new_kmac256(key.as_ptr(), key.len(), std::ptr::null(), 5, 32)
                    .is_null()
            );

            // KMAC accepts `(NULL, 0)` custom string.
            let kmac = Mac::crown_mac_new_kmac128(key.as_ptr(), key.len(), std::ptr::null(), 0, 32);
            assert!(!kmac.is_null());
            Mac::crown_mac_free(kmac);

            let mac = Mac::crown_mac_new_cmac_aes(key.as_ptr(), key.len());
            assert!(!mac.is_null());

            Mac::crown_mac_write(mac, msg.as_ptr(), msg.len());
            // `(NULL, >0)` must be ignored without corrupting state.
            Mac::crown_mac_write(mac, std::ptr::null(), 10);
            Mac::crown_mac_write(mac, std::ptr::null(), 0);

            // Undersized buffer and NULL buffer must return -1 WITHOUT consuming state.
            let mut short_out = [0xDDu8; 8];
            assert_eq!(Mac::crown_mac_sum(mac, std::ptr::null_mut(), 16), -1);
            assert_eq!(
                Mac::crown_mac_sum(mac, short_out.as_mut_ptr(), short_out.len()),
                -1
            );
            assert_eq!(short_out, [0xDDu8; 8]);

            // Retrying with a 16-byte buffer succeeds and produces the exact tag.
            let mut tag = [0u8; 16];
            assert_eq!(Mac::crown_mac_sum(mac, tag.as_mut_ptr(), tag.len()), 16);
            assert_eq!(tag.as_slice(), expected_tag.as_slice());

            // A subsequent finalize after consumption fails cleanly.
            assert_eq!(Mac::crown_mac_sum(mac, tag.as_mut_ptr(), tag.len()), -1);
            Mac::crown_mac_free(mac);
        }
    }

    #[test]
    fn hash_stream_and_pkey_reject_null_with_nonzero_length() {
        use crate::evp_hash::Hash;
        use crate::evp_stream::StreamCipher;
        use crate::pkey::{crown_ec_key_new, crown_rsa_new_private};

        let key = [0x55u8; 16];
        let iv = [0x66u8; 16];

        unsafe {
            // Hash: `(NULL, >0)` must return `-1` for write, read, and BLAKE2 constructors.
            assert!(Hash::crown_hash_new_blake2s(std::ptr::null(), 8, 32).is_null());
            assert!(Hash::crown_hash_new_blake2b(std::ptr::null(), 8, 64).is_null());
            let blake2s = Hash::crown_hash_new_blake2s(std::ptr::null(), 0, 32);
            assert!(!blake2s.is_null());
            Hash::crown_hash_free(blake2s);

            let h = Hash::crown_hash_new_sha256();
            assert!(!h.is_null());
            assert_eq!(Hash::crown_hash_write(h, std::ptr::null(), 1), -1);
            assert_eq!(Hash::crown_hash_write(h, std::ptr::null(), 0), 0);
            assert_eq!(Hash::crown_hash_read(h, std::ptr::null_mut(), 1), -1);
            assert_eq!(Hash::crown_hash_read(h, std::ptr::null_mut(), 0), 0);
            assert_eq!(Hash::crown_hash_flush(h), 0);
            Hash::crown_hash_free(h);

            // StreamCipher: `(NULL, >0)` must return `-1`, `(NULL, 0)` returns `0`.
            let sc = StreamCipher::crown_stream_cipher_new_aes_ctr(
                key.as_ptr(),
                key.len(),
                iv.as_ptr(),
                iv.len(),
            );
            assert!(!sc.is_null());
            assert_eq!(
                StreamCipher::crown_stream_cipher_encrypt(sc, std::ptr::null_mut(), 1),
                -1
            );
            assert_eq!(
                StreamCipher::crown_stream_cipher_decrypt(sc, std::ptr::null_mut(), 1),
                -1
            );
            assert_eq!(
                StreamCipher::crown_stream_cipher_encrypt(sc, std::ptr::null_mut(), 0),
                0
            );
            assert_eq!(
                StreamCipher::crown_stream_cipher_decrypt(sc, std::ptr::null_mut(), 0),
                0
            );
            StreamCipher::crown_stream_cipher_free(sc);

            // pkey: `(NULL, >0)` optional components must be rejected even when the
            // sibling required components are valid (would otherwise silently fall back
            // to public-only or derived-public construction).
            use crate::pkey::{crown_ec_key_free, crown_ec_key_public, crown_rsa_free};
            let mut scalar = [0u8; 32];
            scalar[31] = 1;
            let baseline_ec =
                crown_ec_key_new(0, scalar.as_ptr(), scalar.len(), std::ptr::null(), 0);
            assert!(!baseline_ec.is_null());
            let mut pub_point = [0u8; 65];
            assert_eq!(
                crown_ec_key_public(baseline_ec, pub_point.as_mut_ptr(), pub_point.len()),
                65
            );
            crown_ec_key_free(baseline_ec);

            assert!(
                crown_ec_key_new(0, std::ptr::null(), 32, pub_point.as_ptr(), pub_point.len(),)
                    .is_null()
            );
            assert!(
                crown_ec_key_new(0, scalar.as_ptr(), scalar.len(), std::ptr::null(), 65,).is_null()
            );

            // RSA: verify valid baseline public-only key succeeds, then verify
            // `d = (NULL, >0)` and CRT `p = (NULL, >0)` are rejected.
            const RSA_PKCS8: &[u8] = include_bytes!("../../crown/tests/data/pki/rsa_pkcs8.pem");
            let pem_block =
                crown::pki::asn1::pem::parse_first(core::str::from_utf8(RSA_PKCS8).unwrap())
                    .unwrap();
            let pk_info = crown::x509::PrivateKeyInfo::parse(&pem_block.data).unwrap();
            let crown::x509::PrivateKey::Rsa(rsa_sk) = pk_info.decode().unwrap() else {
                panic!("expected RSA test key");
            };
            let n = rsa_sk.public().n();
            let e = rsa_sk.public().e();
            let d = [0x03u8; 64];
            let baseline_rsa_pub = crown_rsa_new_private(
                n.as_ptr(),
                n.len(),
                e.as_ptr(),
                e.len(),
                std::ptr::null(),
                0,
                std::ptr::null(),
                0,
                std::ptr::null(),
                0,
                std::ptr::null(),
                0,
                std::ptr::null(),
                0,
                std::ptr::null(),
                0,
            );
            assert!(!baseline_rsa_pub.is_null());
            crown_rsa_free(baseline_rsa_pub);

            let baseline_rsa_priv = crown_rsa_new_private(
                n.as_ptr(),
                n.len(),
                e.as_ptr(),
                e.len(),
                d.as_ptr(),
                d.len(),
                std::ptr::null(),
                0,
                std::ptr::null(),
                0,
                std::ptr::null(),
                0,
                std::ptr::null(),
                0,
                std::ptr::null(),
                0,
            );
            assert!(!baseline_rsa_priv.is_null());
            crown_rsa_free(baseline_rsa_priv);

            assert!(crown_rsa_new_private(
                n.as_ptr(),
                n.len(),
                e.as_ptr(),
                e.len(),
                std::ptr::null(),
                d.len(),
                std::ptr::null(),
                0,
                std::ptr::null(),
                0,
                std::ptr::null(),
                0,
                std::ptr::null(),
                0,
                std::ptr::null(),
                0,
            )
            .is_null());
            assert!(crown_rsa_new_private(
                n.as_ptr(),
                n.len(),
                e.as_ptr(),
                e.len(),
                d.as_ptr(),
                d.len(),
                std::ptr::null(),
                32,
                std::ptr::null(),
                0,
                std::ptr::null(),
                0,
                std::ptr::null(),
                0,
                std::ptr::null(),
                0,
            )
            .is_null());
        }
    }

    #[test]
    fn pqc_all_6_output_functions_enforce_capacity_without_overflow_and_round_trip() {
        use crate::evp_kem::{
            crown_ml_kem_decapsulate, crown_ml_kem_encapsulate, crown_ml_kem_keygen,
        };
        use crate::evp_pq_sign::{
            crown_ml_dsa_keygen, crown_ml_dsa_sign, crown_ml_dsa_verify, crown_slh_dsa_keygen,
            crown_slh_dsa_sign, crown_slh_dsa_verify,
        };

        const CANARY: u8 = 0xA5;

        unsafe {
            // --- 1 & 2. ML-KEM-512 keygen + encapsulate + decapsulate ---
            let kem_seed = [0x11u8; 64];
            let kem_msg = [0x22u8; 32];

            // Null length pointers -> -1.
            let mut pk_len = 0usize;
            let mut sk_len = 0usize;
            assert_eq!(
                crown_ml_kem_keygen(
                    512,
                    kem_seed.as_ptr(),
                    kem_seed.len(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    &mut sk_len,
                ),
                -1
            );
            assert_eq!(
                crown_ml_kem_keygen(
                    512,
                    kem_seed.as_ptr(),
                    kem_seed.len(),
                    std::ptr::null_mut(),
                    &mut pk_len,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                ),
                -1
            );

            // Null buffers query lengths -> -2.
            assert_eq!(
                crown_ml_kem_keygen(
                    512,
                    kem_seed.as_ptr(),
                    kem_seed.len(),
                    std::ptr::null_mut(),
                    &mut pk_len,
                    std::ptr::null_mut(),
                    &mut sk_len,
                ),
                -2
            );
            assert!(pk_len > 0 && sk_len > 0);
            let need_kem_pk = pk_len;
            let need_kem_sk = sk_len;

            // Undersized canary buffers: neither buffer may be written, required lengths returned.
            let mut pk_small = vec![CANARY; need_kem_pk];
            let mut sk_small = vec![CANARY; need_kem_sk];
            let mut cap_pk = need_kem_pk - 1;
            let mut cap_sk = need_kem_sk;
            assert_eq!(
                crown_ml_kem_keygen(
                    512,
                    kem_seed.as_ptr(),
                    kem_seed.len(),
                    pk_small.as_mut_ptr(),
                    &mut cap_pk,
                    sk_small.as_mut_ptr(),
                    &mut cap_sk,
                ),
                -2
            );
            assert_eq!(cap_pk, need_kem_pk);
            assert_eq!(cap_sk, need_kem_sk);
            assert!(pk_small.iter().all(|&b| b == CANARY));
            assert!(sk_small.iter().all(|&b| b == CANARY));

            cap_pk = need_kem_pk;
            cap_sk = need_kem_sk - 1;
            assert_eq!(
                crown_ml_kem_keygen(
                    512,
                    kem_seed.as_ptr(),
                    kem_seed.len(),
                    pk_small.as_mut_ptr(),
                    &mut cap_pk,
                    sk_small.as_mut_ptr(),
                    &mut cap_sk,
                ),
                -2
            );
            assert_eq!(cap_pk, need_kem_pk);
            assert_eq!(cap_sk, need_kem_sk);
            assert!(pk_small.iter().all(|&b| b == CANARY));
            assert!(sk_small.iter().all(|&b| b == CANARY));

            // Adequate buffers succeed.
            let mut kem_pk = vec![0u8; need_kem_pk];
            let mut kem_sk = vec![0u8; need_kem_sk];
            assert_eq!(
                crown_ml_kem_keygen(
                    512,
                    kem_seed.as_ptr(),
                    kem_seed.len(),
                    kem_pk.as_mut_ptr(),
                    &mut pk_len,
                    kem_sk.as_mut_ptr(),
                    &mut sk_len,
                ),
                0
            );
            assert_eq!(pk_len, need_kem_pk);
            assert_eq!(sk_len, need_kem_sk);

            // ML-KEM encapsulate: null ciphertext_len -> -1.
            let mut ss1 = [CANARY; 32];
            assert_eq!(
                crown_ml_kem_encapsulate(
                    512,
                    kem_pk.as_ptr(),
                    kem_pk.len(),
                    kem_msg.as_ptr(),
                    kem_msg.len(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    ss1.as_mut_ptr(),
                ),
                -1
            );

            // Query ciphertext length -> -2.
            let mut ct_len = 0usize;
            assert_eq!(
                crown_ml_kem_encapsulate(
                    512,
                    kem_pk.as_ptr(),
                    kem_pk.len(),
                    kem_msg.as_ptr(),
                    kem_msg.len(),
                    std::ptr::null_mut(),
                    &mut ct_len,
                    std::ptr::null_mut(),
                ),
                -2
            );
            let need_ct = ct_len;
            assert!(need_ct > 0);

            // Undersized ciphertext buffer leaves both ciphertext and shared untouched.
            let mut ct_small = vec![CANARY; need_ct];
            let mut cap_ct = need_ct - 1;
            assert_eq!(
                crown_ml_kem_encapsulate(
                    512,
                    kem_pk.as_ptr(),
                    kem_pk.len(),
                    kem_msg.as_ptr(),
                    kem_msg.len(),
                    ct_small.as_mut_ptr(),
                    &mut cap_ct,
                    ss1.as_mut_ptr(),
                ),
                -2
            );
            assert_eq!(cap_ct, need_ct);
            assert!(ct_small.iter().all(|&b| b == CANARY));
            assert_eq!(ss1, [CANARY; 32]);

            // Null `shared` with sufficiently sized `ciphertext` must return -2 and leave `ciphertext` untouched.
            let mut ct_null_ss = vec![CANARY; need_ct];
            let mut cap_null_ss = need_ct;
            assert_eq!(
                crown_ml_kem_encapsulate(
                    512,
                    kem_pk.as_ptr(),
                    kem_pk.len(),
                    kem_msg.as_ptr(),
                    kem_msg.len(),
                    ct_null_ss.as_mut_ptr(),
                    &mut cap_null_ss,
                    std::ptr::null_mut(),
                ),
                -2
            );
            assert_eq!(cap_null_ss, need_ct);
            assert!(ct_null_ss.iter().all(|&b| b == CANARY));

            // Valid encapsulate + decapsulate round-trip.
            let mut ct = vec![0u8; need_ct];
            assert_eq!(
                crown_ml_kem_encapsulate(
                    512,
                    kem_pk.as_ptr(),
                    kem_pk.len(),
                    kem_msg.as_ptr(),
                    kem_msg.len(),
                    ct.as_mut_ptr(),
                    &mut ct_len,
                    ss1.as_mut_ptr(),
                ),
                0
            );
            assert_eq!(ct_len, need_ct);

            let mut ss2 = [0u8; 32];
            assert_eq!(
                crown_ml_kem_decapsulate(
                    512,
                    std::ptr::null(),
                    kem_sk.len(),
                    ct.as_ptr(),
                    ct.len(),
                    ss2.as_mut_ptr(),
                ),
                -1
            );
            assert_eq!(
                crown_ml_kem_decapsulate(
                    512,
                    kem_sk.as_ptr(),
                    kem_sk.len(),
                    ct.as_ptr(),
                    ct.len() - 1,
                    ss2.as_mut_ptr(),
                ),
                -1
            );
            assert_eq!(
                crown_ml_kem_decapsulate(
                    512,
                    kem_sk.as_ptr(),
                    kem_sk.len(),
                    ct.as_ptr(),
                    ct.len(),
                    std::ptr::null_mut(),
                ),
                -1
            );
            assert_eq!(
                crown_ml_kem_decapsulate(
                    512,
                    kem_sk.as_ptr(),
                    kem_sk.len(),
                    ct.as_ptr(),
                    ct.len(),
                    ss2.as_mut_ptr(),
                ),
                0
            );
            assert_eq!(ss1, ss2);

            // --- 3 & 4. ML-DSA-44 keygen + sign + verify ---
            let dsa_seed = [0x33u8; 32];
            let mut mldsa_pk_len = 0usize;
            let mut mldsa_sk_len = 0usize;
            assert_eq!(
                crown_ml_dsa_keygen(
                    44,
                    dsa_seed.as_ptr(),
                    dsa_seed.len(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    &mut mldsa_sk_len,
                ),
                -1
            );
            assert_eq!(
                crown_ml_dsa_keygen(
                    44,
                    dsa_seed.as_ptr(),
                    dsa_seed.len(),
                    std::ptr::null_mut(),
                    &mut mldsa_pk_len,
                    std::ptr::null_mut(),
                    &mut mldsa_sk_len,
                ),
                -2
            );
            let (need_mldsa_pk, need_mldsa_sk) = (mldsa_pk_len, mldsa_sk_len);
            assert!(need_mldsa_pk > 0 && need_mldsa_sk > 0);

            let mut mldsa_pk_buf = vec![CANARY; need_mldsa_pk];
            let mut mldsa_sk_buf = vec![CANARY; need_mldsa_sk];
            let mut cap_pk = 16usize;
            let mut cap_sk = need_mldsa_sk;
            assert_eq!(
                crown_ml_dsa_keygen(
                    44,
                    dsa_seed.as_ptr(),
                    dsa_seed.len(),
                    mldsa_pk_buf.as_mut_ptr(),
                    &mut cap_pk,
                    mldsa_sk_buf.as_mut_ptr(),
                    &mut cap_sk,
                ),
                -2
            );
            assert_eq!(cap_pk, need_mldsa_pk);
            assert_eq!(cap_sk, need_mldsa_sk);
            assert!(mldsa_pk_buf.iter().all(|&b| b == CANARY));
            assert!(mldsa_sk_buf.iter().all(|&b| b == CANARY));

            assert_eq!(
                crown_ml_dsa_keygen(
                    44,
                    dsa_seed.as_ptr(),
                    dsa_seed.len(),
                    mldsa_pk_buf.as_mut_ptr(),
                    &mut cap_pk,
                    mldsa_sk_buf.as_mut_ptr(),
                    &mut cap_sk,
                ),
                0
            );

            let msg = b"ml-dsa cabi test";
            // Null sig_len -> -1; (NULL, >0) msg/ctx -> -1.
            let mut sig_len = 0usize;
            assert_eq!(
                crown_ml_dsa_sign(
                    44,
                    mldsa_sk_buf.as_ptr(),
                    mldsa_sk_buf.len(),
                    msg.as_ptr(),
                    msg.len(),
                    std::ptr::null(),
                    0,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                ),
                -1
            );
            assert_eq!(
                crown_ml_dsa_sign(
                    44,
                    mldsa_sk_buf.as_ptr(),
                    mldsa_sk_buf.len(),
                    std::ptr::null(),
                    4,
                    std::ptr::null(),
                    0,
                    std::ptr::null_mut(),
                    &mut sig_len,
                ),
                -1
            );
            assert_eq!(
                crown_ml_dsa_sign(
                    44,
                    mldsa_sk_buf.as_ptr(),
                    mldsa_sk_buf.len(),
                    msg.as_ptr(),
                    msg.len(),
                    std::ptr::null(),
                    4,
                    std::ptr::null_mut(),
                    &mut sig_len,
                ),
                -1
            );

            // Query length -> -2, undersized buffer -> -2 with canary intact.
            assert_eq!(
                crown_ml_dsa_sign(
                    44,
                    mldsa_sk_buf.as_ptr(),
                    mldsa_sk_buf.len(),
                    msg.as_ptr(),
                    msg.len(),
                    std::ptr::null(),
                    0,
                    std::ptr::null_mut(),
                    &mut sig_len,
                ),
                -2
            );
            let need_mldsa_sig = sig_len;
            let mut sig_buf = vec![CANARY; need_mldsa_sig];
            let mut cap_sig = need_mldsa_sig - 1;
            assert_eq!(
                crown_ml_dsa_sign(
                    44,
                    mldsa_sk_buf.as_ptr(),
                    mldsa_sk_buf.len(),
                    msg.as_ptr(),
                    msg.len(),
                    std::ptr::null(),
                    0,
                    sig_buf.as_mut_ptr(),
                    &mut cap_sig,
                ),
                -2
            );
            assert_eq!(cap_sig, need_mldsa_sig);
            assert!(sig_buf.iter().all(|&b| b == CANARY));

            assert_eq!(
                crown_ml_dsa_sign(
                    44,
                    mldsa_sk_buf.as_ptr(),
                    mldsa_sk_buf.len(),
                    msg.as_ptr(),
                    msg.len(),
                    std::ptr::null(),
                    0,
                    sig_buf.as_mut_ptr(),
                    &mut cap_sig,
                ),
                0
            );
            assert_eq!(cap_sig, need_mldsa_sig);

            // Verify rejects `(NULL, >0)` msg/ctx with `-1`, verifies valid (`1`), rejects tampered (`0`).
            assert_eq!(
                crown_ml_dsa_verify(
                    44,
                    mldsa_pk_buf.as_ptr(),
                    mldsa_pk_buf.len(),
                    std::ptr::null(),
                    4,
                    std::ptr::null(),
                    0,
                    sig_buf.as_ptr(),
                    sig_buf.len(),
                ),
                -1
            );
            assert_eq!(
                crown_ml_dsa_verify(
                    44,
                    mldsa_pk_buf.as_ptr(),
                    mldsa_pk_buf.len(),
                    msg.as_ptr(),
                    msg.len(),
                    std::ptr::null(),
                    4,
                    sig_buf.as_ptr(),
                    sig_buf.len(),
                ),
                -1
            );
            assert_eq!(
                crown_ml_dsa_verify(
                    44,
                    mldsa_pk_buf.as_ptr(),
                    mldsa_pk_buf.len(),
                    msg.as_ptr(),
                    msg.len(),
                    std::ptr::null(),
                    0,
                    sig_buf.as_ptr(),
                    sig_buf.len(),
                ),
                1
            );
            sig_buf[0] ^= 0x01;
            assert_eq!(
                crown_ml_dsa_verify(
                    44,
                    mldsa_pk_buf.as_ptr(),
                    mldsa_pk_buf.len(),
                    msg.as_ptr(),
                    msg.len(),
                    std::ptr::null(),
                    0,
                    sig_buf.as_ptr(),
                    sig_buf.len(),
                ),
                0
            );

            // --- 5 & 6. SLH-DSA-SHA2-128f keygen + sign + verify ---
            let slh_name = b"SLH-DSA-SHA2-128f";
            let slh_seed = [0x44u8; 48];
            let mut slh_pk_len = 0usize;
            let mut slh_sk_len = 0usize;

            assert_eq!(
                crown_slh_dsa_keygen(
                    slh_name.as_ptr(),
                    slh_name.len(),
                    slh_seed.as_ptr(),
                    slh_seed.len(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    &mut slh_sk_len,
                ),
                -1
            );
            assert_eq!(
                crown_slh_dsa_keygen(
                    slh_name.as_ptr(),
                    slh_name.len(),
                    slh_seed.as_ptr(),
                    slh_seed.len(),
                    std::ptr::null_mut(),
                    &mut slh_pk_len,
                    std::ptr::null_mut(),
                    &mut slh_sk_len,
                ),
                -2
            );
            let (need_slh_pk, need_slh_sk) = (slh_pk_len, slh_sk_len);
            assert!(need_slh_pk > 0 && need_slh_sk > 0);

            let mut slh_pk_buf = vec![CANARY; need_slh_pk];
            let mut slh_sk_buf = vec![CANARY; need_slh_sk];
            let mut cap_pk = need_slh_pk;
            let mut cap_sk = need_slh_sk - 1;
            assert_eq!(
                crown_slh_dsa_keygen(
                    slh_name.as_ptr(),
                    slh_name.len(),
                    slh_seed.as_ptr(),
                    slh_seed.len(),
                    slh_pk_buf.as_mut_ptr(),
                    &mut cap_pk,
                    slh_sk_buf.as_mut_ptr(),
                    &mut cap_sk,
                ),
                -2
            );
            assert_eq!(cap_pk, need_slh_pk);
            assert_eq!(cap_sk, need_slh_sk);
            assert!(slh_pk_buf.iter().all(|&b| b == CANARY));
            assert!(slh_sk_buf.iter().all(|&b| b == CANARY));

            assert_eq!(
                crown_slh_dsa_keygen(
                    slh_name.as_ptr(),
                    slh_name.len(),
                    slh_seed.as_ptr(),
                    slh_seed.len(),
                    slh_pk_buf.as_mut_ptr(),
                    &mut cap_pk,
                    slh_sk_buf.as_mut_ptr(),
                    &mut cap_sk,
                ),
                0
            );

            // SLH-DSA sign: null sig_len -> -1; (NULL, >0) msg/ctx -> -1.
            let mut slh_sig_len = 0usize;
            assert_eq!(
                crown_slh_dsa_sign(
                    slh_name.as_ptr(),
                    slh_name.len(),
                    slh_sk_buf.as_ptr(),
                    slh_sk_buf.len(),
                    msg.as_ptr(),
                    msg.len(),
                    std::ptr::null(),
                    0,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                ),
                -1
            );
            assert_eq!(
                crown_slh_dsa_sign(
                    slh_name.as_ptr(),
                    slh_name.len(),
                    slh_sk_buf.as_ptr(),
                    slh_sk_buf.len(),
                    std::ptr::null(),
                    3,
                    std::ptr::null(),
                    0,
                    std::ptr::null_mut(),
                    &mut slh_sig_len,
                ),
                -1
            );
            assert_eq!(
                crown_slh_dsa_sign(
                    slh_name.as_ptr(),
                    slh_name.len(),
                    slh_sk_buf.as_ptr(),
                    slh_sk_buf.len(),
                    msg.as_ptr(),
                    msg.len(),
                    std::ptr::null(),
                    3,
                    std::ptr::null_mut(),
                    &mut slh_sig_len,
                ),
                -1
            );

            // Undersized buffer -> -2, required length written, canary untouched.
            let mut slh_sig_small = [CANARY; 32];
            let mut cap_slh_sig = slh_sig_small.len();
            assert_eq!(
                crown_slh_dsa_sign(
                    slh_name.as_ptr(),
                    slh_name.len(),
                    slh_sk_buf.as_ptr(),
                    slh_sk_buf.len(),
                    msg.as_ptr(),
                    msg.len(),
                    std::ptr::null(),
                    0,
                    slh_sig_small.as_mut_ptr(),
                    &mut cap_slh_sig,
                ),
                -2
            );
            assert!(cap_slh_sig > slh_sig_small.len());
            assert_eq!(slh_sig_small, [CANARY; 32]);

            let need_slh_sig = cap_slh_sig;
            let mut slh_sig = vec![0u8; need_slh_sig];
            assert_eq!(
                crown_slh_dsa_sign(
                    slh_name.as_ptr(),
                    slh_name.len(),
                    slh_sk_buf.as_ptr(),
                    slh_sk_buf.len(),
                    msg.as_ptr(),
                    msg.len(),
                    std::ptr::null(),
                    0,
                    slh_sig.as_mut_ptr(),
                    &mut cap_slh_sig,
                ),
                0
            );
            assert_eq!(cap_slh_sig, need_slh_sig);

            // Verify rejects `(NULL, >0)` msg/ctx with `-1`, verifies valid (`1`), rejects tampered (`0`).
            assert_eq!(
                crown_slh_dsa_verify(
                    slh_name.as_ptr(),
                    slh_name.len(),
                    slh_pk_buf.as_ptr(),
                    slh_pk_buf.len(),
                    std::ptr::null(),
                    3,
                    std::ptr::null(),
                    0,
                    slh_sig.as_ptr(),
                    slh_sig.len(),
                ),
                -1
            );
            assert_eq!(
                crown_slh_dsa_verify(
                    slh_name.as_ptr(),
                    slh_name.len(),
                    slh_pk_buf.as_ptr(),
                    slh_pk_buf.len(),
                    msg.as_ptr(),
                    msg.len(),
                    std::ptr::null(),
                    3,
                    slh_sig.as_ptr(),
                    slh_sig.len(),
                ),
                -1
            );
            assert_eq!(
                crown_slh_dsa_verify(
                    slh_name.as_ptr(),
                    slh_name.len(),
                    slh_pk_buf.as_ptr(),
                    slh_pk_buf.len(),
                    msg.as_ptr(),
                    msg.len(),
                    std::ptr::null(),
                    0,
                    slh_sig.as_ptr(),
                    slh_sig.len(),
                ),
                1
            );
            slh_sig[0] ^= 0x01;
            assert_eq!(
                crown_slh_dsa_verify(
                    slh_name.as_ptr(),
                    slh_name.len(),
                    slh_pk_buf.as_ptr(),
                    slh_pk_buf.len(),
                    msg.as_ptr(),
                    msg.len(),
                    std::ptr::null(),
                    0,
                    slh_sig.as_ptr(),
                    slh_sig.len(),
                ),
                0
            );
        }
    }

    #[test]
    fn thread_local_errors_are_isolated_and_clearable() {
        unsafe {
            crown_clear_error();
            assert_eq!(crown_last_error_code(), 0);
            assert_eq!(
                std::ffi::CStr::from_ptr(crown_last_error_message()).to_bytes(),
                b""
            );
            assert!(crown_abi_version() == CROWN_ABI_VERSION);

            assert!(slice_from_raw_parts(std::ptr::null(), 1).is_none());
            assert_eq!(crown_last_error_code(), CROWN_ERR_NULL);
            let main_msg = crown_last_error_message();
            assert!(!main_msg.is_null());
            assert!(!std::ffi::CStr::from_ptr(main_msg).to_bytes().is_empty());

            let child = std::thread::spawn(|| {
                crown_clear_error();
                assert_eq!(crown_last_error_code(), 0);
                assert!(slice_from_raw_parts(std::ptr::null(), 4).is_none());
                crown_last_error_code()
            })
            .join()
            .unwrap();
            assert_eq!(child, CROWN_ERR_NULL);
            // The parent thread still reports its own null-pointer error.
            assert_eq!(crown_last_error_code(), CROWN_ERR_NULL);

            set_last_error(CROWN_ERR_GENERIC, b"stale\0");
            assert_eq!(ffi_catch(|| 0i32), 0);
            assert_eq!(crown_last_error_code(), 0);
            crown_clear_error();
            assert_eq!(crown_last_error_code(), 0);
        }
    }
}
