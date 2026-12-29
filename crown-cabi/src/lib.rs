#![allow(clippy::missing_safety_doc)]
#![deny(unsafe_op_in_unsafe_fn)]

pub mod cbc;
pub mod evp_aead;
pub mod evp_block;
pub mod evp_hash;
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

pub(crate) unsafe fn slice_from_raw_parts<'a>(ptr: *const u8, len: usize) -> Option<&'a [u8]> {
    if ptr.is_null() || len > isize::MAX as usize {
        None
    } else {
        // SAFETY: caller guarantees `ptr` is valid for `len` initialized bytes;
        // null pointers and sizes exceeding `isize::MAX` are rejected above.
        unsafe { Some(std::slice::from_raw_parts(ptr, len)) }
    }
}

pub(crate) unsafe fn slice_from_raw_parts_mut<'a>(
    ptr: *mut u8,
    len: usize,
) -> Option<&'a mut [u8]> {
    if ptr.is_null() || len > isize::MAX as usize {
        None
    } else {
        // SAFETY: caller guarantees `ptr` is valid and uniquely borrowed for `len` bytes;
        // null pointers and sizes exceeding `isize::MAX` are rejected above.
        unsafe { Some(std::slice::from_raw_parts_mut(ptr, len)) }
    }
}

pub(crate) unsafe fn option_from_ptr<T>(ptr: *const T) -> Option<T>
where
    T: Copy,
{
    if ptr.is_null() {
        None
    } else {
        unsafe { Some(*ptr) }
    }
}

pub(crate) unsafe fn ref_from_ptr<'a, T>(ptr: *const T) -> Option<&'a T> {
    if ptr.is_null() {
        None
    } else {
        unsafe { Some(&*ptr) }
    }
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
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)).unwrap_or_else(|_| R::ffi_fallback())
}

/// Execute an `extern "C"` body inside [`std::panic::catch_unwind`] with an
/// explicit error sentinel (for boolean `0`-on-error or tri-state `-2`-on-error
/// functions).
#[inline]
pub(crate) fn ffi_catch_or<R, F: FnOnce() -> R>(fallback: R, f: F) -> R {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)).unwrap_or(fallback)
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
        assert_eq!(ffi_catch::<i64, _>(|| panic!("boom")), -1);
        assert_eq!(ffi_catch::<u32, _>(|| panic!("boom")), u32::MAX);
        assert_eq!(ffi_catch::<usize, _>(|| panic!("boom")), 0);
        assert!(ffi_catch::<*mut u8, _>(|| panic!("boom")).is_null());
        ffi_catch::<(), _>(|| panic!("boom"));

        assert_eq!(ffi_catch_or(0i32, || panic!("verify boom")), 0);
        assert_eq!(ffi_catch_or(-2i32, || panic!("cmp boom")), -2);
    }
}
