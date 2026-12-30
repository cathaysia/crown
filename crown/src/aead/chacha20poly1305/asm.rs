#![allow(dead_code, unused_imports)]
//! ChaCha20-Poly1305 stitched AEAD assembly
//! (BoringSSL `chacha20_poly1305_x86_64.pl`) for x86_64.
//!
//! BoringSSL's `chacha20_poly1305_{seal,open}` fuse the ChaCha20 keystream
//! with Poly1305 tag computation in SSE4.1/AVX2 paths. The dispatcher
//! mirrors BoringSSL's `e_chacha20poly1305.cc`: the AVX2 body requires
//! AVX2+BMI2 (plus the usual OSXSAVE/XCR0 YMM state check), everything
//! else takes the SSE4.1 body, and the module as a whole requires SSE4.1.
//!
//! Data layout (part of the ABI, from boringssl `crypto/cipher/internal.h`):
//!
//! * `open_data` (48 bytes): `in { key[32], counter u32, nonce[12] }`;
//!   after the call bytes `0..16` hold the computed tag (`out.tag`).
//! * `seal_data` (64 bytes): `in { key[32], counter u32, nonce[12],
//!   extra_ciphertext ptr, extra_ciphertext_len }` (the extras are not
//!   used here and stay null); after the call bytes `0..16` hold the tag.
//!
//! Both operations are one-shot: `seal` encrypts `in` into `out` and tags
//! `ad || ciphertext`; `open` decrypts `in` into `out` and returns the
//! tag for the caller to compare (BoringSSL's detached interface).

#[cfg(crown_x86_64_asm)]
use zeroize::Zeroize;

#[cfg(crown_x86_64_asm)]
core::arch::global_asm!(
    include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/asm/aead/chacha20poly1305/x86_64.s"
    )),
    options(att_syntax)
);

/// `union chacha20_poly1305_open_data` (48 bytes).
///
/// On return from assembly, `key[..16]` holds the computed 16-byte tag;
/// [`Drop`] scrubs the remaining key material and nonce from the stack.
#[cfg(crown_x86_64_asm)]
#[repr(C)]
pub struct OpenData {
    pub key: [u8; 32],
    pub counter: u32,
    pub nonce: [u8; 12],
}

#[cfg(crown_x86_64_asm)]
impl Drop for OpenData {
    fn drop(&mut self) {
        self.key.zeroize();
        self.counter.zeroize();
        self.nonce.zeroize();
    }
}

/// `union chacha20_poly1305_seal_data` (64 bytes).
///
/// On return from assembly, `key[..16]` holds the computed 16-byte tag;
/// [`Drop`] scrubs the remaining key material and nonce from the stack.
#[cfg(crown_x86_64_asm)]
#[repr(C)]
pub struct SealData {
    pub key: [u8; 32],
    pub counter: u32,
    pub nonce: [u8; 12],
    pub extra_ciphertext: *const u8,
    pub extra_ciphertext_len: usize,
}

#[cfg(crown_x86_64_asm)]
impl Drop for SealData {
    fn drop(&mut self) {
        self.key.zeroize();
        self.counter.zeroize();
        self.nonce.zeroize();
    }
}

#[cfg(crown_x86_64_asm)]
extern "C" {
    fn crown_asm_chacha20_poly1305_seal_sse41(
        out: *mut u8,
        inp: *const u8,
        in_len: usize,
        ad: *const u8,
        ad_len: usize,
        data: *mut SealData,
    );
    fn crown_asm_chacha20_poly1305_seal_avx2(
        out: *mut u8,
        inp: *const u8,
        in_len: usize,
        ad: *const u8,
        ad_len: usize,
        data: *mut SealData,
    );
    fn crown_asm_chacha20_poly1305_open_sse41(
        out: *mut u8,
        inp: *const u8,
        in_len: usize,
        ad: *const u8,
        ad_len: usize,
        data: *mut OpenData,
    );
    fn crown_asm_chacha20_poly1305_open_avx2(
        out: *mut u8,
        inp: *const u8,
        in_len: usize,
        ad: *const u8,
        ad_len: usize,
        data: *mut OpenData,
    );
}

/// SSE4.1 is the module's minimum (boringssl `chacha20_poly1305_asm_capable`).
#[cfg(crown_x86_64_asm)]
pub fn sse41_capable() -> bool {
    crate::utils::cpuid::ia32cap(1) & (1 << 19) != 0
}

/// AVX2 + BMI2 + OS YMM state (boringssl `CRYPTO_is_AVX2_capable` plus the
/// BMI2 requirement of the open/seal dispatch).
#[cfg(crown_x86_64_asm)]
pub fn avx2_capable() -> bool {
    // OSXSAVE (leaf 1 ECX bit 27) and AVX (bit 28).
    if crate::utils::cpuid::ia32cap(1) & ((1 << 27) | (1 << 28)) != ((1 << 27) | (1 << 28)) {
        return false;
    }
    // AVX2 (leaf 7 EBX bit 5) and BMI2 (leaf 7 EBX bit 8).
    if crate::utils::cpuid::ia32cap(2) & ((1 << 5) | (1 << 8)) != ((1 << 5) | (1 << 8)) {
        return false;
    }
    // SAFETY: CPUID leaf 1 ECX bit 27 (`OSXSAVE`) was verified above, so `XGETBV` is enabled.
    (unsafe { core::arch::x86_64::_xgetbv(0) } & 0x6) == 0x6
}

/// Encrypt `inp` into `out` and return the 16-byte tag.
#[cfg(crown_x86_64_asm)]
pub fn seal(
    out: &mut [u8],
    inp: &[u8],
    ad: &[u8],
    key: &[u8; 32],
    counter: u32,
    nonce: &[u8; 12],
) -> crate::error::CryptoResult<[u8; 16]> {
    assert!(sse41_capable(), "SSE4.1 required for ChaCha20-Poly1305 asm");
    if out.len() < inp.len() {
        return Err(crate::error::CryptoError::BufferTooSmall);
    }
    let mut data = SealData {
        key: *key,
        counter,
        nonce: *nonce,
        extra_ciphertext: core::ptr::null(),
        extra_ciphertext_len: 0,
    };
    let call = if avx2_capable() {
        crown_asm_chacha20_poly1305_seal_avx2
    } else {
        crown_asm_chacha20_poly1305_seal_sse41
    };
    // SAFETY: `out` has capacity `>= inp.len()`, `inp` and `ad` are valid slices
    // for their lengths, `data` matches BoringSSL's 64-byte `seal_data` layout,
    // and SSE4.1 (plus AVX2+BMI2 when selected) was verified above.
    unsafe {
        call(
            out.as_mut_ptr(),
            inp.as_ptr(),
            inp.len(),
            ad.as_ptr(),
            ad.len(),
            &mut data,
        );
    }
    let mut tag_out = [0u8; 16];
    tag_out.copy_from_slice(&data.key[..16]);
    Ok(tag_out)
}

/// Decrypt `inp` into `out` and return the computed tag for the caller to
/// compare with the received one.
#[cfg(crown_x86_64_asm)]
pub fn open(
    out: &mut [u8],
    inp: &[u8],
    ad: &[u8],
    key: &[u8; 32],
    counter: u32,
    nonce: &[u8; 12],
) -> crate::error::CryptoResult<[u8; 16]> {
    assert!(sse41_capable(), "SSE4.1 required for ChaCha20-Poly1305 asm");
    if out.len() < inp.len() {
        return Err(crate::error::CryptoError::BufferTooSmall);
    }
    let mut data = OpenData {
        key: *key,
        counter,
        nonce: *nonce,
    };
    let call = if avx2_capable() {
        crown_asm_chacha20_poly1305_open_avx2
    } else {
        crown_asm_chacha20_poly1305_open_sse41
    };
    // SAFETY: `out` has capacity `>= inp.len()`, `inp` and `ad` are valid slices
    // for their lengths, `data` matches BoringSSL's 48-byte `open_data` layout,
    // and SSE4.1 (plus AVX2+BMI2 when selected) was verified above.
    unsafe {
        call(
            out.as_mut_ptr(),
            inp.as_ptr(),
            inp.len(),
            ad.as_ptr(),
            ad.len(),
            &mut data,
        );
    }
    let mut tag = [0u8; 16];
    tag.copy_from_slice(&data.key[..16]);
    Ok(tag)
}

/// Seal in place: `inout` is both ciphertext destination and plaintext source.
#[cfg(crown_x86_64_asm)]
pub fn seal_inplace(
    inout: &mut [u8],
    ad: &[u8],
    key: &[u8; 32],
    nonce: &[u8; 12],
) -> crate::error::CryptoResult<[u8; 16]> {
    assert!(sse41_capable(), "SSE4.1 required for ChaCha20-Poly1305 asm");
    let mut data = SealData {
        key: *key,
        counter: 0,
        nonce: *nonce,
        extra_ciphertext: core::ptr::null(),
        extra_ciphertext_len: 0,
    };
    let call = if avx2_capable() {
        crown_asm_chacha20_poly1305_seal_avx2
    } else {
        crown_asm_chacha20_poly1305_seal_sse41
    };
    let len = inout.len();
    let ptr = inout.as_mut_ptr();
    // SAFETY: `ptr` is derived once for valid in-place aliasing (`seal_*`
    // supports `out == inp`), `ad` and `data` are valid for their lengths, and
    // CPU capabilities were verified above.
    unsafe {
        call(ptr, ptr.cast_const(), len, ad.as_ptr(), ad.len(), &mut data);
    }
    let mut tag = [0u8; 16];
    tag.copy_from_slice(&data.key[..16]);
    Ok(tag)
}

/// Open in place: decrypts `inout` and returns the computed tag.
#[cfg(crown_x86_64_asm)]
pub fn open_inplace(
    inout: &mut [u8],
    ad: &[u8],
    key: &[u8; 32],
    nonce: &[u8; 12],
) -> crate::error::CryptoResult<[u8; 16]> {
    assert!(sse41_capable(), "SSE4.1 required for ChaCha20-Poly1305 asm");
    let mut data = OpenData {
        key: *key,
        counter: 0,
        nonce: *nonce,
    };
    let call = if avx2_capable() {
        crown_asm_chacha20_poly1305_open_avx2
    } else {
        crown_asm_chacha20_poly1305_open_sse41
    };
    let len = inout.len();
    let ptr = inout.as_mut_ptr();
    // SAFETY: `ptr` is derived once for valid in-place aliasing (`open_*`
    // supports `out == inp`), `ad` and `data` are valid for their lengths, and
    // CPU capabilities were verified above.
    unsafe {
        call(ptr, ptr.cast_const(), len, ad.as_ptr(), ad.len(), &mut data);
    }
    let mut tag = [0u8; 16];
    tag.copy_from_slice(&data.key[..16]);
    Ok(tag)
}
