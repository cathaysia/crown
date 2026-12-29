#[cfg(any(feature = "std", target_feature = "ssse3"))]
use core::arch::x86_64::{_mm_set_epi8, _mm_shuffle_epi8};
use core::{
    arch::x86_64::{__m128i, _mm_loadu_si128, _mm_storeu_si128, _mm_xor_si128},
    ops::BitXor,
};

#[repr(transparent)]
#[derive(Clone, Copy, Debug)]
pub struct u32x4(__m128i);

impl u32x4 {
    #[inline(always)]
    pub fn new(bytes: [u8; 16]) -> Self {
        // SAFETY: `bytes` is a 16-byte array and `_mm_loadu_si128` supports unaligned reads.
        Self(unsafe { _mm_loadu_si128(bytes.as_ptr().cast()) })
    }

    #[inline(always)]
    pub fn from_slice(words: &[u32]) -> Self {
        assert!(
            words.len() >= 4,
            "u32x4::from_slice requires at least 4 u32 words"
        );
        // SAFETY: `words.len() >= 4` guarantees at least 16 readable bytes, and
        // `_mm_loadu_si128` permits unaligned loads.
        Self(unsafe { _mm_loadu_si128(words.as_ptr().cast()) })
    }

    #[inline(always)]
    pub fn from_bytes(bytes: &[u8]) -> Self {
        assert!(
            bytes.len() >= 16,
            "u32x4::from_bytes requires at least 16 bytes"
        );
        // SAFETY: `bytes.len() >= 16` guarantees at least 16 readable bytes, and
        // `_mm_loadu_si128` permits unaligned loads.
        Self(unsafe { _mm_loadu_si128(bytes.as_ptr().cast()) })
    }

    #[inline(always)]
    pub fn swap_bytes(&self) -> Self {
        #[cfg(any(feature = "std", target_feature = "ssse3"))]
        #[target_feature(enable = "ssse3")]
        fn m128i_swap_u32_bytes(v: __m128i) -> __m128i {
            let mask = _mm_set_epi8(
                12, 13, 14, 15, // dword3
                8, 9, 10, 11, // dword2
                4, 5, 6, 7, // dword1
                0, 1, 2, 3, // dword0
            );
            _mm_shuffle_epi8(v, mask)
        }

        #[cfg(target_feature = "ssse3")]
        {
            // SAFETY: SSSE3 is enabled at compile time via `target_feature`.
            Self(unsafe { m128i_swap_u32_bytes(self.0) })
        }

        #[cfg(not(target_feature = "ssse3"))]
        {
            #[cfg(feature = "std")]
            if std::arch::is_x86_feature_detected!("ssse3") {
                // SAFETY: SSSE3 availability was verified dynamically above.
                return Self(unsafe { m128i_swap_u32_bytes(self.0) });
            }
            let mut bytes = self.as_bytes();
            for chunk in bytes.as_chunks_mut::<4>().0 {
                chunk.reverse();
            }
            Self::new(bytes)
        }
    }

    #[inline(always)]
    pub fn as_bytes(&self) -> [u8; 16] {
        let mut v = [0u8; 16];
        // SAFETY: `v` is a 16-byte mutable array and `_mm_storeu_si128` supports unaligned writes.
        unsafe { _mm_storeu_si128(v.as_mut_ptr().cast(), self.0) };
        v
    }

    /// Perform one AES encryption round (`AESENC`).
    ///
    /// # Safety
    /// Caller must ensure the `aes` CPU feature is available.
    #[target_feature(enable = "aes")]
    pub unsafe fn aes_enc(self, key: Self) -> Self {
        Self(core::arch::x86_64::_mm_aesenc_si128(self.0, key.0))
    }

    /// Perform the final AES encryption round (`AESENCLAST`).
    ///
    /// # Safety
    /// Caller must ensure the `aes` CPU feature is available.
    #[target_feature(enable = "aes")]
    pub unsafe fn aes_enc_last(self, key: Self) -> Self {
        Self(core::arch::x86_64::_mm_aesenclast_si128(self.0, key.0))
    }

    /// Perform one AES decryption round (`AESDEC`).
    ///
    /// # Safety
    /// Caller must ensure the `aes` CPU feature is available.
    #[target_feature(enable = "aes")]
    pub unsafe fn aes_dec(self, key: Self) -> Self {
        Self(core::arch::x86_64::_mm_aesdec_si128(self.0, key.0))
    }

    /// Perform the final AES decryption round (`AESDECLAST`).
    ///
    /// # Safety
    /// Caller must ensure the `aes` CPU feature is available.
    #[target_feature(enable = "aes")]
    pub unsafe fn aes_dec_last(self, key: Self) -> Self {
        Self(core::arch::x86_64::_mm_aesdeclast_si128(self.0, key.0))
    }
}

impl From<u32x4> for __m128i {
    fn from(value: u32x4) -> Self {
        value.0
    }
}

impl From<__m128i> for u32x4 {
    fn from(value: __m128i) -> Self {
        Self(value)
    }
}

impl BitXor<u32x4> for u32x4 {
    type Output = Self;

    fn bitxor(self, rhs: u32x4) -> Self::Output {
        // SAFETY: SSE2 is baseline on `x86_64`.
        Self(unsafe { _mm_xor_si128(self.0, rhs.0) })
    }
}
