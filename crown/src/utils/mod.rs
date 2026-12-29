#[cfg(any(feature = "pki", feature = "password", feature = "unstable", test))]
pub mod base64;
#[cfg(any(crown_x86_64_asm, crown_aarch64_asm, crown_riscv64_asm))]
pub mod cpuid;
pub mod subtle;

use core::ops::{Deref, DerefMut};
use zeroize::Zeroize;

pub(crate) fn copy(dst: &mut [u8], src: &[u8]) -> usize {
    let len = dst.len().min(src.len());
    dst[..len].copy_from_slice(&src[..len]);
    len
}

/// Fixed-capacity stack byte buffer replacing external `ArrayVec` dependencies.
#[derive(Clone)]
pub(crate) struct StackBuf<const N: usize> {
    buf: [u8; N],
    len: usize,
}

#[allow(dead_code)]
impl<const N: usize> StackBuf<N> {
    pub(crate) const fn new() -> Self {
        Self {
            buf: [0u8; N],
            len: 0,
        }
    }

    pub(crate) fn zeroed(len: usize) -> Self {
        assert!(len <= N, "StackBuf length exceeds capacity");
        Self { buf: [0u8; N], len }
    }

    pub(crate) fn from_slice(src: &[u8]) -> Self {
        assert!(src.len() <= N, "StackBuf length exceeds capacity");
        let mut out = Self::new();
        out.buf[..src.len()].copy_from_slice(src);
        out.len = src.len();
        out
    }

    pub(crate) fn len(&self) -> usize {
        self.len
    }

    #[allow(dead_code)]
    pub(crate) fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub(crate) fn resize(&mut self, new_len: usize, value: u8) {
        assert!(new_len <= N, "StackBuf length exceeds capacity");
        if new_len > self.len {
            self.buf[self.len..new_len].fill(value);
        } else {
            self.buf[new_len..self.len].zeroize();
        }
        self.len = new_len;
    }

    pub(crate) fn as_slice(&self) -> &[u8] {
        &self.buf[..self.len]
    }

    pub(crate) fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.buf[..self.len]
    }

    #[cfg(test)]
    pub(crate) fn backing_bytes(&self) -> &[u8; N] {
        &self.buf
    }
}

impl<const N: usize> Default for StackBuf<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> Deref for StackBuf<N> {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        self.as_slice()
    }
}

impl<const N: usize> DerefMut for StackBuf<N> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.as_mut_slice()
    }
}

impl<const N: usize> Zeroize for StackBuf<N> {
    fn zeroize(&mut self) {
        self.buf.zeroize();
        self.len = 0;
    }
}
