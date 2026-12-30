use super::*;
#[cfg(feature = "marshal")]
use crate::error::CryptoResult;
#[cfg(feature = "marshal")]
use crate::mac::hmac::Marshalable;
use crate::{
    core::{ExtendableOutput, Update},
    hash::{Hash, HashUser},
};
#[cfg(feature = "alloc")]
use zeroize::Zeroize;

#[cfg(feature = "alloc")]
use alloc::vec;
#[cfg(feature = "alloc")]
use alloc::vec::Vec;

/// Core SHAKE / cSHAKE extendable-output function state with default digest length `N`.
#[derive(Clone)]
pub struct Shake<const N: usize> {
    pub(crate) d: Sha3<N>,

    // initBlock is the cSHAKE specific initialization set of bytes. It is initialized
    // by newCShake function and stores concatenation of N followed by S, encoded
    // by the method specified in 3.3 of [1].
    // It is stored here in order for Reset() to be able to put context into
    // initial state.
    #[cfg(feature = "alloc")]
    pub(crate) init_block: Vec<u8>,
}

impl<const N: usize> core::fmt::Debug for Shake<N> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Shake").finish_non_exhaustive()
    }
}

impl<const N: usize> Drop for Shake<N> {
    fn drop(&mut self) {
        #[cfg(feature = "alloc")]
        self.init_block.zeroize();
    }
}

#[cfg(feature = "alloc")]
fn bytepad(data: &[u8], rate: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(9 + data.len() + rate - 1);
    out.extend_from_slice(&left_encode(rate as u64));
    out.extend_from_slice(data);
    let padlen = rate - (out.len() % rate);
    if padlen < rate {
        out.resize(out.len() + padlen, 0);
    }
    out
}

#[cfg(feature = "alloc")]
fn left_encode(x: u64) -> Vec<u8> {
    // Let n be the smallest positive integer for which 2^(8n) > x.
    let n = if x == 0 {
        1
    } else {
        (64 - x.leading_zeros()).div_ceil(8)
    } as usize;

    // Return n || x with n as a byte and x an n bytes in big-endian order.
    let mut b = vec![0u8; n + 1];
    b[0] = n as u8;

    for i in 0..n {
        b[n - i] = (x >> (i * 8)) as u8;
    }

    b
}

#[cfg(feature = "alloc")]
pub(crate) fn new_cshake<const N: usize>(n: &[u8], s: &[u8], rate: usize, dsbyte: u8) -> Shake<N> {
    let mut c = Shake {
        d: Sha3 {
            a: [0; 200],
            n: 0,
            rate,
            dsbyte,
        },
        init_block: Vec::with_capacity(9 + n.len() + 9 + s.len()), // leftEncode returns max 9 bytes
    };

    c.init_block
        .extend_from_slice(&left_encode((n.len() * 8) as u64));
    c.init_block.extend_from_slice(n);
    c.init_block
        .extend_from_slice(&left_encode((s.len() * 8) as u64));
    c.init_block.extend_from_slice(s);

    let mut padded = bytepad(&c.init_block, c.d.rate);
    c.d.update(&padded);
    padded.zeroize();
    c
}

#[cfg(feature = "marshal")]
#[cfg_attr(docsrs, doc(cfg(feature = "marshal")))]
impl<const N: usize> Marshalable for Shake<N> {
    fn marshal_size(&self) -> usize {
        #[cfg(feature = "alloc")]
        {
            digest::MARSHALED_SIZE + self.init_block.len()
        }
        #[cfg(not(feature = "alloc"))]
        {
            digest::MARSHALED_SIZE
        }
    }

    fn marshal_into(&self, b: &mut [u8]) -> CryptoResult<usize> {
        let needed = self.marshal_size();
        if b.len() < needed {
            return Err(crate::error::CryptoError::BufferTooSmall);
        }
        let consume = self.d.marshal_into(b)?;
        #[cfg(feature = "alloc")]
        {
            let init_len = self.init_block.len();
            b[consume..consume + init_len].copy_from_slice(&self.init_block);
            Ok(consume + init_len)
        }
        #[cfg(not(feature = "alloc"))]
        {
            Ok(consume)
        }
    }

    fn unmarshal_binary(&mut self, b: &[u8]) -> CryptoResult<()> {
        #[cfg(feature = "alloc")]
        {
            if b.len() < digest::MARSHALED_SIZE {
                return Err(crate::error::CryptoError::InvalidHashState);
            }
            self.d.unmarshal_binary(&b[..digest::MARSHALED_SIZE])?;
            self.init_block = b[digest::MARSHALED_SIZE..].to_vec();
            Ok(())
        }
        #[cfg(not(feature = "alloc"))]
        {
            if b.len() != digest::MARSHALED_SIZE {
                return Err(crate::error::CryptoError::InvalidHashState);
            }
            self.d.unmarshal_binary(b)
        }
    }
}

impl<const N: usize> Update for Shake<N> {
    fn update(&mut self, p: &[u8]) {
        self.d.update(p);
    }
}

impl<const N: usize> ExtendableOutput for Shake<N> {
    type Reader = ShakeReader;

    fn finalize_xof(self) -> ShakeReader {
        self.d.clone().into_reader()
    }
}

impl<const N: usize> HashUser for Shake<N> {
    fn block_size(&self) -> usize {
        self.d.block_size()
    }

    fn size(&self) -> usize {
        self.d.size()
    }

    fn reset(&mut self) {
        self.d.reset();
        #[cfg(feature = "alloc")]
        if !self.init_block.is_empty() {
            let mut padded = bytepad(&self.init_block, self.d.rate);
            self.d.update(&padded);
            padded.zeroize();
        }
    }
}

impl<const N: usize> Hash<N> for Shake<N> {
    /// Compute the default-length digest (32 bytes for SHAKE128, 64 bytes for
    /// SHAKE256) without modifying the absorbing state.
    fn sum(&mut self) -> [u8; N] {
        self.d.sum()
    }

    fn finalize(mut self) -> [u8; N] {
        self.d.sum()
    }
}

macro_rules! impl_shake_wrapper_traits {
    ($name:ident, $len:expr) => {
        impl Update for $name {
            fn update(&mut self, p: &[u8]) {
                self.0.update(p);
            }
        }

        impl ExtendableOutput for $name {
            type Reader = ShakeReader;

            fn finalize_xof(self) -> ShakeReader {
                self.0.finalize_xof()
            }
        }

        impl HashUser for $name {
            fn block_size(&self) -> usize {
                self.0.block_size()
            }

            fn size(&self) -> usize {
                self.0.size()
            }

            fn reset(&mut self) {
                self.0.reset();
            }
        }

        impl Hash<$len> for $name {
            fn sum(&mut self) -> [u8; $len] {
                self.0.sum()
            }

            fn finalize(self) -> [u8; $len] {
                self.0.finalize()
            }
        }

        #[cfg(feature = "marshal")]
        #[cfg_attr(docsrs, doc(cfg(feature = "marshal")))]
        impl Marshalable for $name {
            fn marshal_size(&self) -> usize {
                self.0.marshal_size()
            }

            fn marshal_into(&self, out: &mut [u8]) -> CryptoResult<usize> {
                self.0.marshal_into(out)
            }

            fn unmarshal_binary(&mut self, b: &[u8]) -> CryptoResult<()> {
                self.0.unmarshal_binary(b)
            }
        }
    };
}

/// FIPS 202 SHAKE128 extendable-output function (default 32-byte digest).
#[repr(transparent)]
#[derive(Clone)]
pub struct Shake128(Shake<32>);

impl core::fmt::Debug for Shake128 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Shake128").finish_non_exhaustive()
    }
}

impl Shake128 {
    /// Create a new SHAKE128 XOF instance.
    pub fn new() -> Self {
        Self(new_shake128())
    }
}

impl Default for Shake128 {
    fn default() -> Self {
        Self::new()
    }
}

impl_shake_wrapper_traits!(Shake128, 32);

/// FIPS 202 SHAKE256 extendable-output function (default 64-byte digest).
#[repr(transparent)]
#[derive(Clone)]
pub struct Shake256(Shake<64>);

impl core::fmt::Debug for Shake256 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Shake256").finish_non_exhaustive()
    }
}

impl Shake256 {
    /// Create a new SHAKE256 XOF instance.
    pub fn new() -> Self {
        Self(new_shake256())
    }
}

impl Default for Shake256 {
    fn default() -> Self {
        Self::new()
    }
}

impl_shake_wrapper_traits!(Shake256, 64);

/// NIST SP 800-185 cSHAKE128 customizable extendable-output function.
#[cfg(feature = "alloc")]
#[cfg_attr(docsrs, doc(cfg(feature = "alloc")))]
#[repr(transparent)]
#[derive(Clone)]
pub struct CShake128(Shake<32>);

#[cfg(feature = "alloc")]
impl core::fmt::Debug for CShake128 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CShake128").finish_non_exhaustive()
    }
}

#[cfg(feature = "alloc")]
impl CShake128 {
    /// Create a new cSHAKE128 instance with function name `n` and customization string `s`.
    pub fn new(n: &[u8], s: &[u8]) -> Self {
        Self(new_cshake128(n, s))
    }
}

#[cfg(feature = "alloc")]
impl_shake_wrapper_traits!(CShake128, 32);

/// NIST SP 800-185 cSHAKE256 customizable extendable-output function.
#[cfg(feature = "alloc")]
#[cfg_attr(docsrs, doc(cfg(feature = "alloc")))]
#[repr(transparent)]
#[derive(Clone)]
pub struct CShake256(Shake<64>);

#[cfg(feature = "alloc")]
impl core::fmt::Debug for CShake256 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CShake256").finish_non_exhaustive()
    }
}

#[cfg(feature = "alloc")]
impl CShake256 {
    /// Create a new cSHAKE256 instance with function name `n` and customization string `s`.
    pub fn new(n: &[u8], s: &[u8]) -> Self {
        Self(new_cshake256(n, s))
    }
}

#[cfg(feature = "alloc")]
impl_shake_wrapper_traits!(CShake256, 64);
