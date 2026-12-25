//! Package hkdf implements the HMAC-based Extract-and-Expand Key Derivation
//! Function (HKDF) as defined in RFC 5869.
//!
//! HKDF is a cryptographic key derivation function (KDF) with the goal of
//! expanding limited input keying material into one or more cryptographically
//! strong secret keys.

#[cfg(test)]
mod tests;

use alloc::vec::Vec;
use zeroize::{Zeroize, Zeroizing};

use crate::{
    core::{CoreRead, CoreWrite},
    hash::Hash,
    mac::hmac::{self},
    utils::copy,
};

/// Extract a pseudorandom key from input keying material.
///
/// This is the "extract" step of HKDF as defined in RFC 5869.
/// It takes optional salt and input keying material (IKM) and produces
/// a pseudorandom key (PRK) of fixed length.
pub fn extract<const N: usize, H, F>(hash_fn: F, secret: &[u8], salt: &[u8]) -> [u8; N]
where
    H: Hash<N> + crate::mac::hmac::MaybeMarshalable,
    F: Fn() -> H,
{
    // RFC 5869 sets a missing salt to HashLen zero bytes. As an HMAC key that
    // pads to the same zero block as an empty key, so pass `salt` through.
    let mut extractor = hmac::new(hash_fn, salt);
    extractor
        .write_all(secret)
        .expect("HMAC write should not fail");

    extractor.sum()
}

pub struct Hkdf<const N: usize, H: Hash<N>> {
    expander: H,
    info: Vec<u8>,
    counter: u8,
    /// T(i-1). `prev_len` is 0 until the first block is generated, so the
    /// first HMAC sees T(0) as the empty string (RFC 5869).
    prev: [u8; N],
    prev_len: usize,
    /// Last generated block, with a read cursor for partial consumption.
    buf: [u8; N],
    buf_pos: usize,
    buf_len: usize,
}

impl<const N: usize, H: Hash<N>> Hkdf<N, H> {
    #[inline]
    fn buf_remain(&self) -> usize {
        self.buf_len - self.buf_pos
    }
}

impl<const N: usize, H: Hash<N>> Zeroize for Hkdf<N, H> {
    fn zeroize(&mut self) {
        self.expander.reset();
        core::hint::black_box(&self.expander);
        self.info.as_mut_slice().zeroize();
        self.counter.zeroize();
        self.prev.zeroize();
        self.prev_len.zeroize();
        self.buf.zeroize();
        self.buf_pos.zeroize();
        self.buf_len.zeroize();
    }
}

impl<const N: usize, H: Hash<N>> Drop for Hkdf<N, H> {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl<const N: usize, H: Hash<N>> CoreRead for Hkdf<N, H> {
    fn read(&mut self, p: &mut [u8]) -> crate::error::CryptoResult<usize> {
        let need = p.len();
        let remains = self.buf_remain() + (255 - self.counter + 1) as usize * N;
        if remains < need {
            return Err(crate::error::CryptoError::StrError(
                "hkdf: entropy limit reached",
            ));
        }

        let mut n = copy(p, &self.buf[self.buf_pos..self.buf_len]);
        self.buf_pos += n;
        let mut p = &mut p[n..];

        while !p.is_empty() {
            if self.counter > 1 {
                self.expander.reset();
            }
            self.expander
                .write_all(&self.prev[..self.prev_len])
                .expect("HMAC write should not fail");
            self.expander
                .write_all(&self.info)
                .expect("HMAC write should not fail");
            self.expander
                .write_all(&[self.counter])
                .expect("HMAC write should not fail");
            let mut block = self.expander.sum();
            self.prev = block;
            self.prev_len = N;
            (self.counter, _) = self.counter.overflowing_add(1);

            self.buf = block;
            block.zeroize();
            self.buf_pos = 0;
            self.buf_len = N;
            n = copy(p, &self.buf);
            self.buf_pos += n;
            p = &mut p[n..];
        }

        Ok(need)
    }
}

/// Expand a pseudorandom key to the desired length.
///
/// This is the "expand" step of HKDF as defined in RFC 5869.
/// It takes a pseudorandom key (PRK), optional context info, and desired
/// output length, and produces the output keying material (OKM).
pub fn expand<const N: usize, H, F>(
    hash_fn: F,
    pseudorandom_key: &[u8],
    info: &[u8],
) -> impl CoreRead
where
    H: Hash<N> + crate::mac::hmac::MaybeMarshalable,
    F: Fn() -> H,
{
    let expander = crate::mac::hmac::new(hash_fn, pseudorandom_key);
    Hkdf {
        expander,
        info: info.to_vec(),
        counter: 1,
        prev: [0; N],
        prev_len: 0,
        buf: [0; N],
        buf_pos: 0,
        buf_len: 0,
    }
}

// New returns a Reader, from which keys can be read, using the given hash,
// secret, salt and context info. Salt and info can be nil.
pub fn new<const N: usize, F, H>(
    hash_fn: F,
    secret: &[u8],
    salt: &[u8],
    info: &[u8],
) -> impl CoreRead
where
    H: Hash<N> + crate::mac::hmac::MaybeMarshalable,
    F: Fn() -> H + Copy,
{
    let prk = Zeroizing::new(extract(hash_fn, secret, salt));
    expand(hash_fn, &*prk, info)
}

#[cfg(test)]
mod zeroize_tests {
    use super::*;
    use crate::hash::sha256::new256;

    #[test]
    fn hkdf_zeroize_clears_state() {
        let prk = extract(new256, b"ikm-secret-material", b"salt-bytes");
        let info = b"hkdf-context-info";
        let mut hkdf = Hkdf {
            expander: crate::mac::hmac::new(new256, &prk),
            info: info.to_vec(),
            counter: 1,
            prev: [0u8; 32],
            prev_len: 0,
            buf: [0u8; 32],
            buf_pos: 0,
            buf_len: 0,
        };

        let reset_expander_sum = crate::mac::hmac::new(new256, &prk).sum();

        // Read 40 bytes (> 1 block, partial 2nd block) so prev, buf, cursors,
        // counter, expander, and info are all populated with non-zero state.
        let mut okm = [0u8; 40];
        hkdf.read_exact(&mut okm).unwrap();
        assert_ne!(hkdf.expander.sum(), reset_expander_sum);
        assert!(hkdf.info.iter().any(|&b| b != 0));
        assert!(hkdf.prev.iter().any(|&b| b != 0));
        assert!(hkdf.buf.iter().any(|&b| b != 0));
        assert_eq!(hkdf.prev_len, 32);
        assert_eq!(hkdf.buf_len, 32);
        assert_eq!(hkdf.buf_pos, 8);
        assert_eq!(hkdf.counter, 3);

        hkdf.zeroize();
        assert_eq!(hkdf.expander.sum(), reset_expander_sum);
        assert_eq!(hkdf.info.len(), info.len());
        assert!(hkdf.info.iter().all(|&b| b == 0));
        assert_eq!(hkdf.prev, [0u8; 32]);
        assert_eq!(hkdf.buf, [0u8; 32]);
        assert_eq!(hkdf.prev_len, 0);
        assert_eq!(hkdf.buf_len, 0);
        assert_eq!(hkdf.buf_pos, 0);
        assert_eq!(hkdf.counter, 0);
    }
}
