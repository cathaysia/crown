//! HMAC-based Extract-and-Expand Key Derivation Function (HKDF, RFC 5869).
//!
//! This module is completely allocation-free (`no_std`, no `alloc` required):
//! - [`extract`] / [`extract_multi`] compute `PRK = HMAC(salt, ikm)`.
//! - [`Hkdf`] holds a keyed PRK HMAC and derives arbitrary-length OKM directly
//!   into a caller buffer via [`Hkdf::expand`] and [`Hkdf::expand_multi_info`].
//! - [`HkdfStream`] provides incremental streaming derivation over a borrowed
//!   `info` slice via [`HkdfStream::fill`].
//! - Free helpers [`expand`] and [`derive()`] cover single-shot derivations.

#[cfg(test)]
mod tests;

use zeroize::{Zeroize, Zeroizing};

use crate::{
    core::Update,
    error::{CryptoError, CryptoResult},
    hash::{Hash, HashUser},
    mac::hmac::{self, HMAC},
    utils::copy,
};

/// Extract a pseudorandom key from input keying material (RFC 5869 §2.2).
///
/// Computes `PRK = HMAC(salt, secret)`. An empty `salt` behaves as a string of
/// `N` zero bytes, matching RFC 5869.
#[must_use]
pub fn extract<const N: usize, H, F>(hash_fn: F, secret: &[u8], salt: &[u8]) -> [u8; N]
where
    H: Hash<N>,
    F: Fn() -> H,
{
    extract_multi(hash_fn, &[secret], salt)
}

/// Extract a pseudorandom key from multiple concatenated input slices without
/// allocating an intermediate buffer.
#[must_use]
pub fn extract_multi<const N: usize, H, F>(hash_fn: F, secrets: &[&[u8]], salt: &[u8]) -> [u8; N]
where
    H: Hash<N>,
    F: Fn() -> H,
{
    // RFC 5869 sets a missing salt to HashLen zero bytes. As an HMAC key that
    // pads to the same zero block as an empty key, so pass `salt` through.
    let mut extractor = hmac::new(hash_fn, salt);
    for &part in secrets {
        extractor.update(part);
    }
    extractor.finalize()
}

/// Reusable, allocation-free HKDF expander holding a keyed PRK HMAC instance.
pub struct Hkdf<const N: usize, H: Hash<N>> {
    expander: HMAC<N, H>,
}

impl<const N: usize, H: Hash<N>> core::fmt::Debug for Hkdf<N, H> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Hkdf").finish_non_exhaustive()
    }
}

impl<const N: usize, H: Hash<N> + Clone> Hkdf<N, H> {
    /// Construct an expander from an already-extracted pseudorandom key (`PRK`).
    pub fn from_prk<F>(hash_fn: F, prk: &[u8]) -> Self
    where
        F: Fn() -> H,
    {
        Self {
            expander: hmac::new(hash_fn, prk),
        }
    }

    /// Run HKDF-Extract on `(secret, salt)` and return a reusable expander.
    pub fn new<F>(hash_fn: F, secret: &[u8], salt: &[u8]) -> Self
    where
        F: Fn() -> H,
    {
        let prk = Zeroizing::new(extract(&hash_fn, secret, salt));
        Self::from_prk(hash_fn, &*prk)
    }

    /// Expand output keying material into `okm` for the given `info` context.
    ///
    /// Takes `&self` so one expander can be shared across threads (`Arc<Hkdf<_, _>>`).
    ///
    /// Returns an error if `okm.len() > 255 * N` (RFC 5869 §2.3 limit).
    pub fn expand(&self, info: &[u8], okm: &mut [u8]) -> CryptoResult<()> {
        self.expand_multi_info(&[info], okm)
    }

    /// Expand output keying material into `okm` using multiple concatenated
    /// `info` slices (avoiding heap allocation for protocol labels such as
    /// TLS 1.3 or HPKE `LabeledExpand`).
    ///
    /// Returns an error if `okm.len() > 255 * N` (RFC 5869 §2.3 limit).
    pub fn expand_multi_info(&self, info: &[&[u8]], okm: &mut [u8]) -> CryptoResult<()> {
        if okm.is_empty() {
            return Ok(());
        }
        let max_len = 255usize.saturating_mul(N);
        if okm.len() > max_len {
            return Err(CryptoError::InvalidParameter(
                crate::error::ParameterError::OutOfRange,
            ));
        }

        // Clone the keyed PRK HMAC so expansion does not need `&mut self`.
        let mut expander = self.expander.clone();
        let mut prev = Zeroizing::new([0u8; N]);
        let mut remaining = okm;

        for counter in 1u8..=255 {
            if remaining.is_empty() {
                break;
            }
            expander.reset();
            if counter > 1 {
                expander.update(&*prev);
            }
            for &part in info {
                expander.update(part);
            }
            expander.update(&[counter]);

            *prev = expander.sum();
            let take = copy(remaining, &*prev);
            remaining = &mut remaining[take..];
        }

        expander.reset();
        Ok(())
    }

    /// Convert this expander into an incremental [`HkdfStream`] bound to `info`.
    pub fn into_stream<'a>(self, info: &'a [u8]) -> HkdfStream<'a, N, H> {
        HkdfStream {
            expander: self.expander,
            info,
            counter: 1,
            prev: [0; N],
            prev_len: 0,
            buf: [0; N],
            buf_pos: 0,
            buf_len: 0,
        }
    }
}

/// Incremental, allocation-free HKDF-Expand stream over a borrowed `info` slice.
pub struct HkdfStream<'a, const N: usize, H: Hash<N>> {
    expander: HMAC<N, H>,
    info: &'a [u8],
    /// Next RFC 5869 block counter in `1..=256` (`256` means all 255 blocks have been generated).
    counter: u16,
    /// `T(i-1)`. `prev_len` is 0 until the first block is generated.
    prev: [u8; N],
    prev_len: usize,
    /// Last generated block with a read cursor for partial consumption.
    buf: [u8; N],
    buf_pos: usize,
    buf_len: usize,
}

impl<const N: usize, H: Hash<N>> core::fmt::Debug for HkdfStream<'_, N, H> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HkdfStream").finish_non_exhaustive()
    }
}

impl<'a, const N: usize, H: Hash<N>> HkdfStream<'a, N, H> {
    #[inline]
    fn buf_remain(&self) -> usize {
        self.buf_len - self.buf_pos
    }

    /// Fill `out` completely with the next bytes from the HKDF-Expand stream.
    ///
    /// Fails without partial output if filling `out` would exceed the RFC 5869
    /// `255 * N` byte entropy limit.
    pub fn fill(&mut self, out: &mut [u8]) -> CryptoResult<()> {
        let need = out.len();
        let blocks_left = 256usize.saturating_sub(self.counter as usize);
        let remains = self
            .buf_remain()
            .saturating_add(blocks_left.saturating_mul(N));
        if remains < need {
            return Err(CryptoError::InvalidParameter(
                crate::error::ParameterError::OutOfRange,
            ));
        }

        let mut n = copy(out, &self.buf[self.buf_pos..self.buf_len]);
        self.buf_pos += n;
        let mut p = &mut out[n..];

        while !p.is_empty() {
            self.expander.reset();
            self.expander.update(&self.prev[..self.prev_len]);
            self.expander.update(self.info);
            self.expander.update(&[self.counter as u8]);
            let mut block = self.expander.sum();
            self.prev = block;
            self.prev_len = N;
            self.counter += 1;

            self.buf = block;
            block.zeroize();
            self.buf_pos = 0;
            self.buf_len = N;
            n = copy(p, &self.buf);
            self.buf_pos += n;
            p = &mut p[n..];
        }

        Ok(())
    }
}

impl<const N: usize, H: Hash<N>> Zeroize for HkdfStream<'_, N, H> {
    fn zeroize(&mut self) {
        self.expander.reset();
        core::hint::black_box(&self.expander);
        self.counter.zeroize();
        self.prev.zeroize();
        self.prev_len.zeroize();
        self.buf.zeroize();
        self.buf_pos.zeroize();
        self.buf_len.zeroize();
    }
}

impl<const N: usize, H: Hash<N>> Drop for HkdfStream<'_, N, H> {
    fn drop(&mut self) {
        self.zeroize();
    }
}

/// One-shot HKDF-Expand (RFC 5869 §2.3) directly into `okm`.
pub fn expand<const N: usize, H, F>(
    hash_fn: F,
    pseudorandom_key: &[u8],
    info: &[u8],
    okm: &mut [u8],
) -> CryptoResult<()>
where
    H: Hash<N> + Clone,
    F: Fn() -> H,
{
    Hkdf::from_prk(hash_fn, pseudorandom_key).expand(info, okm)
}

/// One-shot HKDF-Extract + Expand (RFC 5869) directly into `okm`.
pub fn derive<const N: usize, H, F>(
    hash_fn: F,
    secret: &[u8],
    salt: &[u8],
    info: &[u8],
    okm: &mut [u8],
) -> CryptoResult<()>
where
    H: Hash<N> + Clone,
    F: Fn() -> H,
{
    Hkdf::new(hash_fn, secret, salt).expand(info, okm)
}

#[cfg(test)]
mod zeroize_tests {
    use super::*;
    use crate::hash::sha256::new256;

    #[test]
    fn hkdf_stream_zeroize_clears_state() {
        let prk = extract(new256, b"ikm-secret-material", b"salt-bytes");
        let info = b"hkdf-context-info";
        let mut hkdf = Hkdf::from_prk(new256, &prk).into_stream(info);

        let reset_expander_sum = hmac::new(new256, &prk).sum();

        // Fill 40 bytes (> 1 block, partial 2nd block) so prev, buf, cursors,
        // counter, and expander are all populated with non-zero state.
        let mut okm = [0u8; 40];
        hkdf.fill(&mut okm).unwrap();
        assert_ne!(hkdf.expander.sum(), reset_expander_sum);
        assert!(hkdf.prev.iter().any(|&b| b != 0));
        assert!(hkdf.buf.iter().any(|&b| b != 0));
        assert_eq!(hkdf.prev_len, 32);
        assert_eq!(hkdf.buf_len, 32);
        assert_eq!(hkdf.buf_pos, 8);
        assert_eq!(hkdf.counter, 3);

        hkdf.zeroize();
        assert_eq!(hkdf.expander.sum(), reset_expander_sum);
        assert_eq!(hkdf.prev, [0u8; 32]);
        assert_eq!(hkdf.buf, [0u8; 32]);
        assert_eq!(hkdf.prev_len, 0);
        assert_eq!(hkdf.buf_len, 0);
        assert_eq!(hkdf.buf_pos, 0);
        assert_eq!(hkdf.counter, 0);
    }

    #[test]
    fn hkdf_stream_enforces_255_block_limit_without_counter_wrap() {
        let prk = extract(new256, b"ikm", b"salt");
        let info = b"info";
        const MAX_LEN: usize = 255 * 32;

        let mut expected_max = [0u8; MAX_LEN];
        Hkdf::from_prk(new256, &prk)
            .expand(info, &mut expected_max)
            .unwrap();

        let mut stream = Hkdf::from_prk(new256, &prk).into_stream(info);
        let mut head = [0u8; MAX_LEN - 5];
        stream.fill(&mut head).unwrap();
        assert_eq!(head[..], expected_max[..MAX_LEN - 5]);

        // Requesting 6 bytes when only 5 remain must fail atomically without
        // modifying `overshoot` or consuming the remaining buffered bytes.
        let mut overshoot = [0xAAu8; 6];
        assert_eq!(
            stream.fill(&mut overshoot),
            Err(CryptoError::InvalidParameter(
                crate::error::ParameterError::OutOfRange
            ))
        );
        assert_eq!(overshoot, [0xAAu8; 6]);

        let mut tail = [0u8; 5];
        stream.fill(&mut tail).unwrap();
        assert_eq!(tail, expected_max[MAX_LEN - 5..]);

        // Zero-length fill at exhaustion is a no-op; 1 more byte fails cleanly.
        stream.fill(&mut []).unwrap();
        let mut extra = [0xBBu8; 1];
        assert_eq!(
            stream.fill(&mut extra),
            Err(CryptoError::InvalidParameter(
                crate::error::ParameterError::OutOfRange
            ))
        );
        assert_eq!(extra, [0xBBu8; 1]);
    }
}
