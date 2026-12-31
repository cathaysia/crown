//! KMAC implementation according to NIST SP 800-185.
//!
//! KMAC is a keyed message authentication code built on cSHAKE:
//!
//! ```text
//! KMAC(K, X, L, S) = cSHAKE(bytepad(encode_string(K), rate) || X || right_encode(L), L, "KMAC", S)
//! ```
//!
//! Only the key is length-encoded, so the message can be streamed. Fixed-length
//! KMAC appends `right_encode(L)` before squeezing. The XOF variants
//! (`KMACXOF128` / `KMACXOF256`, SP 800-185 §4.3.1–4.3.2) append
//! `right_encode(0)` instead, domain-separating them from fixed-length KMAC.
//!
//! Reference: <https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-185.pdf>

#[cfg(test)]
mod tests;

use alloc::vec::Vec;
use zeroize::Zeroize;

use crate::{
    core::{ExtendableOutput, Update, XofReader},
    error::{CryptoError, CryptoResult},
    hash::{
        sha3::{new_cshake128, new_cshake256, Shake, ShakeReader},
        HashUser,
    },
    utils::subtle::constant_time_eq,
};

/// KMAC128 tag size recommended by SP 800-185 samples (256 bits).
pub const KMAC128_TAG_SIZE: usize = 32;
/// KMAC256 tag size recommended by SP 800-185 samples (512 bits).
pub const KMAC256_TAG_SIZE: usize = 64;

/// Number of bytes needed to encode `x`, per SP 800-185: the smallest n
/// with 2^(8n) > x (1 for x == 0).
fn encode_len(x: usize) -> usize {
    if x == 0 {
        1
    } else {
        (usize::BITS - x.leading_zeros()).div_ceil(8) as usize
    }
}

/// left_encode(x): the byte encoding n = encode_len(x), followed by x as an
/// n-byte big-endian integer. Per SP 800-185, `len(S)` in encode_string is
/// measured in **bits**.
fn left_encode(x: usize) -> Vec<u8> {
    let n = encode_len(x);

    let mut out = Vec::with_capacity(n + 1);
    out.push(n as u8);
    out.extend_from_slice(&(x as u64).to_be_bytes()[8 - n..]);
    out
}

/// right_encode(x): x as an n-byte big-endian integer, followed by the byte
/// encoding n.
fn right_encode(x: usize) -> Vec<u8> {
    let n = encode_len(x);

    let mut out = Vec::with_capacity(n + 1);
    out.extend_from_slice(&(x as u64).to_be_bytes()[8 - n..]);
    out.push(n as u8);
    out
}

/// bytepad(X, w): prepend left_encode(w) and zero-pad to a multiple of w.
fn bytepad(data: &[u8], w: usize) -> Vec<u8> {
    let prefix = left_encode(w);
    let len = prefix.len() + data.len();
    let pad = (w - len % w) % w;

    let mut out = Vec::with_capacity(len + pad);
    out.extend_from_slice(&prefix);
    out.extend_from_slice(data);
    out.resize(len + pad, 0);
    out
}

/// encode_string(S): left_encode(len(S) in bits) || S.
fn encode_string(s: &[u8]) -> Vec<u8> {
    let mut out = left_encode(s.len() * 8);
    out.extend_from_slice(s);
    out
}

fn absorb_key<const N: usize>(shake: &mut Shake<N>, key: &[u8], rate: usize) {
    let mut key_str = encode_string(key);
    let mut encoded = bytepad(&key_str, rate);
    shake.update(&encoded);
    key_str.zeroize();
    encoded.zeroize();
}

/// KMAC128: cSHAKE128 based KMAC.
pub struct Kmac128 {
    shake: Shake<32>,
}

impl core::fmt::Debug for Kmac128 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Kmac128").finish_non_exhaustive()
    }
}

impl Kmac128 {
    /// The cSHAKE128 rate in bytes (1344 bits).
    const RATE: usize = 168;

    fn zeroize_secrets(&mut self) {
        self.shake.init_block.zeroize();
        self.shake.reset();
        core::hint::black_box(&self.shake);
    }

    /// Create a new KMAC128 instance with the given key and customization
    /// string `custom` (the SP 800-185 parameter `S`; may be empty).
    pub fn new(key: &[u8], custom: &[u8]) -> CryptoResult<Self> {
        let mut shake = new_cshake128(b"KMAC", custom);
        absorb_key(&mut shake, key, Self::RATE);
        Ok(Kmac128 { shake })
    }

    /// Consume the MAC state and compute the tag of all absorbed data, filling
    /// `out` entirely. The output length becomes the KMAC parameter `L`
    /// (in bits: `out.len() * 8`).
    pub fn finalize_into(mut self, out: &mut [u8]) {
        self.shake.update(&right_encode(out.len() * 8));
        self.shake.d.clone().into_reader().squeeze(out);
    }

    /// Consume the MAC state and return an `N`-byte KMAC128 tag.
    #[must_use]
    pub fn finalize_array<const N: usize>(self) -> [u8; N] {
        let mut out = [0u8; N];
        self.finalize_into(&mut out);
        out
    }

    /// Consume the MAC state and return an `out_len`-byte KMAC128 tag.
    #[must_use]
    pub fn finalize_vec(self, out_len: usize) -> Vec<u8> {
        let mut out = alloc::vec![0u8; out_len];
        self.finalize_into(&mut out);
        out
    }

    /// Consume the MAC state and verify `expected` in constant time.
    ///
    /// Returns [`CryptoError::AuthenticationFailed`] on mismatch or if
    /// `expected` is empty.
    pub fn verify(self, expected: &[u8]) -> CryptoResult<()> {
        if expected.is_empty() {
            return Err(CryptoError::AuthenticationFailed);
        }
        let mut tag = self.finalize_vec(expected.len());
        let ok = constant_time_eq(&tag, expected);
        tag.zeroize();
        if ok {
            Ok(())
        } else {
            Err(CryptoError::AuthenticationFailed)
        }
    }
}

impl Update for Kmac128 {
    fn update(&mut self, data: &[u8]) {
        self.shake.update(data);
    }
}

impl ExtendableOutput for Kmac128 {
    type Reader = ShakeReader;

    fn finalize_xof(mut self) -> ShakeReader {
        // SP 800-185 §4.3.1: KMACXOF128 absorbs right_encode(0) = [0x00, 0x01].
        self.shake.update(&right_encode(0));
        self.shake.d.clone().into_reader()
    }
}

impl Drop for Kmac128 {
    fn drop(&mut self) {
        self.zeroize_secrets();
    }
}

impl zeroize::ZeroizeOnDrop for Kmac128 {}

/// KMAC256: cSHAKE256 based KMAC.
pub struct Kmac256 {
    shake: Shake<64>,
}

impl core::fmt::Debug for Kmac256 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Kmac256").finish_non_exhaustive()
    }
}

impl Kmac256 {
    /// The cSHAKE256 rate in bytes (1088 bits).
    const RATE: usize = 136;

    fn zeroize_secrets(&mut self) {
        self.shake.init_block.zeroize();
        self.shake.reset();
        core::hint::black_box(&self.shake);
    }

    /// Create a new KMAC256 instance with the given key and customization
    /// string `custom` (the SP 800-185 parameter `S`; may be empty).
    pub fn new(key: &[u8], custom: &[u8]) -> CryptoResult<Self> {
        let mut shake = new_cshake256(b"KMAC", custom);
        absorb_key(&mut shake, key, Self::RATE);
        Ok(Kmac256 { shake })
    }

    /// Consume the MAC state and compute the tag of all absorbed data, filling
    /// `out` entirely. The output length becomes the KMAC parameter `L`
    /// (in bits: `out.len() * 8`).
    pub fn finalize_into(mut self, out: &mut [u8]) {
        self.shake.update(&right_encode(out.len() * 8));
        self.shake.d.clone().into_reader().squeeze(out);
    }

    /// Consume the MAC state and return an `N`-byte KMAC256 tag.
    #[must_use]
    pub fn finalize_array<const N: usize>(self) -> [u8; N] {
        let mut out = [0u8; N];
        self.finalize_into(&mut out);
        out
    }

    /// Consume the MAC state and return an `out_len`-byte KMAC256 tag.
    #[must_use]
    pub fn finalize_vec(self, out_len: usize) -> Vec<u8> {
        let mut out = alloc::vec![0u8; out_len];
        self.finalize_into(&mut out);
        out
    }

    /// Consume the MAC state and verify `expected` in constant time.
    ///
    /// Returns [`CryptoError::AuthenticationFailed`] on mismatch or if
    /// `expected` is empty.
    pub fn verify(self, expected: &[u8]) -> CryptoResult<()> {
        if expected.is_empty() {
            return Err(CryptoError::AuthenticationFailed);
        }
        let mut tag = self.finalize_vec(expected.len());
        let ok = constant_time_eq(&tag, expected);
        tag.zeroize();
        if ok {
            Ok(())
        } else {
            Err(CryptoError::AuthenticationFailed)
        }
    }
}

impl Update for Kmac256 {
    fn update(&mut self, data: &[u8]) {
        self.shake.update(data);
    }
}

impl ExtendableOutput for Kmac256 {
    type Reader = ShakeReader;

    fn finalize_xof(mut self) -> ShakeReader {
        // SP 800-185 §4.3.2: KMACXOF256 absorbs right_encode(0) = [0x00, 0x01].
        self.shake.update(&right_encode(0));
        self.shake.d.clone().into_reader()
    }
}

impl Drop for Kmac256 {
    fn drop(&mut self) {
        self.zeroize_secrets();
    }
}

impl zeroize::ZeroizeOnDrop for Kmac256 {}

#[cfg(test)]
mod encode_tests {
    use super::*;

    #[test]
    fn left_encode_matches_sp800_185() {
        // From the SP 800-185 sample walkthroughs:
        // left_encode(168) = 01 A8, left_encode(256) = 02 01 00, and the
        // encoding of the empty string is 01 00.
        assert_eq!(left_encode(168), [0x01, 0xa8]);
        assert_eq!(left_encode(256), [0x02, 0x01, 0x00]);
        assert_eq!(left_encode(0), [0x01, 0x00]);
    }

    #[test]
    fn right_encode_matches_sp800_185() {
        assert_eq!(right_encode(0), [0x00, 0x01]);
        assert_eq!(right_encode(256), [0x01, 0x00, 0x02]);
    }

    #[test]
    fn bytepad_matches_sp800_185() {
        // bytepad(encode_string(K), 168) for the 32-byte sample key starts
        // with 01 A8 02 01 00 40 41 ... and totals 168 bytes.
        let key: Vec<u8> = (0x40u8..0x60).collect();
        let padded = bytepad(&encode_string(&key), 168);
        assert_eq!(padded.len(), 168);
        assert_eq!(&padded[..7], &[0x01, 0xa8, 0x02, 0x01, 0x00, 0x40, 0x41]);
    }

    #[test]
    fn kmac_zeroize_clears_sponge_state() {
        let mut mac128 = Kmac128::new(b"secret-key", b"custom").unwrap();
        mac128.update(b"msg");
        mac128.zeroize_secrets();
        assert!(mac128.shake.init_block.is_empty());
        let mut squeezed = [0u8; 32];
        // Compare the cleared sponge itself. `Kmac128::finalize_xof` also
        // absorbs `right_encode(0)`, which is not part of the reset state.
        crate::core::ExtendableOutput::finalize_xof(mac128.shake.clone()).squeeze(&mut squeezed);
        let mut expected = [0u8; 32];
        crate::hash::sha3::new_keccak_kmac128()
            .finalize_xof()
            .squeeze(&mut expected);
        assert_eq!(squeezed, expected);

        let mut mac256 = Kmac256::new(b"secret-key", b"custom").unwrap();
        mac256.update(b"msg");
        mac256.zeroize_secrets();
        assert!(mac256.shake.init_block.is_empty());
        let mut squeezed = [0u8; 64];
        crate::core::ExtendableOutput::finalize_xof(mac256.shake.clone()).squeeze(&mut squeezed);
        let mut expected = [0u8; 64];
        crate::hash::sha3::new_keccak_kmac256()
            .finalize_xof()
            .squeeze(&mut expected);
        assert_eq!(squeezed, expected);
    }
}
