//! CMAC implementation according to NIST SP 800-38B (RFC 4493 for AES).
//!
//! CMAC is a CBC-MAC with security against variable-length messages: the last
//! block is masked with a derived subkey (`K1` for a complete block, `K2` for
//! a padded one) before the final encryption, which prevents length-extension
//! and truncation forgeries.
//!
//! The implementation is generic over any [`BlockCipher`]: use `Cmac<Aes, 16>`
//! style instantiation for 128-bit block ciphers and `Cmac<TripleDes, 8>` for
//! 64-bit block ciphers (the subkey doubling polynomial follows the block
//! size, `0x87` for 128 bits and `0x1b` for 64 bits).
//!
//! Reference: <https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-38B.pdf>

#[cfg(test)]
mod tests;

use crate::{block::BlockCipher, core::Update, error::CryptoResult, mac::Mac};
use zeroize::Zeroize;

/// CMAC structure computing an authentication tag of all data absorbed into it.
pub struct Cmac<T: BlockCipher, const BLOCK_SIZE: usize> {
    cipher: T,
    /// First subkey derived from encrypting the zero block.
    k1: [u8; BLOCK_SIZE],
    /// Second subkey, the doubling of `k1`.
    k2: [u8; BLOCK_SIZE],
    /// Running CBC-MAC value over all complete blocks except the last.
    mac: [u8; BLOCK_SIZE],
    /// Pending block; holds the last complete block or a partial one.
    buf: [u8; BLOCK_SIZE],
    /// Number of valid bytes in `buf`.
    pos: usize,
}

impl<T: BlockCipher, const BLOCK_SIZE: usize> core::fmt::Debug for Cmac<T, BLOCK_SIZE> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Cmac").finish_non_exhaustive()
    }
}

impl<T: BlockCipher, const BLOCK_SIZE: usize> Cmac<T, BLOCK_SIZE> {
    pub(crate) fn zeroize_secrets(&mut self) {
        self.k1.zeroize();
        self.k2.zeroize();
        self.mac.zeroize();
        self.buf.zeroize();
        self.pos.zeroize();
    }

    pub(crate) fn cipher_mut(&mut self) -> &mut T {
        &mut self.cipher
    }

    #[cfg(test)]
    pub(crate) fn is_state_zeroized(&self) -> bool {
        self.k1 == [0u8; BLOCK_SIZE]
            && self.k2 == [0u8; BLOCK_SIZE]
            && self.mac == [0u8; BLOCK_SIZE]
            && self.buf == [0u8; BLOCK_SIZE]
            && self.pos == 0
    }

    #[cfg(test)]
    pub(crate) fn cipher_ref(&self) -> &T {
        &self.cipher
    }

    /// The size, in bytes, of the authentication tag (the cipher block size).
    pub const fn tag_size() -> usize {
        BLOCK_SIZE
    }

    /// Size returns the number of bytes produced by finalization.
    pub const fn size() -> usize {
        BLOCK_SIZE
    }

    /// The cipher block size in bytes.
    pub const fn block_size() -> usize {
        BLOCK_SIZE
    }

    /// Create a new CMAC instance over the given keyed cipher.
    pub fn new(cipher: T) -> CryptoResult<Self> {
        if BLOCK_SIZE != 8 && BLOCK_SIZE != 16 {
            return Err(crate::error::CryptoError::InvalidParameter(
                crate::error::ParameterError::InvalidLength,
            ));
        }
        if cipher.block_size() != BLOCK_SIZE {
            return Err(crate::error::CryptoError::InvalidLength);
        }

        // Subkey generation: L = E(K, 0^n); K1 = doubling(L); K2 = doubling(K1).
        let mut l = [0u8; BLOCK_SIZE];
        cipher.encrypt_block(&mut l)?;
        let k1 = Self::doubling(&l);
        l.zeroize();
        let k2 = Self::doubling(&k1);

        Ok(Cmac {
            cipher,
            k1,
            k2,
            mac: [0u8; BLOCK_SIZE],
            buf: [0u8; BLOCK_SIZE],
            pos: 0,
        })
    }

    /// Doubling in GF(2^n) with the reduction polynomial matching the block
    /// size: x^128 + x^7 + x^2 + x + 1 for 128-bit blocks (0x87) and
    /// x^64 + x^4 + x^3 + x^2 + 1 for 64-bit blocks (0x1b).
    fn doubling(v: &[u8; BLOCK_SIZE]) -> [u8; BLOCK_SIZE] {
        let reduction: u8 = if BLOCK_SIZE == 16 { 0x87 } else { 0x1b };

        let mut out = [0u8; BLOCK_SIZE];
        let mut carry = 0u8;
        for i in (0..BLOCK_SIZE).rev() {
            let bit = v[i] >> 7;
            out[i] = (v[i] << 1) | carry;
            carry = bit;
        }
        out[BLOCK_SIZE - 1] ^= 0u8.wrapping_sub(carry) & reduction;
        out
    }

    fn xor(dst: &mut [u8; BLOCK_SIZE], src: &[u8; BLOCK_SIZE]) {
        for (d, s) in dst.iter_mut().zip(src.iter()) {
            *d ^= s;
        }
    }

    fn absorb_slice(
        cipher: &T,
        mac: &mut [u8; BLOCK_SIZE],
        buf: &mut [u8; BLOCK_SIZE],
        pos: &mut usize,
        mut p: &[u8],
    ) {
        if p.is_empty() {
            return;
        }

        // Flush the pending block; it is complete only if more data follows.
        if *pos == BLOCK_SIZE {
            Self::xor(mac, buf);
            cipher
                .encrypt_block(mac)
                .expect("block size validated at construction");
            *pos = 0;
        }
        let n = core::cmp::min(p.len(), BLOCK_SIZE - *pos);
        buf[*pos..*pos + n].copy_from_slice(&p[..n]);
        *pos += n;
        p = &p[n..];

        while !p.is_empty() {
            // `buf` is a full block and more data follows: it is no longer the
            // last block, so absorb it.
            Self::xor(mac, buf);
            cipher
                .encrypt_block(mac)
                .expect("block size validated at construction");

            let n = core::cmp::min(p.len(), BLOCK_SIZE);
            buf[..n].copy_from_slice(&p[..n]);
            *pos = n;
            p = &p[n..];
        }
    }

    fn finalize_block(
        cipher: &T,
        k1: &[u8; BLOCK_SIZE],
        k2: &[u8; BLOCK_SIZE],
        mac: &mut [u8; BLOCK_SIZE],
        buf: &[u8; BLOCK_SIZE],
        pos: usize,
    ) {
        // Last-block mask: complete block uses K1, a padded one uses K2.
        let mut last = *buf;
        if pos == BLOCK_SIZE {
            Self::xor(&mut last, k1);
        } else {
            // The buffer tail is stale from a previous fill; the ISO padding
            // replaces it entirely with 0x80 0x00... .
            last[pos..].fill(0);
            last[pos] ^= 0x80;
            Self::xor(&mut last, k2);
        }
        Self::xor(mac, &last);
        last.zeroize();
        cipher
            .encrypt_block(mac)
            .expect("block size validated at construction");
    }

    /// Compute CMAC over the concatenation of `parts` without mutating
    /// streaming state.
    pub(crate) fn compute_parts(&self, parts: &[&[u8]]) -> [u8; BLOCK_SIZE] {
        let mut mac = [0u8; BLOCK_SIZE];
        let mut buf = [0u8; BLOCK_SIZE];
        let mut pos = 0usize;

        for &part in parts {
            Self::absorb_slice(&self.cipher, &mut mac, &mut buf, &mut pos, part);
        }
        Self::finalize_block(&self.cipher, &self.k1, &self.k2, &mut mac, &buf, pos);
        buf.zeroize();
        let out = mac;
        mac.zeroize();
        out
    }

    /// Finalize the current message, return its authentication tag, and reset
    /// the streaming state so the same keyed CMAC instance can be reused.
    #[must_use]
    pub fn finalize_reset(&mut self) -> [u8; BLOCK_SIZE] {
        Self::finalize_block(
            &self.cipher,
            &self.k1,
            &self.k2,
            &mut self.mac,
            &self.buf,
            self.pos,
        );
        let tag = self.mac;
        self.reset();
        tag
    }

    /// Reset re-initializes the MAC with the same key for a new message.
    pub fn reset(&mut self) {
        self.mac.zeroize();
        self.buf.zeroize();
        self.pos = 0;
    }
}

impl<T: BlockCipher, const BLOCK_SIZE: usize> Update for Cmac<T, BLOCK_SIZE> {
    fn update(&mut self, data: &[u8]) {
        Self::absorb_slice(
            &self.cipher,
            &mut self.mac,
            &mut self.buf,
            &mut self.pos,
            data,
        );
    }
}

impl<T: BlockCipher, const BLOCK_SIZE: usize> Mac<BLOCK_SIZE> for Cmac<T, BLOCK_SIZE> {
    fn finalize(mut self) -> [u8; BLOCK_SIZE] {
        Self::finalize_block(
            &self.cipher,
            &self.k1,
            &self.k2,
            &mut self.mac,
            &self.buf,
            self.pos,
        );
        self.mac
    }
}

impl<T: BlockCipher, const BLOCK_SIZE: usize> Drop for Cmac<T, BLOCK_SIZE> {
    fn drop(&mut self) {
        self.zeroize_secrets();
    }
}

impl<T: BlockCipher, const BLOCK_SIZE: usize> zeroize::ZeroizeOnDrop for Cmac<T, BLOCK_SIZE> {}

/// Compute the CMAC of `msg` under the keyed `cipher`.
pub fn sum<T: BlockCipher, const BLOCK_SIZE: usize>(
    cipher: T,
    msg: &[u8],
) -> CryptoResult<[u8; BLOCK_SIZE]> {
    let mut mac = Cmac::<T, BLOCK_SIZE>::new(cipher)?;
    mac.update(msg);
    Ok(mac.finalize())
}

#[cfg(test)]
mod zeroize_tests {
    use super::*;
    use crate::block::aes::Aes;

    #[test]
    fn cmac_zeroize_clears_subkeys_and_buffers() {
        let aes = Aes::new(&[0x55u8; 16]).unwrap();
        let mut mac = Cmac::<Aes, 16>::new(aes).unwrap();
        mac.update(b"0123456789abcdefpartial");
        assert_ne!(mac.k1, [0u8; 16]);
        assert_ne!(mac.k2, [0u8; 16]);
        assert_ne!(mac.mac, [0u8; 16]);
        assert_ne!(mac.buf, [0u8; 16]);
        assert_eq!(mac.pos, 7);

        mac.zeroize_secrets();
        assert!(mac.is_state_zeroized());

        let aes2 = Aes::new(&[0x55u8; 16]).unwrap();
        let mut fin = Cmac::<Aes, 16>::new(aes2).unwrap();
        fin.update(b"0123456789abcdefpartial");
        assert_ne!(fin.finalize_reset(), [0u8; 16]);
        assert_eq!(fin.mac, [0u8; 16]);
        assert_eq!(fin.buf, [0u8; 16]);
        assert_eq!(fin.pos, 0);
        assert_ne!(fin.k1, [0u8; 16]);
        assert_ne!(fin.k2, [0u8; 16]);

        fin.zeroize_secrets();
        assert!(fin.is_state_zeroized());
    }
}

#[cfg(test)]
mod compute_parts_tests {
    use super::*;
    use crate::block::aes::Aes;

    #[test]
    fn compute_parts_matches_streaming_aes128() {
        let key = [
            0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf,
            0x4f, 0x3c,
        ];
        let mut streaming = Cmac::<Aes, 16>::new(Aes::new(&key).unwrap()).unwrap();
        let stateless = Cmac::<Aes, 16>::new(Aes::new(&key).unwrap()).unwrap();

        // RFC 4493 AES-128 CMAC known-answer vectors across multi-part splits.
        const M16: [u8; 16] = [
            0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96, 0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93,
            0x17, 0x2a,
        ];
        const M40: [u8; 40] = [
            0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96, 0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93,
            0x17, 0x2a, 0xae, 0x2d, 0x8a, 0x57, 0x1e, 0x03, 0xac, 0x9c, 0x9e, 0xb7, 0x6f, 0xac,
            0x45, 0xaf, 0x8e, 0x51, 0x30, 0xc8, 0x1c, 0x46, 0xa3, 0x5c, 0xe4, 0x11,
        ];
        const RFC4493_EMPTY_TAG: [u8; 16] = [
            0xbb, 0x1d, 0x69, 0x29, 0xe9, 0x59, 0x37, 0x28, 0x7f, 0xa3, 0x7d, 0x12, 0x9b, 0x75,
            0x67, 0x46,
        ];
        const RFC4493_M16_TAG: [u8; 16] = [
            0x07, 0x0a, 0x16, 0xb4, 0x6b, 0x4d, 0x41, 0x44, 0xf7, 0x9b, 0xdd, 0x9d, 0xd0, 0x4a,
            0x28, 0x7c,
        ];
        const RFC4493_M40_TAG: [u8; 16] = [
            0xdf, 0xa6, 0x67, 0x47, 0xde, 0x9a, 0xe6, 0x30, 0x30, 0xca, 0x32, 0x61, 0x14, 0x97,
            0xc8, 0x27,
        ];

        assert_eq!(stateless.compute_parts(&[]), RFC4493_EMPTY_TAG);
        assert_eq!(stateless.compute_parts(&[b"", b""]), RFC4493_EMPTY_TAG);
        assert_eq!(
            stateless.compute_parts(&[&M16[..5], b"", &M16[5..16], b""]),
            RFC4493_M16_TAG
        );
        assert_eq!(
            stateless.compute_parts(&[&M40[..16], b"", &M40[16..23], &M40[23..40]]),
            RFC4493_M40_TAG
        );

        let data: [u8; 48] = core::array::from_fn(|i| (i as u8).wrapping_mul(17).wrapping_add(3));

        // Compare multi-part splits against a single contiguous write to test
        // chunking invariance across empty slices, exact blocks, and block boundaries.
        let part_cases: &[&[&[u8]]] = &[
            &[],
            &[b""],
            &[b"", b"", b""],
            &[&data[..1]],
            &[b"", &data[..1], b""],
            &[&data[..15]],
            &[&data[..16]],
            &[&data[..16], b""],
            &[b"", &data[..16]],
            &[&data[..16], &data[16..17]],
            &[&data[..10], &data[10..20], &data[20..32]],
            &[&data[..7], &data[7..16], &data[16..23], &data[23..40]],
            &[
                &data[..1],
                &data[1..2],
                &data[2..16],
                &data[16..31],
                &data[31..32],
                &data[32..48],
            ],
            &[&data[..32], b"", &data[32..35]],
        ];

        for parts in part_cases {
            let mut concat = [0u8; 48];
            let mut total = 0;
            for part in *parts {
                concat[total..total + part.len()].copy_from_slice(part);
                total += part.len();
            }
            streaming.reset();
            streaming.update(&concat[..total]);
            let expected = streaming.finalize_reset();
            assert_eq!(stateless.compute_parts(parts), expected);
        }

        // Single-byte slices across 0..=35 bytes.
        for len in 0..=35 {
            streaming.reset();
            streaming.update(&data[..len]);
            let expected = streaming.finalize_reset();

            let mut byte_slices = [&[][..]; 35];
            for i in 0..len {
                byte_slices[i] = &data[i..i + 1];
            }
            assert_eq!(stateless.compute_parts(&byte_slices[..len]), expected);
        }

        // compute_parts must ignore and not disturb an in-progress or reset
        // streaming MAC.
        let expected_33 = stateless.compute_parts(&[&data[..33]]);
        streaming.reset();
        streaming.update(&data[..11]);
        let during_stream = streaming.compute_parts(&[&data[..16], &data[16..33]]);
        assert_eq!(during_stream, expected_33);

        streaming.update(&data[11..29]);
        let stream_after = streaming.finalize_reset();
        assert_eq!(stream_after, stateless.compute_parts(&[&data[..29]]));

        let after_finalize = streaming.compute_parts(&[&data[..16], &data[16..33]]);
        assert_eq!(after_finalize, expected_33);
    }

    #[cfg(feature = "legacy")]
    #[test]
    fn compute_parts_matches_streaming_triple_des() {
        use crate::block::des::TripleDes;

        let key = [
            0x89, 0xbc, 0xd9, 0x52, 0xa8, 0xc8, 0xab, 0x37, 0x1a, 0xf4, 0x8a, 0xc7, 0xd0, 0x70,
            0x85, 0xd5, 0xef, 0xf7, 0x02, 0xe6, 0xd6, 0x2c, 0xdc, 0x23,
        ];
        // OpenSSL evpmac_cmac_des.txt known-answer vector split across 8-byte boundaries.
        const KAT_MSG: [u8; 32] = [
            0xfa, 0x62, 0x0c, 0x1b, 0xbe, 0x97, 0x31, 0x9e, 0x9a, 0x0c, 0xf0, 0x49, 0x21, 0x21,
            0xf7, 0xa2, 0x0e, 0xb0, 0x8a, 0x6a, 0x70, 0x9d, 0xcb, 0xd0, 0x0a, 0xaf, 0x38, 0xe4,
            0xf9, 0x9e, 0x75, 0x4e,
        ];
        const KAT_TAG: [u8; 8] = [0x8f, 0x49, 0xa1, 0xb7, 0xd6, 0xaa, 0x22, 0x58];

        let mut streaming = Cmac::<TripleDes, 8>::new(TripleDes::new(&key).unwrap()).unwrap();
        let stateless = Cmac::<TripleDes, 8>::new(TripleDes::new(&key).unwrap()).unwrap();

        assert_eq!(
            stateless.compute_parts(&[&KAT_MSG[..5], b"", &KAT_MSG[5..16], &KAT_MSG[16..32]]),
            KAT_TAG
        );

        let data: [u8; 32] = core::array::from_fn(|i| (i as u8).wrapping_mul(31).wrapping_add(5));
        let part_cases: &[&[&[u8]]] = &[
            &[],
            &[b""],
            &[&data[..1]],
            &[&data[..8]],
            &[&data[..8], b""],
            &[&data[..8], &data[8..9]],
            &[&data[..5], &data[5..11], &data[11..16]],
            &[&data[..3], &data[3..17], &data[17..32]],
        ];

        for parts in part_cases {
            let mut concat = [0u8; 32];
            let mut total = 0;
            for part in *parts {
                concat[total..total + part.len()].copy_from_slice(part);
                total += part.len();
            }
            streaming.reset();
            streaming.update(&concat[..total]);
            assert_eq!(stateless.compute_parts(parts), streaming.finalize_reset());
        }
    }
}
