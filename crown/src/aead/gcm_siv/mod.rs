//! AES-GCM-SIV (RFC 8452) — nonce misuse-resistant AEAD.
//!
//! Construction summary (AES-128 variant):
//! 1. Derive a per-nonce message-authentication key and message-encryption
//!    key by encrypting `le32(counter) || nonce` with AES and keeping the
//!    first 8 bytes of each block.
//! 2. Compute `POLYVAL(auth_key, pad(AAD) || pad(PT) || len_block)`.
//! 3. XOR the nonce into the first 12 bytes of the POLYVAL output, clear
//!    the top bit of the last byte, and AES-encrypt to get the tag.
//! 4. Encrypt the plaintext with AES-CTR whose initial counter block is
//!    the tag with the top bit of the last byte *set*.

use crate::aead::{Aead, AeadUser};
use crate::block::aes::Aes;
use crate::block::BlockCipher;
use crate::error::{CryptoError, CryptoResult};
use crate::utils::subtle::constant_time_eq;

use zeroize::{Zeroize, Zeroizing};
/// AES-GCM-SIV tag length.
pub const TAG_SIZE: usize = 16;
/// AES-GCM-SIV nonce length.
pub const NONCE_SIZE: usize = 12;

/// Maximum AAD length in bytes permitted by RFC 8452 (§6): 2^36 bytes.
const MAX_AAD_LEN: u64 = 1u64 << 36;
/// Maximum plaintext / ciphertext length in bytes permitted by RFC 8452 (§6): 2^36 bytes (2^32 blocks).
const MAX_PLAINTEXT_LEN: u64 = 1u64 << 36;

/// Constant-time 64×64 -> low 64-bit carryless (GF(2)[x]) multiplication.
///
/// Uses BearSSL's 4-bit-spaced bit-interleaving trick: bits are spaced 4
/// positions apart so integer multiplications cannot carry across residue
/// classes within the low 64 bits. Zero lookup tables, zero secret branches.
#[inline]
fn bmul64(x: u64, y: u64) -> u64 {
    const M0: u64 = 0x1111_1111_1111_1111;
    const M1: u64 = 0x2222_2222_2222_2222;
    const M2: u64 = 0x4444_4444_4444_4444;
    const M3: u64 = 0x8888_8888_8888_8888;

    let x0 = x & M0;
    let x1 = x & M1;
    let x2 = x & M2;
    let x3 = x & M3;

    let y0 = y & M0;
    let y1 = y & M1;
    let y2 = y & M2;
    let y3 = y & M3;

    let z0 =
        (x0.wrapping_mul(y0) ^ x1.wrapping_mul(y3) ^ x2.wrapping_mul(y2) ^ x3.wrapping_mul(y1))
            & M0;
    let z1 =
        (x0.wrapping_mul(y1) ^ x1.wrapping_mul(y0) ^ x2.wrapping_mul(y3) ^ x3.wrapping_mul(y2))
            & M1;
    let z2 =
        (x0.wrapping_mul(y2) ^ x1.wrapping_mul(y1) ^ x2.wrapping_mul(y0) ^ x3.wrapping_mul(y3))
            & M2;
    let z3 =
        (x0.wrapping_mul(y3) ^ x1.wrapping_mul(y2) ^ x2.wrapping_mul(y1) ^ x3.wrapping_mul(y0))
            & M3;

    z0 | z1 | z2 | z3
}

/// Constant-time POLYVAL multiplier over GF(2^128) modulo
/// `f(x) = x^128 + x^127 + x^126 + x^121 + 1` (RFC 8452 §3).
///
/// Precomputes Karatsuba and bit-reversed halves of the 128-bit hash key `H`
/// and computes `dot(A, H) = A * H * x^-128 mod f(x)` directly via Montgomery
/// reduction with zero lookup tables and zero secret-dependent branches.
struct Polyval {
    h0: u64,
    h1: u64,
    h2: u64,
    h0r: u64,
    h1r: u64,
    h2r: u64,
}

impl Polyval {
    fn new(h: u128) -> Self {
        let h0 = h as u64;
        let h1 = (h >> 64) as u64;
        let h2 = h0 ^ h1;
        let h0r = h0.reverse_bits();
        let h1r = h1.reverse_bits();
        let h2r = h0r ^ h1r;
        Self {
            h0,
            h1,
            h2,
            h0r,
            h1r,
            h2r,
        }
    }

    /// Constant-time `dot(a, H) = a * H * x^-128 mod (x^128 + x^127 + x^126 + x^121 + 1)`.
    #[inline]
    fn dot(&self, a: u128) -> u128 {
        let a0 = a as u64;
        let a1 = (a >> 64) as u64;
        let a2 = a0 ^ a1;

        let a0r = a0.reverse_bits();
        let a1r = a1.reverse_bits();
        let a2r = a0r ^ a1r;

        // Low 64 bits of A0*H0, A1*H1, (A0^A1)*(H0^H1).
        let zw0 = bmul64(a0, self.h0);
        let zw1 = bmul64(a1, self.h1);
        let zw2 = bmul64(a2, self.h2);

        // Bit-reversed high 63 bits of A0*H0, A1*H1, (A0^A1)*(H0^H1).
        let zr0 = bmul64(a0r, self.h0r);
        let zr1 = bmul64(a1r, self.h1r);
        let zr2 = bmul64(a2r, self.h2r);

        // Full 255-bit carryless product: z0 + x^64·z1 + x^128·z2 + x^192·z3.
        let z0 = zw0;
        let mut z1 = (zr0.reverse_bits() >> 1) ^ zw2 ^ zw0 ^ zw1;
        let mut z2 = zw1 ^ ((zr2 ^ zr0 ^ zr1).reverse_bits() >> 1);
        let mut z3 = zr1.reverse_bits() >> 1;

        // Montgomery reduction by x^128 modulo f(x) = x^128 + x^127 + x^126 + x^121 + 1:
        // Since 1 ≡ x^128 + x^127 + x^126 + x^121 (mod f), adding z0 * f(x) cancels z0
        // and folds into (z1, z2); adding x^64 * z1 * f(x) cancels z1 and folds into (z2, z3).
        z1 ^= (z0 << 63) ^ (z0 << 62) ^ (z0 << 57);
        z2 ^= z0 ^ (z0 >> 1) ^ (z0 >> 2) ^ (z0 >> 7);

        z2 ^= (z1 << 63) ^ (z1 << 62) ^ (z1 << 57);
        z3 ^= z1 ^ (z1 >> 1) ^ (z1 >> 2) ^ (z1 >> 7);

        // Dividing x^128 * (z2 + x^64 * z3) by x^128 yields dot(a, H).
        ((z3 as u128) << 64) | (z2 as u128)
    }
}

impl Drop for Polyval {
    fn drop(&mut self) {
        self.h0.zeroize();
        self.h1.zeroize();
        self.h2.zeroize();
        self.h0r.zeroize();
        self.h1r.zeroize();
        self.h2r.zeroize();
    }
}

/// Absorb a slice into a running POLYVAL state, zero-padding any trailing
/// partial 16-byte block in place on the stack.
fn polyval_update_padded(pv: &Polyval, s: &mut u128, data: &[u8]) {
    let (chunks, rem) = data.as_chunks::<16>();
    for chunk in chunks {
        let x = u128::from_le_bytes(*chunk);
        // S = dot(S ⊕ X, H) = (S ⊕ X) * H * x^-128
        *s = pv.dot(*s ^ x);
    }
    if !rem.is_empty() {
        let mut block = [0u8; 16];
        block[..rem.len()].copy_from_slice(rem);
        let x = u128::from_le_bytes(block);
        block.zeroize();
        *s = pv.dot(*s ^ x);
    }
}

/// Enforce RFC 8452 §6 input length bounds (AAD <= 2^36 bytes, plaintext <= 2^36 bytes).
#[inline]
fn check_rfc8452_lengths(aad_len: u64, pt_len: u64) -> CryptoResult<()> {
    if aad_len > MAX_AAD_LEN || pt_len > MAX_PLAINTEXT_LEN {
        return Err(CryptoError::MessageTooLarge);
    }
    Ok(())
}

/// AES-GCM-SIV (RFC 8452) with AES-128/192/256 key-generating keys.
///
/// RFC 8452 fixes the master key at 16 bytes; the 192/256-bit variants
/// follow OpenSSL's extension (`cipher_aes_gcm_siv_hw.c`): the
/// message-authentication key stays 16 bytes while the message-encryption
/// key length tracks the master key length.
pub struct AesGcmSiv {
    key: Aes,
    key_len: usize,
}

impl core::fmt::Debug for AesGcmSiv {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AesGcmSiv").finish_non_exhaustive()
    }
}

impl AesGcmSiv {
    fn zeroize_secrets(&mut self) {
        self.key.zeroize_secrets();
        self.key_len.zeroize();
    }

    /// Create an AES-GCM-SIV instance from a 16/24/32-byte key-generating key.
    pub fn new(key: &[u8]) -> CryptoResult<Self> {
        match key.len() {
            16 | 24 | 32 => Ok(Self {
                key: Aes::new(key)?,
                key_len: key.len(),
            }),
            _ => Err(CryptoError::InvalidKeySize {
                expected: "16, 24 or 32",
                actual: key.len(),
            }),
        }
    }

    /// Derive the per-nonce message-authentication and message-encryption keys.
    fn derive_keys(&self, nonce: &[u8]) -> CryptoResult<(u128, Aes)> {
        // The message-authentication key is always 16 bytes (counters 0-1);
        // the message-encryption key is key_len bytes (counters 2..).
        let mut mak = Zeroizing::new([0u8; 16]);
        let mut mek = Zeroizing::new([0u8; 32]);
        let mut counter = 0u32;
        for out in [&mut mak[..], &mut mek[..self.key_len]] {
            for chunk in out.chunks_mut(8) {
                let mut block = [0u8; 16];
                block[..4].copy_from_slice(&counter.to_le_bytes());
                block[4..].copy_from_slice(nonce);
                counter += 1;
                self.key.encrypt_block(&mut block)?;
                chunk.copy_from_slice(&block[..8]);
                block.zeroize();
            }
        }
        let h = u128::from_le_bytes(*mak);
        let mek_aes = Aes::new(&mek[..self.key_len])?;
        Ok((h, mek_aes))
    }

    /// Compute the raw S_s value and the final tag.
    fn compute_tag(
        &self,
        h: u128,
        mek: &Aes,
        nonce: &[u8],
        aad: &[u8],
        pt: &[u8],
    ) -> CryptoResult<[u8; 16]> {
        // length_block = le64(aad_bits) || le64(pt_bits)
        let mut len_block = [0u8; 16];
        len_block[..8].copy_from_slice(&((aad.len() as u64) * 8).to_le_bytes());
        len_block[8..].copy_from_slice(&((pt.len() as u64) * 8).to_le_bytes());

        // Stream padded aad || padded pt || length_block with zero allocation.
        let pv = Polyval::new(h);
        let mut s: u128 = 0;
        polyval_update_padded(&pv, &mut s, aad);
        polyval_update_padded(&pv, &mut s, pt);
        polyval_update_padded(&pv, &mut s, &len_block);
        let mut sb = s.to_le_bytes();
        s.zeroize();
        for i in 0..12 {
            sb[i] ^= nonce[i];
        }
        sb[15] &= 0x7f;
        let mut tag = sb;
        sb.zeroize();
        mek.encrypt_block(&mut tag)?;
        Ok(tag)
    }

    /// AES-CTR with a little-endian 32-bit counter in the first 4 bytes (RFC 8452 §4).
    fn ctr_xor(mek: &Aes, icb: &[u8; 16], data: &mut [u8]) -> CryptoResult<()> {
        if (data.len() as u64) > MAX_PLAINTEXT_LEN {
            return Err(CryptoError::MessageTooLarge);
        }
        let mut block = Zeroizing::new(*icb);
        for (blocks_done, chunk) in data.chunks_mut(16).enumerate() {
            if (blocks_done as u64) >= (1u64 << 32) {
                return Err(CryptoError::CounterOverflow);
            }
            let mut ks = *block;
            mek.encrypt_block(&mut ks)?;
            for (i, b) in chunk.iter_mut().enumerate() {
                *b ^= ks[i];
            }
            ks.zeroize();
            // RFC 8452 §4: increment the first 32 bits as a little-endian integer mod 2^32.
            let ctr = u32::from_le_bytes([block[0], block[1], block[2], block[3]]).wrapping_add(1);
            block[..4].copy_from_slice(&ctr.to_le_bytes());
        }
        Ok(())
    }
}

impl Drop for AesGcmSiv {
    fn drop(&mut self) {
        self.zeroize_secrets();
    }
}

impl zeroize::ZeroizeOnDrop for AesGcmSiv {}

impl AeadUser for AesGcmSiv {
    fn nonce_size(&self) -> usize {
        NONCE_SIZE
    }
    fn tag_size(&self) -> usize {
        TAG_SIZE
    }
}

impl Aead<16> for AesGcmSiv {
    fn seal_in_place_separate_tag(
        &self,
        inout: &mut [u8],
        nonce: &[u8],
        additional_data: &[u8],
    ) -> CryptoResult<[u8; 16]> {
        if nonce.len() != NONCE_SIZE {
            return Err(CryptoError::InvalidNonceSize {
                expected: "12",
                actual: nonce.len(),
            });
        }
        check_rfc8452_lengths(additional_data.len() as u64, inout.len() as u64)?;
        let (mut h, mek) = self.derive_keys(nonce)?;
        let tag = self.compute_tag(h, &mek, nonce, additional_data, inout)?;
        h.zeroize();
        let mut icb = Zeroizing::new(tag);
        icb[15] |= 0x80;
        Self::ctr_xor(&mek, &icb, inout)?;
        Ok(tag)
    }

    fn open_in_place_separate_tag(
        &self,
        inout: &mut [u8],
        tag: &[u8],
        nonce: &[u8],
        additional_data: &[u8],
    ) -> CryptoResult<()> {
        if nonce.len() != NONCE_SIZE {
            return Err(CryptoError::InvalidNonceSize {
                expected: "12",
                actual: nonce.len(),
            });
        }
        if tag.len() != TAG_SIZE {
            return Err(CryptoError::InvalidTagSize {
                expected: "16",
                actual: tag.len(),
            });
        }
        check_rfc8452_lengths(additional_data.len() as u64, inout.len() as u64)?;
        let (mut h, mek) = self.derive_keys(nonce)?;
        let mut icb = Zeroizing::new([0u8; 16]);
        icb.copy_from_slice(tag);
        icb[15] |= 0x80;
        Self::ctr_xor(&mek, &icb, inout)?;

        let expected = Zeroizing::new(self.compute_tag(h, &mek, nonce, additional_data, inout)?);
        h.zeroize();
        if !constant_time_eq(&*expected, tag) {
            inout.zeroize();
            return Err(CryptoError::AuthenticationFailed);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Bit-at-a-time reference GF(2^128) multiply modulo x^128 + x^127 + x^126 + x^121 + 1.
    fn gf_mul_ref(mut a: u128, b: u128) -> u128 {
        const RED: u128 = (1u128 << 127) | (1u128 << 126) | (1u128 << 121) | 1;
        let mut res: u128 = 0;
        for i in 0..128 {
            if (b >> i) & 1 == 1 {
                res ^= a;
            }
            let top = a >> 127;
            a <<= 1;
            if top == 1 {
                a ^= RED;
            }
        }
        res
    }

    /// Reference RFC 8452 dot(a, b) = a * b * x^-128 mod f(x).
    fn polyval_dot_ref(a: u128, b: u128) -> u128 {
        const X_INV: u128 = u128::from_le_bytes([
            0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x04, 0x92,
        ]);
        gf_mul_ref(gf_mul_ref(a, b), X_INV)
    }

    /// The constant-time Karatsuba POLYVAL multiply must agree with the
    /// reference bit-at-a-time multiply on arbitrary and degenerate operands.
    #[test]
    fn polyval_mul_matches_reference() {
        let mut seed = 0x243f_6a88_85a3_08d3u128;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        for _ in 0..200 {
            let a = next();
            let b = next();
            let pv = Polyval::new(b);
            assert_eq!(pv.dot(a), polyval_dot_ref(a, b), "a={a:#x} b={b:#x}");
        }
        // Degenerate operands.
        for &(a, b) in &[
            (0, 0),
            (u128::MAX, u128::MAX),
            (1, u128::MAX),
            (u128::MAX, 1),
            (1u128 << 127, 1u128 << 127),
            (1u128 << 64, 1u128 << 64),
        ] {
            let pv = Polyval::new(b);
            assert_eq!(pv.dot(a), polyval_dot_ref(a, b));
        }
    }

    #[test]
    fn rfc8452_length_limits_enforced() {
        assert_eq!(check_rfc8452_lengths(0, 0), Ok(()));
        assert_eq!(
            check_rfc8452_lengths(MAX_AAD_LEN, MAX_PLAINTEXT_LEN),
            Ok(())
        );
        assert_eq!(
            check_rfc8452_lengths(MAX_AAD_LEN + 1, 0),
            Err(CryptoError::MessageTooLarge)
        );
        assert_eq!(
            check_rfc8452_lengths(0, MAX_PLAINTEXT_LEN + 1),
            Err(CryptoError::MessageTooLarge)
        );
        assert_eq!(
            check_rfc8452_lengths(u64::MAX, u64::MAX),
            Err(CryptoError::MessageTooLarge)
        );
    }

    #[test]
    fn cross_check_against_rustcrypto_aes_gcm_siv() {
        use aes_gcm_siv::aead::{AeadInPlace, KeyInit};

        let nonce = [
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c,
        ];
        let aad_buf: [u8; 49] = core::array::from_fn(|i| (i as u8).wrapping_mul(17));
        let pt_buf: [u8; 65] = core::array::from_fn(|i| (i as u8).wrapping_mul(31).wrapping_add(3));

        // AES-GCM-SIV
        let key128 = [0x5au8; 16];
        let ours128 = AesGcmSiv::new(&key128).unwrap();
        let ref128 = aes_gcm_siv::Aes128GcmSiv::new_from_slice(&key128).unwrap();

        // AES-256-GCM-SIV
        let key256 = [0xa5u8; 32];
        let ours256 = AesGcmSiv::new(&key256).unwrap();
        let ref256 = aes_gcm_siv::Aes256GcmSiv::new_from_slice(&key256).unwrap();

        for aad_len in [0usize, 1, 15, 16, 17, 32, 49] {
            for pt_len in [0usize, 1, 15, 16, 17, 31, 32, 65] {
                let aad = &aad_buf[..aad_len];

                let mut our_buf = pt_buf;
                let our_tag = ours128
                    .seal_in_place_separate_tag(&mut our_buf[..pt_len], &nonce, aad)
                    .unwrap();
                let mut ref_buf = pt_buf[..pt_len].to_vec();
                let ref_tag = ref128
                    .encrypt_in_place_detached((&nonce).into(), aad, &mut ref_buf)
                    .unwrap();
                assert_eq!(
                    &our_buf[..pt_len],
                    ref_buf.as_slice(),
                    "128 ct {aad_len}/{pt_len}"
                );
                assert_eq!(&our_tag[..], &ref_tag[..], "128 tag {aad_len}/{pt_len}");

                let mut our_buf256 = pt_buf;
                let our_tag256 = ours256
                    .seal_in_place_separate_tag(&mut our_buf256[..pt_len], &nonce, aad)
                    .unwrap();
                let mut ref_buf256 = pt_buf[..pt_len].to_vec();
                let ref_tag256 = ref256
                    .encrypt_in_place_detached((&nonce).into(), aad, &mut ref_buf256)
                    .unwrap();
                assert_eq!(
                    &our_buf256[..pt_len],
                    ref_buf256.as_slice(),
                    "256 ct {aad_len}/{pt_len}"
                );
                assert_eq!(
                    &our_tag256[..],
                    &ref_tag256[..],
                    "256 tag {aad_len}/{pt_len}"
                );
            }
        }
    }

    fn hex(s: &str) -> crate::utils::StackBuf<64> {
        let mut out = crate::utils::StackBuf::<64>::zeroed(s.len() / 2);
        for (i, dst) in out.iter_mut().enumerate() {
            *dst = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap();
        }
        out
    }

    /// RFC 8452 Appendix C.1 — empty plaintext and AAD.
    #[test]
    fn rfc8452_c1_empty() {
        let key = hex("01000000000000000000000000000000");
        let nonce = hex("030000000000000000000000");
        let c = AesGcmSiv::new(&key).unwrap();
        let mut pt = [];
        let tag = c.seal_in_place_separate_tag(&mut pt, &nonce, &[]).unwrap();
        let expected_tag = hex("dc20e2d83f25705bb49e439eca56de25");
        assert_eq!(&tag[..], &expected_tag[..]);
        // Result is just the tag for an empty message.
        c.open_in_place_separate_tag(&mut pt, &tag, &nonce, &[])
            .unwrap();
    }

    /// RFC 8452 Appendix C.1 — 8-byte plaintext, empty AAD.
    #[test]
    fn rfc8452_c1_8_bytes() {
        let key = hex("01000000000000000000000000000000");
        let nonce = hex("030000000000000000000000");
        let c = AesGcmSiv::new(&key).unwrap();
        let mut pt = hex("0100000000000000");
        let tag = c.seal_in_place_separate_tag(&mut pt, &nonce, &[]).unwrap();
        let expected = hex("b5d839330ac7b786");
        let expected_tag = hex("578782fff6013b815b287c22493a364c");
        assert_eq!(&pt[..], &expected[..]);
        assert_eq!(&tag[..], &expected_tag[..]);
        c.open_in_place_separate_tag(&mut pt, &tag, &nonce, &[])
            .unwrap();
        assert_eq!(&pt[..], &hex("0100000000000000")[..]);
    }

    /// RFC 8452 Appendix C.1 — 8-byte plaintext, 1-byte AAD.
    #[test]
    fn rfc8452_c1_aad() {
        let key = hex("01000000000000000000000000000000");
        let nonce = hex("030000000000000000000000");
        let aad = hex("01");
        let c = AesGcmSiv::new(&key).unwrap();
        let mut pt = hex("0200000000000000");
        let tag = c.seal_in_place_separate_tag(&mut pt, &nonce, &aad).unwrap();
        let expected = hex("1e6daba35669f427");
        let expected_tag = hex("3b0a1a2560969cdf790d99759abd1508");
        assert_eq!(&pt[..], &expected[..]);
        assert_eq!(&tag[..], &expected_tag[..]);
        c.open_in_place_separate_tag(&mut pt, &tag, &nonce, &aad)
            .unwrap();
        assert_eq!(&pt[..], &hex("0200000000000000")[..]);
    }

    #[test]
    fn tampered_tag_rejected() {
        let key = hex("01000000000000000000000000000000");
        let nonce = hex("030000000000000000000000");
        let aad = b"gcm-siv-aad";
        let c = AesGcmSiv::new(&key).unwrap();
        let pt = hex("0102030405060708");
        let mut ct = pt.clone();
        let tag = c.seal_in_place_separate_tag(&mut ct, &nonce, aad).unwrap();
        assert_ne!(&ct[..], &pt[..]);
        assert!(ct.iter().any(|&b| b != 0));

        // Tampered tag fails authentication and zero-wipes inout.
        let mut bad_tag = tag;
        bad_tag[0] ^= 1;
        let mut buf = ct.clone();
        assert_eq!(
            c.open_in_place_separate_tag(&mut buf, &bad_tag, &nonce, aad),
            Err(CryptoError::AuthenticationFailed)
        );
        assert!(buf.iter().all(|&b| b == 0));

        // Tampered AAD with a valid tag fails authentication and zero-wipes inout.
        let mut buf = ct.clone();
        assert_eq!(
            c.open_in_place_separate_tag(&mut buf, &tag, &nonce, b"wrong-aad"),
            Err(CryptoError::AuthenticationFailed)
        );
        assert!(buf.iter().all(|&b| b == 0));

        // Tampered ciphertext fails authentication and zero-wipes inout.
        let mut buf = ct.clone();
        buf[0] ^= 1;
        assert_eq!(
            c.open_in_place_separate_tag(&mut buf, &tag, &nonce, aad),
            Err(CryptoError::AuthenticationFailed)
        );
        assert!(buf.iter().all(|&b| b == 0));

        // Invalid nonce size fails with InvalidNonceSize without modifying inout.
        let mut buf = ct.clone();
        assert_eq!(
            c.open_in_place_separate_tag(&mut buf, &tag, &nonce[..11], aad),
            Err(CryptoError::InvalidNonceSize {
                expected: "12",
                actual: 11,
            })
        );
        assert_eq!(&buf[..], &ct[..]);

        let mut seal_buf = pt.clone();
        assert_eq!(
            c.seal_in_place_separate_tag(&mut seal_buf, &nonce[..11], aad),
            Err(CryptoError::InvalidNonceSize {
                expected: "12",
                actual: 11,
            })
        );
        assert_eq!(&seal_buf[..], &pt[..]);

        // Invalid tag size fails with InvalidTagSize without modifying inout.
        let mut buf = ct.clone();
        assert_eq!(
            c.open_in_place_separate_tag(&mut buf, &tag[..15], &nonce, aad),
            Err(CryptoError::InvalidTagSize {
                expected: "16",
                actual: 15,
            })
        );
        assert_eq!(&buf[..], &ct[..]);
    }

    #[test]
    fn bad_key_size() {
        let key = [0u8; 33];
        for bad_len in [0, 15, 17, 23, 25, 31, 33] {
            assert_eq!(
                AesGcmSiv::new(&key[..bad_len]).err(),
                Some(CryptoError::InvalidKeySize {
                    expected: "16, 24 or 32",
                    actual: bad_len,
                })
            );
        }
    }

    #[test]
    fn accepts_extended_key_lengths() {
        for len in [16usize, 24, 32] {
            let key = [1u8; 32];
            let c = AesGcmSiv::new(&key[..len]).unwrap();
            let nonce = hex("030000000000000000000000");
            let mut pt = hex("0100000000000000");
            let tag = c.seal_in_place_separate_tag(&mut pt, &nonce, &[]).unwrap();
            c.open_in_place_separate_tag(&mut pt, &tag, &nonce, &[])
                .unwrap();
            assert_eq!(&pt[..], &hex("0100000000000000")[..]);
        }
    }

    /// Golden vectors. 128-bit cases match the RFC 8452 shape; 192/256
    /// follow OpenSSL's extension and were generated with a locally built
    /// OpenSSL 3.5.8 EVP interface.
    mod keylen_vectors {
        include!("keylen_vectors.rs");
    }

    #[test]
    fn keylen_golden_vectors() {
        for (name, case) in keylen_vectors::CASES {
            let key = hex(case.key);
            assert_eq!(key.len(), case.keylen, "{name} keylen");
            let nonce = hex(case.nonce);
            let aad = hex(case.aad);
            let c = AesGcmSiv::new(&key).unwrap();
            let mut buf = hex(case.plaintext);
            let tag = c
                .seal_in_place_separate_tag(&mut buf, &nonce, &aad)
                .unwrap();
            assert_eq!(&buf[..], &hex(case.ciphertext)[..], "{name} ct");
            assert_eq!(&tag[..], &hex(case.tag)[..], "{name} tag");

            let ct_snapshot = buf.clone();

            // Open path recovers the plaintext.
            c.open_in_place_separate_tag(&mut buf, &tag, &nonce, &aad)
                .unwrap();
            assert_eq!(&buf[..], &hex(case.plaintext)[..], "{name} open");

            // Tampered tag against the ciphertext snapshot is rejected and zero-wiped.
            let mut bad_tag = tag;
            bad_tag[0] ^= 0x80;
            let mut tampered_tag_buf = ct_snapshot.clone();
            assert_eq!(
                c.open_in_place_separate_tag(&mut tampered_tag_buf, &bad_tag, &nonce, &aad),
                Err(CryptoError::AuthenticationFailed),
                "{name} tampered tag"
            );
            assert!(
                tampered_tag_buf.iter().all(|&b| b == 0),
                "{name} tampered tag zero-wipe"
            );

            // Tampered AAD against the ciphertext snapshot is rejected and zero-wiped.
            let mut tampered_aad_buf = ct_snapshot;
            assert_eq!(
                c.open_in_place_separate_tag(&mut tampered_aad_buf, &tag, &nonce, b"tampered-aad"),
                Err(CryptoError::AuthenticationFailed),
                "{name} tampered aad"
            );
            assert!(
                tampered_aad_buf.iter().all(|&b| b == 0),
                "{name} tampered aad zero-wipe"
            );
        }
    }

    #[test]
    fn aes_gcm_siv_zeroize_clears_state() {
        let mut c = AesGcmSiv::new(&[0x42u8; 32]).unwrap();
        assert_eq!(c.key_len, 32);
        assert!(!c.key.is_zeroized());

        c.zeroize_secrets();
        assert_eq!(c.key_len, 0);
        assert!(c.key.is_zeroized());
    }
}
