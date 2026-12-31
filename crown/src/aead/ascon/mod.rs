//! Ascon-AEAD128 (NIST SP 800-232).
//!
//! 320-bit permutation, 128-bit rate (16 bytes), 12-round initialization and
//! finalization, and 8-round data processing, with little-endian word encoding.
//! Key 128 bits, nonce 128 bits, tag 128 bits.

use crate::aead::{Aead, AeadUser};
use crate::error::{CryptoError, CryptoResult};
use crate::utils::subtle::constant_time_eq;

use zeroize::Zeroize;
/// Tag length in bytes.
pub const TAG_SIZE: usize = 16;
/// Nonce length in bytes.
pub const NONCE_SIZE: usize = 16;
/// Key length in bytes.
pub const KEY_SIZE: usize = 16;
/// Rate in bytes (128 bits = 16 bytes, NIST SP 800-232 Table 4).
const RATE: usize = 16;
/// Ascon-AEAD128 initial value (NIST SP 800-232 §4.1.1).
const IV: u64 = 0x0000_1000_808c_0001;

const fn rotr(x: u64, n: u32) -> u64 {
    x.rotate_right(n)
}

macro_rules! ascon_round {
    ($s0:ident, $s1:ident, $s2:ident, $s3:ident, $s4:ident, $c:expr) => {
        $s2 ^= $c;
        $s0 ^= $s4;
        $s4 ^= $s3;
        $s2 ^= $s1;
        // Substitution layer (5-bit lookup-free S-box).
        let t0 = !$s0 & $s1;
        let t1 = !$s1 & $s2;
        let t2 = !$s2 & $s3;
        let t3 = !$s3 & $s4;
        let t4 = !$s4 & $s0;
        $s0 ^= t1;
        $s1 ^= t2;
        $s2 ^= t3;
        $s3 ^= t4;
        $s4 ^= t0;
        $s1 ^= $s0;
        $s0 ^= $s4;
        $s3 ^= $s2;
        $s2 = !$s2;
        // Linear diffusion layer.
        $s0 ^= rotr($s0, 19) ^ rotr($s0, 28);
        $s1 ^= rotr($s1, 61) ^ rotr($s1, 39);
        $s2 ^= rotr($s2, 1) ^ rotr($s2, 6);
        $s3 ^= rotr($s3, 10) ^ rotr($s3, 17);
        $s4 ^= rotr($s4, 7) ^ rotr($s4, 41);
    };
}

/// Ascon-p^b over the five-lane state; `rounds` is 12 or 8 and selects the
/// trailing rounds of the 12-round constant schedule. Fully unrolled so the
/// round constants and lane variables stay in registers.
fn ascon_permutation(s: &mut [u64; 5], rounds: usize) {
    match rounds {
        12 => {
            let (mut x0, mut x1, mut x2, mut x3, mut x4) = (s[0], s[1], s[2], s[3], s[4]);
            ascon_round!(x0, x1, x2, x3, x4, 0xf0);
            ascon_round!(x0, x1, x2, x3, x4, 0xe1);
            ascon_round!(x0, x1, x2, x3, x4, 0xd2);
            ascon_round!(x0, x1, x2, x3, x4, 0xc3);
            ascon_round!(x0, x1, x2, x3, x4, 0xb4);
            ascon_round!(x0, x1, x2, x3, x4, 0xa5);
            ascon_round!(x0, x1, x2, x3, x4, 0x96);
            ascon_round!(x0, x1, x2, x3, x4, 0x87);
            ascon_round!(x0, x1, x2, x3, x4, 0x78);
            ascon_round!(x0, x1, x2, x3, x4, 0x69);
            ascon_round!(x0, x1, x2, x3, x4, 0x5a);
            ascon_round!(x0, x1, x2, x3, x4, 0x4b);
            s[0] = x0;
            s[1] = x1;
            s[2] = x2;
            s[3] = x3;
            s[4] = x4;
        }
        _ => {
            let (mut x0, mut x1, mut x2, mut x3, mut x4) = (s[0], s[1], s[2], s[3], s[4]);
            ascon_round!(x0, x1, x2, x3, x4, 0xb4);
            ascon_round!(x0, x1, x2, x3, x4, 0xa5);
            ascon_round!(x0, x1, x2, x3, x4, 0x96);
            ascon_round!(x0, x1, x2, x3, x4, 0x87);
            ascon_round!(x0, x1, x2, x3, x4, 0x78);
            ascon_round!(x0, x1, x2, x3, x4, 0x69);
            ascon_round!(x0, x1, x2, x3, x4, 0x5a);
            ascon_round!(x0, x1, x2, x3, x4, 0x4b);
            s[0] = x0;
            s[1] = x1;
            s[2] = x2;
            s[3] = x3;
            s[4] = x4;
        }
    }
}

#[inline]
fn le64(b: &[u8]) -> u64 {
    u64::from_le_bytes(b[..8].try_into().unwrap())
}

/// Ascon-AEAD128 (NIST SP 800-232).
pub struct AsconAead128 {
    key: [u8; 16],
}

impl core::fmt::Debug for AsconAead128 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AsconAead128").finish_non_exhaustive()
    }
}

impl AsconAead128 {
    fn zeroize_secrets(&mut self) {
        self.key.zeroize();
    }

    /// Create an Ascon-AEAD128 instance from a 16-byte key.
    pub fn new(key: &[u8; 16]) -> Self {
        Self { key: *key }
    }

    fn initialize(&self, nonce: &[u8]) -> [u64; 5] {
        let k0 = le64(&self.key[0..8]);
        let k1 = le64(&self.key[8..16]);
        let n0 = le64(&nonce[0..8]);
        let n1 = le64(&nonce[8..16]);
        let mut s = [IV, k0, k1, n0, n1];
        ascon_permutation(&mut s, 12);
        // XOR key into S[3], S[4] (NIST SP 800-232 §4.1.1).
        s[3] ^= k0;
        s[4] ^= k1;
        s
    }

    fn process_aad(&self, s: &mut [u64; 5], aad: &[u8]) {
        if !aad.is_empty() {
            let (chunks, rem) = aad.as_chunks::<RATE>();
            for chunk in chunks {
                s[0] ^= le64(&chunk[0..8]);
                s[1] ^= le64(&chunk[8..16]);
                ascon_permutation(s, 8);
            }
            let mut last = [0u8; RATE];
            last[..rem.len()].copy_from_slice(rem);
            last[rem.len()] = 0x01;
            s[0] ^= le64(&last[0..8]);
            s[1] ^= le64(&last[8..16]);
            last.zeroize();
            ascon_permutation(s, 8);
        }
        // Domain separation constant 0^319 || 1 (bit 63 of lane 4 in LE).
        s[4] ^= 1u64 << 63;
    }

    fn finalize(&self, s: &mut [u64; 5]) -> [u8; 16] {
        let k0 = le64(&self.key[0..8]);
        let k1 = le64(&self.key[8..16]);
        s[2] ^= k0;
        s[3] ^= k1;
        ascon_permutation(s, 12);
        s[3] ^= k0;
        s[4] ^= k1;
        let mut tag = [0u8; 16];
        tag[0..8].copy_from_slice(&s[3].to_le_bytes());
        tag[8..16].copy_from_slice(&s[4].to_le_bytes());
        tag
    }

    fn encrypt_impl(&self, nonce: &[u8], aad: &[u8], pt: &mut [u8]) -> [u8; 16] {
        let mut s = self.initialize(nonce);
        self.process_aad(&mut s, aad);

        // Absorb plaintext in place -> ciphertext with zero heap allocation.
        let (chunks, rem) = pt.as_chunks_mut::<RATE>();
        for chunk in chunks {
            s[0] ^= le64(&chunk[0..8]);
            s[1] ^= le64(&chunk[8..16]);
            chunk[0..8].copy_from_slice(&s[0].to_le_bytes());
            chunk[8..16].copy_from_slice(&s[1].to_le_bytes());
            ascon_permutation(&mut s, 8);
        }
        let mut last = [0u8; RATE];
        last[..rem.len()].copy_from_slice(rem);
        last[rem.len()] = 0x01;
        s[0] ^= le64(&last[0..8]);
        s[1] ^= le64(&last[8..16]);
        last.zeroize();
        let mut out = [0u8; RATE];
        out[0..8].copy_from_slice(&s[0].to_le_bytes());
        out[8..16].copy_from_slice(&s[1].to_le_bytes());
        rem.copy_from_slice(&out[..rem.len()]);
        out.zeroize();

        let tag = self.finalize(&mut s);
        s.zeroize();
        tag
    }

    fn decrypt_impl(&self, nonce: &[u8], aad: &[u8], ct: &mut [u8]) -> [u8; 16] {
        let mut s = self.initialize(nonce);
        self.process_aad(&mut s, aad);

        let (chunks, rem) = ct.as_chunks_mut::<RATE>();
        for chunk in chunks {
            let c0 = le64(&chunk[0..8]);
            let c1 = le64(&chunk[8..16]);
            chunk[0..8].copy_from_slice(&(s[0] ^ c0).to_le_bytes());
            chunk[8..16].copy_from_slice(&(s[1] ^ c1).to_le_bytes());
            s[0] = c0;
            s[1] = c1;
            ascon_permutation(&mut s, 8);
        }

        // Last block (0..16 bytes): decrypt prefix in place and fold pad byte 0x01.
        let mut rate_bytes = [0u8; RATE];
        rate_bytes[0..8].copy_from_slice(&s[0].to_le_bytes());
        rate_bytes[8..16].copy_from_slice(&s[1].to_le_bytes());
        for (i, b) in rem.iter_mut().enumerate() {
            let c = *b;
            *b = rate_bytes[i] ^ c;
            rate_bytes[i] = c;
        }
        rate_bytes[rem.len()] ^= 0x01;
        s[0] = le64(&rate_bytes[0..8]);
        s[1] = le64(&rate_bytes[8..16]);
        rate_bytes.zeroize();

        let tag = self.finalize(&mut s);
        s.zeroize();
        tag
    }
}

impl Drop for AsconAead128 {
    fn drop(&mut self) {
        self.zeroize_secrets();
    }
}

impl zeroize::ZeroizeOnDrop for AsconAead128 {}

impl AeadUser for AsconAead128 {
    fn nonce_size(&self) -> usize {
        NONCE_SIZE
    }
    fn tag_size(&self) -> usize {
        TAG_SIZE
    }
}

impl Aead<16> for AsconAead128 {
    fn seal_in_place_separate_tag(
        &self,
        inout: &mut [u8],
        nonce: &[u8],
        additional_data: &[u8],
    ) -> CryptoResult<[u8; 16]> {
        if nonce.len() != NONCE_SIZE {
            return Err(CryptoError::InvalidNonceSize {
                expected: "16",
                actual: nonce.len(),
            });
        }
        Ok(self.encrypt_impl(nonce, additional_data, inout))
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
                expected: "16",
                actual: nonce.len(),
            });
        }
        if tag.len() != TAG_SIZE {
            return Err(CryptoError::InvalidTagSize {
                expected: "16",
                actual: tag.len(),
            });
        }
        let expected = self.decrypt_impl(nonce, additional_data, inout);
        if !constant_time_eq(&expected, tag) {
            inout.zeroize();
            return Err(CryptoError::AuthenticationFailed);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> crate::utils::StackBuf<32> {
        let mut out = crate::utils::StackBuf::<32>::zeroed(s.len() / 2);
        for (i, dst) in out.iter_mut().enumerate() {
            *dst = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap();
        }
        out
    }

    // Official NIST SP 800-232 Ascon-AEAD128 KATs (LWC_AEAD_KAT_128_128,
    // Key = Nonce = 000102030405060708090a0b0c0d0e0f), cross-checked against
    // `ascon_aead::AsconAead128`.

    /// Count = 1: empty AAD, empty plaintext.
    #[test]
    fn kat_empty_empty() {
        let key = hex("000102030405060708090a0b0c0d0e0f");
        let nonce = hex("000102030405060708090a0b0c0d0e0f");
        let c = AsconAead128::new(key.as_slice().try_into().unwrap());
        let mut pt = [];
        let tag = c.seal_in_place_separate_tag(&mut pt, &nonce, &[]).unwrap();
        assert!(pt.is_empty());
        assert_eq!(&tag[..], &hex("4427d64b8e1e1451fc445960f0839bb0")[..]);
        c.open_in_place_separate_tag(&mut pt, &tag, &nonce, &[])
            .unwrap();
    }

    /// Count = 265: empty AAD, 8-byte plaintext.
    #[test]
    fn kat_empty_8pt() {
        let key = hex("000102030405060708090a0b0c0d0e0f");
        let nonce = hex("000102030405060708090a0b0c0d0e0f");
        let c = AsconAead128::new(key.as_slice().try_into().unwrap());
        let mut pt = hex("0001020304050607");
        let tag = c.seal_in_place_separate_tag(&mut pt, &nonce, &[]).unwrap();
        assert_eq!(&pt[..], &hex("e770d289d2a44aee")[..]);
        assert_eq!(&tag[..], &hex("b076c632e98c61f69cd5db919b58d204")[..]);
        c.open_in_place_separate_tag(&mut pt, &tag, &nonce, &[])
            .unwrap();
        assert_eq!(&pt[..], &hex("0001020304050607")[..]);
    }

    /// Count = 273 & 545: 8-byte and full 16-byte rate-boundary AAD + plaintext.
    #[test]
    fn kat_8aad_8pt_and_16aad_16pt() {
        let key = hex("000102030405060708090a0b0c0d0e0f");
        let nonce = hex("000102030405060708090a0b0c0d0e0f");
        let c = AsconAead128::new(key.as_slice().try_into().unwrap());

        let aad8 = hex("0001020304050607");
        let mut pt8 = hex("0001020304050607");
        let tag8 = c
            .seal_in_place_separate_tag(&mut pt8, &nonce, &aad8)
            .unwrap();
        assert_eq!(&pt8[..], &hex("108640bd71345c6e")[..]);
        assert_eq!(&tag8[..], &hex("37294fac4bddcad22ee5e7178d20132c")[..]);
        c.open_in_place_separate_tag(&mut pt8, &tag8, &nonce, &aad8)
            .unwrap();
        assert_eq!(&pt8[..], &hex("0001020304050607")[..]);

        let aad16 = hex("000102030405060708090a0b0c0d0e0f");
        let mut pt16 = hex("000102030405060708090a0b0c0d0e0f");
        let tag16 = c
            .seal_in_place_separate_tag(&mut pt16, &nonce, &aad16)
            .unwrap();
        assert_eq!(&pt16[..], &hex("6a28215e4a6023fae42095318b187f99")[..]);
        assert_eq!(&tag16[..], &hex("e0c479771a09b5d29afd05825b013d0d")[..]);
        c.open_in_place_separate_tag(&mut pt16, &tag16, &nonce, &aad16)
            .unwrap();
        assert_eq!(&pt16[..], &hex("000102030405060708090a0b0c0d0e0f")[..]);
    }

    #[test]
    fn tampering_zero_wipes_and_invalid_sizes_rejected() {
        let key = [0x11u8; 16];
        let nonce = [0x22u8; 16];
        let aad = b"ascon-aad";
        let c = AsconAead128::new(&key);
        let pt = hex("00112233445566778899aabbccddeeff");
        let mut ct = pt.clone();
        let tag = c.seal_in_place_separate_tag(&mut ct, &nonce, aad).unwrap();
        assert_ne!(&ct[..], &pt[..]);
        assert!(ct.iter().any(|&b| b != 0));

        // Tampered tag returns AuthenticationFailed and zero-wipes inout.
        let mut bad_tag = tag;
        bad_tag[0] ^= 1;
        let mut buf = ct.clone();
        assert_eq!(
            c.open_in_place_separate_tag(&mut buf, &bad_tag, &nonce, aad),
            Err(CryptoError::AuthenticationFailed)
        );
        assert!(buf.iter().all(|&b| b == 0));

        // Tampered AAD (with valid tag) returns AuthenticationFailed and zero-wipes inout.
        let mut buf = ct.clone();
        assert_eq!(
            c.open_in_place_separate_tag(&mut buf, &tag, &nonce, b"wrong-aad"),
            Err(CryptoError::AuthenticationFailed)
        );
        assert!(buf.iter().all(|&b| b == 0));

        // Tampered ciphertext returns AuthenticationFailed and zero-wipes inout.
        let mut buf = ct.clone();
        buf[0] ^= 1;
        assert_eq!(
            c.open_in_place_separate_tag(&mut buf, &tag, &nonce, aad),
            Err(CryptoError::AuthenticationFailed)
        );
        assert!(buf.iter().all(|&b| b == 0));

        // Invalid nonce size (15) returns InvalidNonceSize without modifying inout.
        let mut buf = ct.clone();
        assert_eq!(
            c.open_in_place_separate_tag(&mut buf, &tag, &nonce[..15], aad),
            Err(CryptoError::InvalidNonceSize {
                expected: "16",
                actual: 15,
            })
        );
        assert_eq!(&buf[..], &ct[..]);

        let mut seal_buf = pt.clone();
        assert_eq!(
            c.seal_in_place_separate_tag(&mut seal_buf, &nonce[..15], aad),
            Err(CryptoError::InvalidNonceSize {
                expected: "16",
                actual: 15,
            })
        );
        assert_eq!(&seal_buf[..], &pt[..]);

        // Invalid tag size (15) returns InvalidTagSize without modifying inout.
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
    fn roundtrip_varied_lengths() {
        let key = [0x11u8; 16];
        let nonce = [0x22u8; 16];
        let c = AsconAead128::new(&key);
        let aad_buf: [u8; 25] = core::array::from_fn(|i| (i as u8).wrapping_mul(13));
        let pt_buf: [u8; 25] = core::array::from_fn(|i| (i as u8).wrapping_mul(37).wrapping_add(5));
        for aad_len in [0usize, 1, 7, 8, 9, 16, 25] {
            for pt_len in [0usize, 1, 3, 7, 8, 9, 15, 16, 17, 25] {
                let mut buf = pt_buf;
                let tag = c
                    .seal_in_place_separate_tag(&mut buf[..pt_len], &nonce, &aad_buf[..aad_len])
                    .unwrap();
                c.open_in_place_separate_tag(&mut buf[..pt_len], &tag, &nonce, &aad_buf[..aad_len])
                    .unwrap();
                assert_eq!(&buf[..pt_len], &pt_buf[..pt_len]);
            }
        }
    }

    #[test]
    fn cross_check_against_ascon_aead_sp800_232() {
        use ascon_aead::aead::{AeadInPlace, KeyInit};

        let key = [
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
            0x0f, 0x10,
        ];
        let nonce = [
            0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 0x90, 0xa0, 0xb0, 0xc0, 0xd0, 0xe0,
            0xf0, 0x00,
        ];
        let ours = AsconAead128::new(&key);
        let reference = ascon_aead::AsconAead128::new_from_slice(&key).unwrap();

        let aad_buf: [u8; 49] = core::array::from_fn(|i| (i as u8).wrapping_mul(13));
        let pt_buf: [u8; 49] = core::array::from_fn(|i| (i as u8).wrapping_mul(37).wrapping_add(5));
        for aad_len in [0usize, 1, 7, 8, 15, 16, 17, 31, 32, 33, 49] {
            for pt_len in [0usize, 1, 7, 8, 15, 16, 17, 31, 32, 33, 49] {
                let aad = &aad_buf[..aad_len];
                let mut our_buf = pt_buf;
                let our_tag = ours
                    .seal_in_place_separate_tag(&mut our_buf[..pt_len], &nonce, aad)
                    .unwrap();

                let mut ref_buf = pt_buf[..pt_len].to_vec();
                let ref_tag = reference
                    .encrypt_in_place_detached((&nonce).into(), aad, &mut ref_buf)
                    .unwrap();

                assert_eq!(
                    &our_buf[..pt_len],
                    ref_buf.as_slice(),
                    "ct {aad_len}/{pt_len}"
                );
                assert_eq!(&our_tag[..], &ref_tag[..], "tag {aad_len}/{pt_len}");

                ours.open_in_place_separate_tag(&mut our_buf[..pt_len], &our_tag, &nonce, aad)
                    .unwrap();
                assert_eq!(&our_buf[..pt_len], &pt_buf[..pt_len]);
            }
        }
    }

    #[test]
    fn ascon_zeroize_clears_key() {
        let mut c = AsconAead128::new(&[0xaau8; 16]);
        assert_ne!(c.key, [0u8; 16]);
        c.zeroize_secrets();
        assert_eq!(c.key, [0u8; 16]);
    }
}
