//! Ascon-AEAD128 (NIST SP 800-232).
//!
//! 320-bit permutation, rate 64 bits, 12-round initialization/finalization
//! and 6-round data processing. Key 128 bits, nonce 128 bits, tag 128 bits.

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
/// Rate in bytes.
const RATE: usize = 8;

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

/// Ascon-p^b over the five-lane state; `rounds` is 12 or 6 and selects the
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

fn be64(b: &[u8]) -> u64 {
    u64::from_be_bytes(b[..8].try_into().unwrap())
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
        // IV = [k=128, rate*8=64, a=12, b=6, 0, 0, 0, 0] || key || nonce
        let mut buf = [0u8; 40];
        buf[0] = 128;
        buf[1] = (RATE * 8) as u8;
        buf[2] = 12;
        buf[3] = 6;
        buf[8..24].copy_from_slice(&self.key);
        buf[24..40].copy_from_slice(nonce);
        let mut s = [
            be64(&buf[0..8]),
            be64(&buf[8..16]),
            be64(&buf[16..24]),
            be64(&buf[24..32]),
            be64(&buf[32..40]),
        ];
        buf.zeroize();
        ascon_permutation(&mut s, 12);
        // XOR key into S[3], S[4]
        s[3] ^= be64(&self.key[0..8]);
        s[4] ^= be64(&self.key[8..16]);
        s
    }

    fn process_aad(&self, s: &mut [u64; 5], aad: &[u8]) {
        if !aad.is_empty() {
            let (chunks, rem) = aad.as_chunks::<RATE>();
            for chunk in chunks {
                s[0] ^= u64::from_be_bytes(*chunk);
                ascon_permutation(s, 6);
            }
            let mut last = [0u8; RATE];
            last[..rem.len()].copy_from_slice(rem);
            last[rem.len()] = 0x80;
            s[0] ^= u64::from_be_bytes(last);
            ascon_permutation(s, 6);
        }
        s[4] ^= 1;
    }

    fn finalize(&self, s: &mut [u64; 5]) -> [u8; 16] {
        s[1] ^= be64(&self.key[0..8]);
        s[2] ^= be64(&self.key[8..16]);
        // S[3] ^= 0 for a 16-byte key
        ascon_permutation(s, 12);
        s[3] ^= be64(&self.key[0..8]);
        s[4] ^= be64(&self.key[8..16]);
        let mut tag = [0u8; 16];
        tag[..8].copy_from_slice(&s[3].to_be_bytes());
        tag[8..].copy_from_slice(&s[4].to_be_bytes());
        tag
    }

    fn encrypt_impl(&self, nonce: &[u8], aad: &[u8], pt: &mut [u8]) -> [u8; 16] {
        let mut s = self.initialize(nonce);
        self.process_aad(&mut s, aad);

        // Absorb plaintext in place → ciphertext with zero heap allocation.
        let (chunks, rem) = pt.as_chunks_mut::<RATE>();
        for chunk in chunks {
            let pblk = u64::from_be_bytes(*chunk);
            let cblk = s[0] ^ pblk;
            chunk.copy_from_slice(&cblk.to_be_bytes());
            s[0] = cblk;
            ascon_permutation(&mut s, 6);
        }
        let mut last = [0u8; RATE];
        last[..rem.len()].copy_from_slice(rem);
        last[rem.len()] = 0x80;
        let pblk = u64::from_be_bytes(last);
        last.zeroize();
        let cblk = s[0] ^ pblk;
        rem.copy_from_slice(&cblk.to_be_bytes()[..rem.len()]);
        s[0] = cblk;

        let tag = self.finalize(&mut s);
        s.zeroize();
        tag
    }

    fn decrypt_impl(&self, nonce: &[u8], aad: &[u8], ct: &mut [u8]) -> [u8; 16] {
        let mut s = self.initialize(nonce);
        self.process_aad(&mut s, aad);

        let (chunks, rem) = ct.as_chunks_mut::<RATE>();
        for chunk in chunks {
            let ci = u64::from_be_bytes(*chunk);
            let pi = s[0] ^ ci;
            chunk.copy_from_slice(&pi.to_be_bytes());
            s[0] = ci;
            ascon_permutation(&mut s, 6);
        }

        // Last block: reconstruct the post-absorb state without a permutation.
        let c_lastlen = rem.len();
        let mut last = [0u8; RATE];
        last[..c_lastlen].copy_from_slice(rem);
        let ci = u64::from_be_bytes(last);
        last.zeroize();
        let pblk = s[0] ^ ci;
        rem.copy_from_slice(&pblk.to_be_bytes()[..c_lastlen]);
        let c_padding1: u64 = 0x80u64 << ((RATE - c_lastlen - 1) * 8);
        let c_mask: u64 = u64::MAX >> (c_lastlen * 8);
        s[0] = ci ^ (s[0] & c_mask) ^ c_padding1;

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

    // KATs generated against the Ascon v1.2 reference implementation
    // (NIST SP 800-232 Ascon-AEAD128), key = nonce = all zeros.

    /// Empty AAD, empty plaintext.
    #[test]
    fn kat_empty_empty() {
        let key = [0u8; 16];
        let nonce = [0u8; 16];
        let c = AsconAead128::new(&key);
        let mut pt = [];
        let tag = c.seal_in_place_separate_tag(&mut pt, &nonce, &[]).unwrap();
        assert!(pt.is_empty());
        assert_eq!(&tag[..], &hex("42213f50a811d2d1d7e4092aa2a42ba4")[..]);
        c.open_in_place_separate_tag(&mut pt, &tag, &nonce, &[])
            .unwrap();
    }

    /// Empty AAD, 8-byte plaintext.
    #[test]
    fn kat_empty_8pt() {
        let key = [0u8; 16];
        let nonce = [0u8; 16];
        let c = AsconAead128::new(&key);
        let mut pt = hex("0011223344556677");
        let tag = c.seal_in_place_separate_tag(&mut pt, &nonce, &[]).unwrap();
        assert_eq!(&pt[..], &hex("b8ced65849e1478f")[..]);
        assert_eq!(&tag[..], &hex("1bd7041ee5b9f9d4754313e016afcdf5")[..]);
        c.open_in_place_separate_tag(&mut pt, &tag, &nonce, &[])
            .unwrap();
        assert_eq!(&pt[..], &hex("0011223344556677")[..]);
    }

    /// 8-byte AAD + 8-byte plaintext.
    #[test]
    fn kat_8aad_8pt() {
        let key = [0u8; 16];
        let nonce = [0u8; 16];
        let aad = hex("0011223344556677");
        let c = AsconAead128::new(&key);
        let mut pt = hex("0011223344556677");
        let tag = c.seal_in_place_separate_tag(&mut pt, &nonce, &aad).unwrap();
        assert_eq!(&pt[..], &hex("4f3d43d7790affdb")[..]);
        assert_eq!(&tag[..], &hex("03d1c94596220b23edb647adfe43f4a3")[..]);
        c.open_in_place_separate_tag(&mut pt, &tag, &nonce, &aad)
            .unwrap();
        assert_eq!(&pt[..], &hex("0011223344556677")[..]);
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
    fn ascon_zeroize_clears_key() {
        let mut c = AsconAead128::new(&[0xaau8; 16]);
        assert_ne!(c.key, [0u8; 16]);
        c.zeroize_secrets();
        assert_eq!(c.key, [0u8; 16]);
    }
}
