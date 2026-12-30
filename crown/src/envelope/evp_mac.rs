//! Unified MAC interface (SipHash, KMAC128/256, CMAC-AES, GMAC-AES).

use crate::block::aes::Aes;
use crate::core::Update;
use crate::error::{CryptoError, CryptoResult};
use crate::mac::cmac::Cmac;
use crate::mac::gmac::Gmac;
use crate::mac::kmac::{Kmac128, Kmac256};
use crate::mac::siphash::SipHash;
use crate::mac::Mac;
use crate::utils::subtle::constant_time_eq;
use alloc::boxed::Box;
use alloc::vec::Vec;
use zeroize::Zeroize;

trait MacInner: Update + Send + Sync {
    fn finalize_boxed(self: Box<Self>) -> Vec<u8>;
}

/// Type-erased MAC.
pub struct EvpMac(Box<dyn MacInner>);

impl core::fmt::Debug for EvpMac {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("EvpMac").finish_non_exhaustive()
    }
}

impl EvpMac {
    /// SipHash-2-4. `key` is 16 bytes; `output_len` is 8 or 16.
    pub(crate) fn new_siphash_internal(key: &[u8], output_len: usize) -> CryptoResult<Self> {
        if key.len() != 16 {
            return Err(CryptoError::InvalidKeySize {
                expected: "16",
                actual: key.len(),
            });
        }
        let mut k = [0u8; 16];
        k.copy_from_slice(key);
        let mac = SipHash::new(&k, output_len);
        k.zeroize();
        struct W(SipHash);
        impl Update for W {
            fn update(&mut self, data: &[u8]) {
                self.0.update(data);
            }
        }
        impl MacInner for W {
            fn finalize_boxed(self: Box<Self>) -> Vec<u8> {
                (*self).0.finalize_vec()
            }
        }
        Ok(Self(Box::new(W(mac?))))
    }

    /// KMAC128. `custom` is the customization string (may be empty).
    /// `output_len` must be non-zero.
    pub fn new_kmac128(key: &[u8], custom: &[u8], output_len: usize) -> CryptoResult<Self> {
        if output_len == 0 {
            return Err(CryptoError::InvalidLength);
        }
        struct W(Kmac128, usize);
        impl Update for W {
            fn update(&mut self, data: &[u8]) {
                self.0.update(data);
            }
        }
        impl MacInner for W {
            fn finalize_boxed(self: Box<Self>) -> Vec<u8> {
                (*self).0.finalize_vec(self.1)
            }
        }
        Ok(Self(Box::new(W(Kmac128::new(key, custom)?, output_len))))
    }

    /// KMAC256. `custom` is the customization string (may be empty).
    /// `output_len` must be non-zero.
    pub fn new_kmac256(key: &[u8], custom: &[u8], output_len: usize) -> CryptoResult<Self> {
        if output_len == 0 {
            return Err(CryptoError::InvalidLength);
        }
        struct W(Kmac256, usize);
        impl Update for W {
            fn update(&mut self, data: &[u8]) {
                self.0.update(data);
            }
        }
        impl MacInner for W {
            fn finalize_boxed(self: Box<Self>) -> Vec<u8> {
                (*self).0.finalize_vec(self.1)
            }
        }
        Ok(Self(Box::new(W(Kmac256::new(key, custom)?, output_len))))
    }

    /// AES-CMAC. Key is 16/24/32 bytes. Tag is 16 bytes.
    pub fn new_cmac_aes(key: &[u8]) -> CryptoResult<Self> {
        struct W(Cmac<Aes, 16>);
        impl Update for W {
            fn update(&mut self, data: &[u8]) {
                self.0.update(data);
            }
        }
        impl MacInner for W {
            fn finalize_boxed(self: Box<Self>) -> Vec<u8> {
                (*self).0.finalize().to_vec()
            }
        }
        Ok(Self(Box::new(W(Cmac::<Aes, 16>::new(Aes::new(key)?)?))))
    }

    /// AES-GMAC. Key is 16/24/32 bytes, IV is 12 bytes. Tag is 16 bytes.
    pub(crate) fn new_gmac_aes_internal(key: &[u8], iv: &[u8]) -> CryptoResult<Self> {
        if iv.len() != 12 {
            return Err(CryptoError::InvalidIvSize(iv.len()));
        }
        let mut iv_arr = [0u8; 12];
        iv_arr.copy_from_slice(iv);
        struct W(Gmac<Aes>);
        impl Update for W {
            fn update(&mut self, data: &[u8]) {
                self.0.update(data);
            }
        }
        impl MacInner for W {
            fn finalize_boxed(self: Box<Self>) -> Vec<u8> {
                (*self).0.finalize().to_vec()
            }
        }
        Ok(Self(Box::new(W(Gmac::new(Aes::new(key)?, &iv_arr)?))))
    }

    /// Consume the MAC state and return the authentication tag.
    #[must_use]
    pub fn finalize(self) -> Vec<u8> {
        self.0.finalize_boxed()
    }

    /// Consume the MAC state and verify `expected` in constant time.
    ///
    /// Returns [`CryptoError::AuthenticationFailed`] on mismatch.
    pub fn verify(self, expected: &[u8]) -> CryptoResult<()> {
        let mut tag = self.finalize();
        let ok = constant_time_eq(&tag, expected);
        tag.zeroize();
        if ok {
            Ok(())
        } else {
            Err(CryptoError::AuthenticationFailed)
        }
    }
}

impl Update for EvpMac {
    fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hazmat::envelope::EvpMacHazmatExt;
    use crate::mac::siphash;

    #[test]
    fn evp_mac_matches_underlying_primitives_and_rejects_bad_tags() {
        let key16 = [0x11u8; 16];
        let iv12 = [0x22u8; 12];
        let msg = b"evp-mac verification payload";

        let expected_kmac128 = {
            let mut m = Kmac128::new(&key16, b"ctx").unwrap();
            m.update(msg);
            m.finalize_vec(32)
        };
        let expected_kmac256 = {
            let mut m = Kmac256::new(&key16, b"ctx").unwrap();
            m.update(msg);
            m.finalize_vec(48)
        };
        let expected_cmac = {
            let mut m = Cmac::<Aes, 16>::new(Aes::new(&key16).unwrap()).unwrap();
            m.update(msg);
            m.finalize().to_vec()
        };
        let expected_gmac = {
            let mut m = Gmac::new(Aes::new(&key16).unwrap(), &iv12).unwrap();
            m.update(msg);
            m.finalize().to_vec()
        };

        type EvpMacFactory = fn(&[u8], &[u8]) -> CryptoResult<EvpMac>;
        let cases: [(&str, EvpMacFactory, Vec<u8>); 6] = [
            (
                "siphash-64",
                |k, _| EvpMac::new_siphash(k, 8),
                siphash::sum(msg, &key16).to_vec(),
            ),
            (
                "siphash-128",
                |k, _| EvpMac::new_siphash(k, 16),
                siphash::sum128(msg, &key16).to_vec(),
            ),
            (
                "kmac128",
                |k, _| EvpMac::new_kmac128(k, b"ctx", 32),
                expected_kmac128,
            ),
            (
                "kmac256",
                |k, _| EvpMac::new_kmac256(k, b"ctx", 48),
                expected_kmac256,
            ),
            ("cmac-aes", |k, _| EvpMac::new_cmac_aes(k), expected_cmac),
            ("gmac-aes", EvpMac::new_gmac_aes, expected_gmac),
        ];

        for (name, make, expected) in cases {
            let mut m = make(&key16, &iv12).unwrap();
            m.update(&msg[..7]);
            m.update(&msg[7..]);
            assert_eq!(m.finalize(), expected, "{name} finalize mismatch");

            let mut ok = make(&key16, &iv12).unwrap();
            ok.update(msg);
            assert_eq!(ok.verify(&expected), Ok(()), "{name} verify valid tag");

            let mut flipped = expected.clone();
            flipped[0] ^= 1;
            let mut bad = make(&key16, &iv12).unwrap();
            bad.update(msg);
            assert_eq!(
                bad.verify(&flipped),
                Err(CryptoError::AuthenticationFailed),
                "{name} flipped tag"
            );

            let mut empty = make(&key16, &iv12).unwrap();
            empty.update(msg);
            assert_eq!(
                empty.verify(&[]),
                Err(CryptoError::AuthenticationFailed),
                "{name} empty tag"
            );

            let mut short = make(&key16, &iv12).unwrap();
            short.update(msg);
            assert_eq!(
                short.verify(&expected[..expected.len() - 1]),
                Err(CryptoError::AuthenticationFailed),
                "{name} truncated tag"
            );
        }
    }

    #[test]
    fn evp_mac_constructor_rejects_invalid_parameters() {
        let key16 = [0x11u8; 16];
        let iv12 = [0x22u8; 12];

        // Bad SipHash key lengths
        assert_eq!(
            EvpMac::new_siphash(&[0u8; 15], 8).err(),
            Some(CryptoError::InvalidKeySize {
                expected: "16",
                actual: 15,
            })
        );
        assert_eq!(
            EvpMac::new_siphash(&[0u8; 17], 16).err(),
            Some(CryptoError::InvalidKeySize {
                expected: "16",
                actual: 17,
            })
        );

        // Bad SipHash output lengths
        assert_eq!(
            EvpMac::new_siphash(&key16, 0).err(),
            Some(CryptoError::InvalidLength)
        );
        assert_eq!(
            EvpMac::new_siphash(&key16, 12).err(),
            Some(CryptoError::InvalidLength)
        );

        // Zero-length KMAC tags must be rejected
        assert_eq!(
            EvpMac::new_kmac128(&key16, b"ctx", 0).err(),
            Some(CryptoError::InvalidLength)
        );
        assert_eq!(
            EvpMac::new_kmac256(&key16, b"ctx", 0).err(),
            Some(CryptoError::InvalidLength)
        );

        // Bad GMAC IV lengths and key length
        assert_eq!(
            EvpMac::new_gmac_aes(&key16, &[0u8; 11]).err(),
            Some(CryptoError::InvalidIvSize(11))
        );
        assert_eq!(
            EvpMac::new_gmac_aes(&key16, &[0u8; 16]).err(),
            Some(CryptoError::InvalidIvSize(16))
        );
        assert_eq!(
            EvpMac::new_gmac_aes(&[0u8; 15], &iv12).err(),
            Some(CryptoError::InvalidKeySize {
                expected: "16 | 24 | 32",
                actual: 15,
            })
        );

        // Bad CMAC key length
        assert_eq!(
            EvpMac::new_cmac_aes(&[0u8; 15]).err(),
            Some(CryptoError::InvalidKeySize {
                expected: "16 | 24 | 32",
                actual: 15,
            })
        );
        assert_eq!(
            EvpMac::new_cmac_aes(&[0u8; 20]).err(),
            Some(CryptoError::InvalidKeySize {
                expected: "16 | 24 | 32",
                actual: 20,
            })
        );
    }
}
