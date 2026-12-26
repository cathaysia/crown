//! RFC 9180 Hybrid Public Key Encryption (HPKE) provider for rustls ECH, backed by [`crown::hpke`].

use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt::{self, Debug, Formatter};

use crown::error::CryptoError;
use crown::hpke::{
    self, AeadId, HpkeSuite as CrownHpkeSuite, KdfId, KemId, ReceiverContext, SenderContext,
};
use crown::rng::fill_os_random;
use rustls::crypto::hpke::{
    EncapsulatedSecret, Hpke, HpkeOpener, HpkePrivateKey, HpkePublicKey, HpkeSealer, HpkeSuite,
};
use rustls::crypto::GetRandomFailed;
use rustls::internal::msgs::enums::{HpkeAead, HpkeKdf, HpkeKem};
use rustls::internal::msgs::handshake::HpkeSymmetricCipherSuite;
use rustls::{Error, OtherError};
use zeroize::Zeroizing;

/// All RFC 9180 HPKE suites supported by `crown-rustls`.
pub static ALL_SUPPORTED_SUITES: &[&dyn Hpke] = &[
    DH_KEM_P256_HKDF_SHA256_AES_128,
    DH_KEM_P256_HKDF_SHA256_AES_256,
    DH_KEM_P256_HKDF_SHA256_CHACHA20_POLY1305,
    DH_KEM_P384_HKDF_SHA384_AES_128,
    DH_KEM_P384_HKDF_SHA384_AES_256,
    DH_KEM_P384_HKDF_SHA384_CHACHA20_POLY1305,
    DH_KEM_P521_HKDF_SHA512_AES_128,
    DH_KEM_P521_HKDF_SHA512_AES_256,
    DH_KEM_P521_HKDF_SHA512_CHACHA20_POLY1305,
    DH_KEM_X25519_HKDF_SHA256_AES_128,
    DH_KEM_X25519_HKDF_SHA256_AES_256,
    DH_KEM_X25519_HKDF_SHA256_CHACHA20_POLY1305,
];

/// HPKE suite using DHKEM(P-256, HKDF-SHA256), HKDF-SHA256, and AES-128-GCM.
pub static DH_KEM_P256_HKDF_SHA256_AES_128: &CrownHpke = &CrownHpke {
    suite: HpkeSuite {
        kem: HpkeKem::DHKEM_P256_HKDF_SHA256,
        sym: HpkeSymmetricCipherSuite {
            kdf_id: HpkeKdf::HKDF_SHA256,
            aead_id: HpkeAead::AES_128_GCM,
        },
    },
    crown_suite: CrownHpkeSuite::new(
        KemId::DhkemP256HkdfSha256,
        KdfId::HkdfSha256,
        AeadId::Aes128Gcm,
    ),
};

/// HPKE suite using DHKEM(P-256, HKDF-SHA256), HKDF-SHA256, and AES-256-GCM.
pub static DH_KEM_P256_HKDF_SHA256_AES_256: &CrownHpke = &CrownHpke {
    suite: HpkeSuite {
        kem: HpkeKem::DHKEM_P256_HKDF_SHA256,
        sym: HpkeSymmetricCipherSuite {
            kdf_id: HpkeKdf::HKDF_SHA256,
            aead_id: HpkeAead::AES_256_GCM,
        },
    },
    crown_suite: CrownHpkeSuite::new(
        KemId::DhkemP256HkdfSha256,
        KdfId::HkdfSha256,
        AeadId::Aes256Gcm,
    ),
};

/// HPKE suite using DHKEM(P-256, HKDF-SHA256), HKDF-SHA256, and ChaCha20-Poly1305.
pub static DH_KEM_P256_HKDF_SHA256_CHACHA20_POLY1305: &CrownHpke = &CrownHpke {
    suite: HpkeSuite {
        kem: HpkeKem::DHKEM_P256_HKDF_SHA256,
        sym: HpkeSymmetricCipherSuite {
            kdf_id: HpkeKdf::HKDF_SHA256,
            aead_id: HpkeAead::CHACHA20_POLY_1305,
        },
    },
    crown_suite: CrownHpkeSuite::new(
        KemId::DhkemP256HkdfSha256,
        KdfId::HkdfSha256,
        AeadId::ChaCha20Poly1305,
    ),
};

/// HPKE suite using DHKEM(P-384, HKDF-SHA384), HKDF-SHA384, and AES-128-GCM.
pub static DH_KEM_P384_HKDF_SHA384_AES_128: &CrownHpke = &CrownHpke {
    suite: HpkeSuite {
        kem: HpkeKem::DHKEM_P384_HKDF_SHA384,
        sym: HpkeSymmetricCipherSuite {
            kdf_id: HpkeKdf::HKDF_SHA384,
            aead_id: HpkeAead::AES_128_GCM,
        },
    },
    crown_suite: CrownHpkeSuite::new(
        KemId::DhkemP384HkdfSha384,
        KdfId::HkdfSha384,
        AeadId::Aes128Gcm,
    ),
};

/// HPKE suite using DHKEM(P-384, HKDF-SHA384), HKDF-SHA384, and AES-256-GCM.
pub static DH_KEM_P384_HKDF_SHA384_AES_256: &CrownHpke = &CrownHpke {
    suite: HpkeSuite {
        kem: HpkeKem::DHKEM_P384_HKDF_SHA384,
        sym: HpkeSymmetricCipherSuite {
            kdf_id: HpkeKdf::HKDF_SHA384,
            aead_id: HpkeAead::AES_256_GCM,
        },
    },
    crown_suite: CrownHpkeSuite::new(
        KemId::DhkemP384HkdfSha384,
        KdfId::HkdfSha384,
        AeadId::Aes256Gcm,
    ),
};

/// HPKE suite using DHKEM(P-384, HKDF-SHA384), HKDF-SHA384, and ChaCha20-Poly1305.
pub static DH_KEM_P384_HKDF_SHA384_CHACHA20_POLY1305: &CrownHpke = &CrownHpke {
    suite: HpkeSuite {
        kem: HpkeKem::DHKEM_P384_HKDF_SHA384,
        sym: HpkeSymmetricCipherSuite {
            kdf_id: HpkeKdf::HKDF_SHA384,
            aead_id: HpkeAead::CHACHA20_POLY_1305,
        },
    },
    crown_suite: CrownHpkeSuite::new(
        KemId::DhkemP384HkdfSha384,
        KdfId::HkdfSha384,
        AeadId::ChaCha20Poly1305,
    ),
};

/// HPKE suite using DHKEM(P-521, HKDF-SHA512), HKDF-SHA512, and AES-128-GCM.
pub static DH_KEM_P521_HKDF_SHA512_AES_128: &CrownHpke = &CrownHpke {
    suite: HpkeSuite {
        kem: HpkeKem::DHKEM_P521_HKDF_SHA512,
        sym: HpkeSymmetricCipherSuite {
            kdf_id: HpkeKdf::HKDF_SHA512,
            aead_id: HpkeAead::AES_128_GCM,
        },
    },
    crown_suite: CrownHpkeSuite::new(
        KemId::DhkemP521HkdfSha512,
        KdfId::HkdfSha512,
        AeadId::Aes128Gcm,
    ),
};

/// HPKE suite using DHKEM(P-521, HKDF-SHA512), HKDF-SHA512, and AES-256-GCM.
pub static DH_KEM_P521_HKDF_SHA512_AES_256: &CrownHpke = &CrownHpke {
    suite: HpkeSuite {
        kem: HpkeKem::DHKEM_P521_HKDF_SHA512,
        sym: HpkeSymmetricCipherSuite {
            kdf_id: HpkeKdf::HKDF_SHA512,
            aead_id: HpkeAead::AES_256_GCM,
        },
    },
    crown_suite: CrownHpkeSuite::new(
        KemId::DhkemP521HkdfSha512,
        KdfId::HkdfSha512,
        AeadId::Aes256Gcm,
    ),
};

/// HPKE suite using DHKEM(P-521, HKDF-SHA512), HKDF-SHA512, and ChaCha20-Poly1305.
pub static DH_KEM_P521_HKDF_SHA512_CHACHA20_POLY1305: &CrownHpke = &CrownHpke {
    suite: HpkeSuite {
        kem: HpkeKem::DHKEM_P521_HKDF_SHA512,
        sym: HpkeSymmetricCipherSuite {
            kdf_id: HpkeKdf::HKDF_SHA512,
            aead_id: HpkeAead::CHACHA20_POLY_1305,
        },
    },
    crown_suite: CrownHpkeSuite::new(
        KemId::DhkemP521HkdfSha512,
        KdfId::HkdfSha512,
        AeadId::ChaCha20Poly1305,
    ),
};

/// HPKE suite using DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, and AES-128-GCM.
pub static DH_KEM_X25519_HKDF_SHA256_AES_128: &CrownHpke = &CrownHpke {
    suite: HpkeSuite {
        kem: HpkeKem::DHKEM_X25519_HKDF_SHA256,
        sym: HpkeSymmetricCipherSuite {
            kdf_id: HpkeKdf::HKDF_SHA256,
            aead_id: HpkeAead::AES_128_GCM,
        },
    },
    crown_suite: CrownHpkeSuite::new(
        KemId::DhkemX25519HkdfSha256,
        KdfId::HkdfSha256,
        AeadId::Aes128Gcm,
    ),
};

/// HPKE suite using DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, and AES-256-GCM.
pub static DH_KEM_X25519_HKDF_SHA256_AES_256: &CrownHpke = &CrownHpke {
    suite: HpkeSuite {
        kem: HpkeKem::DHKEM_X25519_HKDF_SHA256,
        sym: HpkeSymmetricCipherSuite {
            kdf_id: HpkeKdf::HKDF_SHA256,
            aead_id: HpkeAead::AES_256_GCM,
        },
    },
    crown_suite: CrownHpkeSuite::new(
        KemId::DhkemX25519HkdfSha256,
        KdfId::HkdfSha256,
        AeadId::Aes256Gcm,
    ),
};

/// HPKE suite using DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, and ChaCha20-Poly1305.
pub static DH_KEM_X25519_HKDF_SHA256_CHACHA20_POLY1305: &CrownHpke = &CrownHpke {
    suite: HpkeSuite {
        kem: HpkeKem::DHKEM_X25519_HKDF_SHA256,
        sym: HpkeSymmetricCipherSuite {
            kdf_id: HpkeKdf::HKDF_SHA256,
            aead_id: HpkeAead::CHACHA20_POLY_1305,
        },
    },
    crown_suite: CrownHpkeSuite::new(
        KemId::DhkemX25519HkdfSha256,
        KdfId::HkdfSha256,
        AeadId::ChaCha20Poly1305,
    ),
};

/// Concrete rustls [`Hpke`] implementation backed by [`crown::hpke`].
pub struct CrownHpke {
    suite: HpkeSuite,
    crown_suite: CrownHpkeSuite,
}

impl Hpke for CrownHpke {
    fn seal(
        &self,
        info: &[u8],
        aad: &[u8],
        plaintext: &[u8],
        pub_key: &HpkePublicKey,
    ) -> Result<(EncapsulatedSecret, Vec<u8>), Error> {
        let (enc, mut sealer) = self.setup_sealer(info, pub_key)?;
        Ok((enc, sealer.seal(aad, plaintext)?))
    }

    fn setup_sealer(
        &self,
        info: &[u8],
        pub_key: &HpkePublicKey,
    ) -> Result<(EncapsulatedSecret, Box<dyn HpkeSealer + 'static>), Error> {
        let mut ikm_e = Zeroizing::new(vec![0u8; self.crown_suite.kem.n_sk()]);
        fill_os_random(&mut ikm_e).map_err(|_| GetRandomFailed)?;
        let (enc, ctx) =
            hpke::setup_base_sender_deterministic(self.crown_suite, &pub_key.0, info, &ikm_e)
                .map_err(hpke_error)?;
        Ok((EncapsulatedSecret(enc), Box::new(CrownHpkeSealer(ctx))))
    }

    fn open(
        &self,
        enc: &EncapsulatedSecret,
        info: &[u8],
        aad: &[u8],
        ciphertext: &[u8],
        secret_key: &HpkePrivateKey,
    ) -> Result<Vec<u8>, Error> {
        self.setup_opener(enc, info, secret_key)?
            .open(aad, ciphertext)
    }

    fn setup_opener(
        &self,
        enc: &EncapsulatedSecret,
        info: &[u8],
        secret_key: &HpkePrivateKey,
    ) -> Result<Box<dyn HpkeOpener + 'static>, Error> {
        let ctx =
            hpke::setup_base_receiver(self.crown_suite, &enc.0, secret_key.secret_bytes(), info)
                .map_err(hpke_error)?;
        Ok(Box::new(CrownHpkeOpener(ctx)))
    }

    fn generate_key_pair(&self) -> Result<(HpkePublicKey, HpkePrivateKey), Error> {
        let mut ikm = Zeroizing::new(vec![0u8; self.crown_suite.kem.n_sk()]);
        fill_os_random(&mut ikm).map_err(|_| GetRandomFailed)?;
        let (sk, pk) = hpke::derive_key_pair(self.crown_suite.kem, &ikm).map_err(hpke_error)?;
        let mut sk_bytes = sk.into_zeroizing();
        let rustls_sk = HpkePrivateKey::from(core::mem::take(&mut *sk_bytes));
        Ok((HpkePublicKey(pk.into_bytes()), rustls_sk))
    }

    fn suite(&self) -> HpkeSuite {
        self.suite
    }
}

impl Debug for CrownHpke {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        self.suite.fmt(f)
    }
}

struct CrownHpkeSealer(SenderContext);

impl HpkeSealer for CrownHpkeSealer {
    fn seal(&mut self, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, Error> {
        self.0.seal(aad, plaintext).map_err(hpke_error)
    }
}

impl Debug for CrownHpkeSealer {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("CrownHpkeSealer").finish_non_exhaustive()
    }
}

struct CrownHpkeOpener(ReceiverContext);

impl HpkeOpener for CrownHpkeOpener {
    fn open(&mut self, aad: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, Error> {
        self.0.open(aad, ciphertext).map_err(hpke_error)
    }
}

impl Debug for CrownHpkeOpener {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("CrownHpkeOpener").finish_non_exhaustive()
    }
}

fn hpke_error(err: CryptoError) -> Error {
    #[cfg(feature = "std")]
    {
        Error::Other(OtherError(alloc::sync::Arc::new(err)))
    }
    #[cfg(not(feature = "std"))]
    {
        let _ = err;
        Error::Other(OtherError())
    }
}

#[cfg(test)]
mod tests {
    use alloc::{format, vec, vec::Vec};

    use super::*;

    fn assert_hpke_error(err: Error, expected: impl Fn(&CryptoError) -> bool) {
        match err {
            Error::Other(other) => {
                #[cfg(feature = "std")]
                {
                    let crypto = other
                        .0
                        .downcast_ref::<CryptoError>()
                        .expect("expected wrapped CryptoError");
                    assert!(expected(crypto), "unexpected CryptoError: {crypto:?}");
                }
                #[cfg(not(feature = "std"))]
                let _ = (&other, expected);
            }
            other => panic!("expected Error::Other, got {other:?}"),
        }
    }

    #[test]
    fn all_supported_suites_roundtrip_and_tamper_rejection() {
        assert_eq!(ALL_SUPPORTED_SUITES.len(), 12);
        let mut seen_suites: Vec<HpkeSuite> = Vec::with_capacity(ALL_SUPPORTED_SUITES.len());

        for suite in ALL_SUPPORTED_SUITES {
            let meta = suite.suite();
            assert!(
                !seen_suites.contains(&meta),
                "duplicate suite in ALL_SUPPORTED_SUITES: {meta:?}"
            );
            seen_suites.push(meta);
            assert_eq!(format!("{suite:?}"), format!("{meta:?}"));
            assert!(!suite.fips());

            let mapped = CrownHpkeSuite::new(
                KemId::from_u16(u16::from(meta.kem)).expect("supported kem wire id"),
                KdfId::from_u16(u16::from(meta.sym.kdf_id)).expect("supported kdf wire id"),
                AeadId::from_u16(u16::from(meta.sym.aead_id)).expect("supported aead wire id"),
            );

            let (pk, sk) = suite.generate_key_pair().unwrap();
            let info = b"crown-rustls ech hpke test";
            let aad = b"associated-data";
            let pt = b"encrypted client hello inner payload";

            // Single-shot seal/open + wire-ID cross-check against crown::hpke directly
            let (enc, ct) = suite.seal(info, aad, pt, &pk).unwrap();
            assert_eq!(suite.open(&enc, info, aad, &ct, &sk).unwrap(), pt);
            assert_eq!(
                hpke::open(mapped, &enc.0, sk.secret_bytes(), info, aad, &ct).unwrap(),
                pt
            );

            // Empty plaintext, info, and AAD roundtrip
            let (enc_empty, ct_empty) = suite.seal(b"", b"", b"", &pk).unwrap();
            assert!(suite
                .open(&enc_empty, b"", b"", &ct_empty, &sk)
                .unwrap()
                .is_empty());

            // Wrong info, tampered ciphertext/tag, truncated ciphertext, wrong sk
            assert_hpke_error(
                suite.open(&enc, b"wrong-info", aad, &ct, &sk).unwrap_err(),
                |e| *e == CryptoError::AuthenticationFailed,
            );
            let mut bad_ct = ct.clone();
            *bad_ct.last_mut().unwrap() ^= 0x01;
            assert_hpke_error(
                suite.open(&enc, info, aad, &bad_ct, &sk).unwrap_err(),
                |e| *e == CryptoError::AuthenticationFailed,
            );
            assert_hpke_error(
                suite.open(&enc, info, aad, &[0u8; 15], &sk).unwrap_err(),
                |e| *e == CryptoError::AuthenticationFailed,
            );
            let (_, sk_other) = suite.generate_key_pair().unwrap();
            assert_hpke_error(
                suite.open(&enc, info, aad, &ct, &sk_other).unwrap_err(),
                |e| *e == CryptoError::AuthenticationFailed,
            );

            // Multi-message sealer/opener (seq 0, 1, 2): verify nonce progression,
            // out-of-order rejection, replay rejection, and seq preservation on failure.
            let (enc2, mut sealer) = suite.setup_sealer(info, &pk).unwrap();
            let mut opener = suite.setup_opener(&enc2, info, &sk).unwrap();
            assert_eq!(format!("{sealer:?}"), "CrownHpkeSealer { .. }");
            assert_eq!(format!("{opener:?}"), "CrownHpkeOpener { .. }");

            let ct0 = sealer.seal(b"aad0", b"msg0").unwrap();
            let ct1 = sealer.seal(b"aad1", b"msg1").unwrap();
            let ct2 = sealer.seal(b"aad2", b"msg2").unwrap();

            // At seq 0: wrong AAD and out-of-order ct1 fail without advancing seq.
            assert_hpke_error(opener.open(b"wrong", &ct0).unwrap_err(), |e| {
                *e == CryptoError::AuthenticationFailed
            });
            assert_hpke_error(opener.open(b"aad1", &ct1).unwrap_err(), |e| {
                *e == CryptoError::AuthenticationFailed
            });
            assert_eq!(opener.open(b"aad0", &ct0).unwrap(), b"msg0");

            // At seq 1: replaying ct0 fails (proving seq advanced) without advancing past seq 1.
            assert_hpke_error(opener.open(b"aad0", &ct0).unwrap_err(), |e| {
                *e == CryptoError::AuthenticationFailed
            });
            assert_eq!(opener.open(b"aad1", &ct1).unwrap(), b"msg1");
            assert_eq!(opener.open(b"aad2", &ct2).unwrap(), b"msg2");

            // Invalid public/private keys and EncapsulatedSecret fail with exact validation errors.
            let (expected_pk_err, expected_sk_kind, bad_enc, expected_bad_enc_err) =
                if suite.suite().kem == HpkeKem::DHKEM_X25519_HKDF_SHA256 {
                    (
                        CryptoError::InvalidParameterStr("hpke: invalid X25519 public key length"),
                        "32",
                        EncapsulatedSecret(vec![0u8; 32]),
                        CryptoError::InvalidParameterStr("hpke: low-order X25519 public key"),
                    )
                } else {
                    let mut off_curve = enc2.0.clone();
                    *off_curve.last_mut().unwrap() ^= 0x01;
                    (
                        CryptoError::InvalidParameterStr(
                            "hpke: invalid uncompressed EC public key encoding",
                        ),
                        "curve scalar size",
                        EncapsulatedSecret(off_curve),
                        CryptoError::InvalidParameterStr("hpke: EC public key is not on curve"),
                    )
                };

            assert_hpke_error(
                suite
                    .setup_sealer(info, &HpkePublicKey(vec![]))
                    .unwrap_err(),
                |e| *e == expected_pk_err,
            );
            assert_hpke_error(
                suite
                    .setup_opener(&EncapsulatedSecret(vec![]), info, &sk)
                    .unwrap_err(),
                |e| *e == expected_pk_err,
            );
            assert_hpke_error(suite.setup_opener(&bad_enc, info, &sk).unwrap_err(), |e| {
                *e == expected_bad_enc_err
            });
            assert_hpke_error(
                suite
                    .setup_opener(&enc2, info, &HpkePrivateKey::from(vec![]))
                    .unwrap_err(),
                |e| {
                    *e == CryptoError::InvalidKeySize {
                        expected: expected_sk_kind,
                        actual: 0,
                    }
                },
            );
        }
    }
}
