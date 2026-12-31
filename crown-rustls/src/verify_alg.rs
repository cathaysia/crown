use crown::ecdsa::{CurveId, DigestId, EcdsaPublicKey, EcdsaSignature};
use crown::ed25519::{Ed25519PublicKey, Ed25519Signature};
use crown::envelope::{EvpHash, HashFactory};
use crown::ml_dsa::{MlDsaPublicKey, MlDsaVariant};
use crown::pki::asn1::der::{self, Reader};
use crown::rsa::RsaPublicKey;
use rustls::crypto::WebPkiSupportedAlgorithms;
use rustls::SignatureScheme;
use rustls_pki_types::{
    alg_id, AlgorithmIdentifier, InvalidSignature, SignatureVerificationAlgorithm,
};

const MIN_RSA_BITS: usize = 2048;
const MAX_RSA_BITS: usize = 8192;

// RFC 4055 Section 5: sha{256,384,512}WithRSAEncryption OIDs without the NULL parameter.
const RSA_PKCS1_SHA256_ABSENT_PARAMS_ID: AlgorithmIdentifier = AlgorithmIdentifier::from_slice(&[
    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b,
]);
const RSA_PKCS1_SHA384_ABSENT_PARAMS_ID: AlgorithmIdentifier = AlgorithmIdentifier::from_slice(&[
    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0c,
]);
const RSA_PKCS1_SHA512_ABSENT_PARAMS_ID: AlgorithmIdentifier = AlgorithmIdentifier::from_slice(&[
    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0d,
]);

/// Signature verification algorithms supported by `crown-rustls` for both
/// `rustls-webpki` certificate chains and TLS handshakes.
pub static SUPPORTED_SIG_ALGS: WebPkiSupportedAlgorithms = WebPkiSupportedAlgorithms {
    all: &[
        ECDSA_P256_SHA256,
        ECDSA_P256_SHA384,
        ECDSA_P256_SHA512,
        ECDSA_P384_SHA256,
        ECDSA_P384_SHA384,
        ECDSA_P384_SHA512,
        ECDSA_P521_SHA256,
        ECDSA_P521_SHA384,
        ECDSA_P521_SHA512,
        ED25519,
        RSA_PSS_2048_8192_SHA256,
        RSA_PSS_2048_8192_SHA384,
        RSA_PSS_2048_8192_SHA512,
        RSA_PKCS1_2048_8192_SHA256,
        RSA_PKCS1_2048_8192_SHA384,
        RSA_PKCS1_2048_8192_SHA512,
        RSA_PKCS1_2048_8192_SHA256_ABSENT_PARAMS,
        RSA_PKCS1_2048_8192_SHA384_ABSENT_PARAMS,
        RSA_PKCS1_2048_8192_SHA512_ABSENT_PARAMS,
        ML_DSA_44,
        ML_DSA_65,
        ML_DSA_87,
    ],
    mapping: &[
        // For TLS 1.3 only the first entry is tried (binding curve to scheme).
        // For TLS 1.2 all entries are tried in order.
        (
            SignatureScheme::ECDSA_NISTP384_SHA384,
            &[ECDSA_P384_SHA384, ECDSA_P256_SHA384, ECDSA_P521_SHA384],
        ),
        (
            SignatureScheme::ECDSA_NISTP256_SHA256,
            &[ECDSA_P256_SHA256, ECDSA_P384_SHA256, ECDSA_P521_SHA256],
        ),
        (
            SignatureScheme::ECDSA_NISTP521_SHA512,
            &[ECDSA_P521_SHA512, ECDSA_P384_SHA512, ECDSA_P256_SHA512],
        ),
        (SignatureScheme::ED25519, &[ED25519]),
        (SignatureScheme::RSA_PSS_SHA512, &[RSA_PSS_2048_8192_SHA512]),
        (SignatureScheme::RSA_PSS_SHA384, &[RSA_PSS_2048_8192_SHA384]),
        (SignatureScheme::RSA_PSS_SHA256, &[RSA_PSS_2048_8192_SHA256]),
        (
            SignatureScheme::RSA_PKCS1_SHA512,
            &[RSA_PKCS1_2048_8192_SHA512],
        ),
        (
            SignatureScheme::RSA_PKCS1_SHA384,
            &[RSA_PKCS1_2048_8192_SHA384],
        ),
        (
            SignatureScheme::RSA_PKCS1_SHA256,
            &[RSA_PKCS1_2048_8192_SHA256],
        ),
        (SignatureScheme::ML_DSA_44, &[ML_DSA_44]),
        (SignatureScheme::ML_DSA_65, &[ML_DSA_65]),
        (SignatureScheme::ML_DSA_87, &[ML_DSA_87]),
    ],
};

#[derive(Debug)]
struct CrownVerifyAlgorithm {
    public_key_alg_id: AlgorithmIdentifier,
    signature_alg_id: AlgorithmIdentifier,
    kind: VerifyKind,
}

#[derive(Debug, Clone, Copy)]
enum VerifyKind {
    Ecdsa { curve: CurveId, digest: DigestId },
    Ed25519,
    RsaPkcs1 { hash: RsaHash },
    RsaPss { hash: RsaHash },
    MlDsa(MlDsaVariant),
}

#[derive(Debug, Clone, Copy)]
pub(crate) enum RsaHash {
    Sha256,
    Sha384,
    Sha512,
}

impl RsaHash {
    pub(crate) fn factory(self) -> HashFactory {
        match self {
            Self::Sha256 => EvpHash::new_sha256,
            Self::Sha384 => EvpHash::new_sha384,
            Self::Sha512 => EvpHash::new_sha512,
        }
    }

    pub(crate) const fn salt_len(self) -> usize {
        match self {
            Self::Sha256 => 32,
            Self::Sha384 => 48,
            Self::Sha512 => 64,
        }
    }
}

impl SignatureVerificationAlgorithm for CrownVerifyAlgorithm {
    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        self.public_key_alg_id
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        self.signature_alg_id
    }

    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        match self.kind {
            VerifyKind::Ecdsa { curve, digest } => {
                let key = EcdsaPublicKey::from_sec1_bytes(curve, public_key)
                    .map_err(|_| InvalidSignature)?;
                verify_ecdsa(&key, digest, message, signature)
            }
            VerifyKind::Ed25519 => {
                let pk = Ed25519PublicKey::from_slice(public_key).map_err(|_| InvalidSignature)?;
                verify_ed25519(&pk, message, signature)
            }
            VerifyKind::RsaPkcs1 { hash } => {
                let key = parse_and_validate_rsa_public_key(public_key).ok_or(InvalidSignature)?;
                verify_rsa_pkcs1(&key, hash, message, signature)
            }
            VerifyKind::RsaPss { hash } => {
                let key = parse_and_validate_rsa_public_key(public_key).ok_or(InvalidSignature)?;
                verify_rsa_pss(&key, hash, message, signature)
            }
            VerifyKind::MlDsa(variant) => {
                let pk = MlDsaPublicKey::from_bytes(variant, public_key)
                    .map_err(|_| InvalidSignature)?;
                verify_ml_dsa(&pk, message, signature)
            }
        }
    }
}

pub static ECDSA_P256_SHA256: &dyn SignatureVerificationAlgorithm = &CrownVerifyAlgorithm {
    public_key_alg_id: alg_id::ECDSA_P256,
    signature_alg_id: alg_id::ECDSA_SHA256,
    kind: VerifyKind::Ecdsa {
        curve: CurveId::P256,
        digest: DigestId::Sha256,
    },
};

pub static ECDSA_P256_SHA384: &dyn SignatureVerificationAlgorithm = &CrownVerifyAlgorithm {
    public_key_alg_id: alg_id::ECDSA_P256,
    signature_alg_id: alg_id::ECDSA_SHA384,
    kind: VerifyKind::Ecdsa {
        curve: CurveId::P256,
        digest: DigestId::Sha384,
    },
};

pub static ECDSA_P256_SHA512: &dyn SignatureVerificationAlgorithm = &CrownVerifyAlgorithm {
    public_key_alg_id: alg_id::ECDSA_P256,
    signature_alg_id: alg_id::ECDSA_SHA512,
    kind: VerifyKind::Ecdsa {
        curve: CurveId::P256,
        digest: DigestId::Sha512,
    },
};

pub static ECDSA_P384_SHA256: &dyn SignatureVerificationAlgorithm = &CrownVerifyAlgorithm {
    public_key_alg_id: alg_id::ECDSA_P384,
    signature_alg_id: alg_id::ECDSA_SHA256,
    kind: VerifyKind::Ecdsa {
        curve: CurveId::P384,
        digest: DigestId::Sha256,
    },
};

pub static ECDSA_P384_SHA384: &dyn SignatureVerificationAlgorithm = &CrownVerifyAlgorithm {
    public_key_alg_id: alg_id::ECDSA_P384,
    signature_alg_id: alg_id::ECDSA_SHA384,
    kind: VerifyKind::Ecdsa {
        curve: CurveId::P384,
        digest: DigestId::Sha384,
    },
};

pub static ECDSA_P384_SHA512: &dyn SignatureVerificationAlgorithm = &CrownVerifyAlgorithm {
    public_key_alg_id: alg_id::ECDSA_P384,
    signature_alg_id: alg_id::ECDSA_SHA512,
    kind: VerifyKind::Ecdsa {
        curve: CurveId::P384,
        digest: DigestId::Sha512,
    },
};

pub static ECDSA_P521_SHA256: &dyn SignatureVerificationAlgorithm = &CrownVerifyAlgorithm {
    public_key_alg_id: alg_id::ECDSA_P521,
    signature_alg_id: alg_id::ECDSA_SHA256,
    kind: VerifyKind::Ecdsa {
        curve: CurveId::P521,
        digest: DigestId::Sha256,
    },
};

pub static ECDSA_P521_SHA384: &dyn SignatureVerificationAlgorithm = &CrownVerifyAlgorithm {
    public_key_alg_id: alg_id::ECDSA_P521,
    signature_alg_id: alg_id::ECDSA_SHA384,
    kind: VerifyKind::Ecdsa {
        curve: CurveId::P521,
        digest: DigestId::Sha384,
    },
};

pub static ECDSA_P521_SHA512: &dyn SignatureVerificationAlgorithm = &CrownVerifyAlgorithm {
    public_key_alg_id: alg_id::ECDSA_P521,
    signature_alg_id: alg_id::ECDSA_SHA512,
    kind: VerifyKind::Ecdsa {
        curve: CurveId::P521,
        digest: DigestId::Sha512,
    },
};

pub static ED25519: &dyn SignatureVerificationAlgorithm = &CrownVerifyAlgorithm {
    public_key_alg_id: alg_id::ED25519,
    signature_alg_id: alg_id::ED25519,
    kind: VerifyKind::Ed25519,
};

pub static RSA_PSS_2048_8192_SHA256: &dyn SignatureVerificationAlgorithm = &CrownVerifyAlgorithm {
    public_key_alg_id: alg_id::RSA_ENCRYPTION,
    signature_alg_id: alg_id::RSA_PSS_SHA256,
    kind: VerifyKind::RsaPss {
        hash: RsaHash::Sha256,
    },
};

pub static RSA_PSS_2048_8192_SHA384: &dyn SignatureVerificationAlgorithm = &CrownVerifyAlgorithm {
    public_key_alg_id: alg_id::RSA_ENCRYPTION,
    signature_alg_id: alg_id::RSA_PSS_SHA384,
    kind: VerifyKind::RsaPss {
        hash: RsaHash::Sha384,
    },
};

pub static RSA_PSS_2048_8192_SHA512: &dyn SignatureVerificationAlgorithm = &CrownVerifyAlgorithm {
    public_key_alg_id: alg_id::RSA_ENCRYPTION,
    signature_alg_id: alg_id::RSA_PSS_SHA512,
    kind: VerifyKind::RsaPss {
        hash: RsaHash::Sha512,
    },
};

pub static RSA_PKCS1_2048_8192_SHA256: &dyn SignatureVerificationAlgorithm =
    &CrownVerifyAlgorithm {
        public_key_alg_id: alg_id::RSA_ENCRYPTION,
        signature_alg_id: alg_id::RSA_PKCS1_SHA256,
        kind: VerifyKind::RsaPkcs1 {
            hash: RsaHash::Sha256,
        },
    };

pub static RSA_PKCS1_2048_8192_SHA384: &dyn SignatureVerificationAlgorithm =
    &CrownVerifyAlgorithm {
        public_key_alg_id: alg_id::RSA_ENCRYPTION,
        signature_alg_id: alg_id::RSA_PKCS1_SHA384,
        kind: VerifyKind::RsaPkcs1 {
            hash: RsaHash::Sha384,
        },
    };

pub static RSA_PKCS1_2048_8192_SHA512: &dyn SignatureVerificationAlgorithm =
    &CrownVerifyAlgorithm {
        public_key_alg_id: alg_id::RSA_ENCRYPTION,
        signature_alg_id: alg_id::RSA_PKCS1_SHA512,
        kind: VerifyKind::RsaPkcs1 {
            hash: RsaHash::Sha512,
        },
    };

pub static RSA_PKCS1_2048_8192_SHA256_ABSENT_PARAMS: &dyn SignatureVerificationAlgorithm =
    &CrownVerifyAlgorithm {
        public_key_alg_id: alg_id::RSA_ENCRYPTION,
        signature_alg_id: RSA_PKCS1_SHA256_ABSENT_PARAMS_ID,
        kind: VerifyKind::RsaPkcs1 {
            hash: RsaHash::Sha256,
        },
    };

pub static RSA_PKCS1_2048_8192_SHA384_ABSENT_PARAMS: &dyn SignatureVerificationAlgorithm =
    &CrownVerifyAlgorithm {
        public_key_alg_id: alg_id::RSA_ENCRYPTION,
        signature_alg_id: RSA_PKCS1_SHA384_ABSENT_PARAMS_ID,
        kind: VerifyKind::RsaPkcs1 {
            hash: RsaHash::Sha384,
        },
    };

pub static RSA_PKCS1_2048_8192_SHA512_ABSENT_PARAMS: &dyn SignatureVerificationAlgorithm =
    &CrownVerifyAlgorithm {
        public_key_alg_id: alg_id::RSA_ENCRYPTION,
        signature_alg_id: RSA_PKCS1_SHA512_ABSENT_PARAMS_ID,
        kind: VerifyKind::RsaPkcs1 {
            hash: RsaHash::Sha512,
        },
    };

pub static ML_DSA_44: &dyn SignatureVerificationAlgorithm = &CrownVerifyAlgorithm {
    public_key_alg_id: alg_id::ML_DSA_44,
    signature_alg_id: alg_id::ML_DSA_44,
    kind: VerifyKind::MlDsa(MlDsaVariant::MlDsa44),
};

pub static ML_DSA_65: &dyn SignatureVerificationAlgorithm = &CrownVerifyAlgorithm {
    public_key_alg_id: alg_id::ML_DSA_65,
    signature_alg_id: alg_id::ML_DSA_65,
    kind: VerifyKind::MlDsa(MlDsaVariant::MlDsa65),
};

pub static ML_DSA_87: &dyn SignatureVerificationAlgorithm = &CrownVerifyAlgorithm {
    public_key_alg_id: alg_id::ML_DSA_87,
    signature_alg_id: alg_id::ML_DSA_87,
    kind: VerifyKind::MlDsa(MlDsaVariant::MlDsa87),
};

/// Bit length of a big-endian unsigned integer.
fn magnitude_bit_len(bytes: &[u8]) -> usize {
    let Some(start) = bytes.iter().position(|&byte| byte != 0) else {
        return 0;
    };
    let rest = &bytes[start..];
    (rest.len() - 1) * 8 + (8 - rest[0].leading_zeros() as usize)
}

fn rsa_exponent_acceptable(e: &[u8]) -> bool {
    let e_odd = e.last().is_some_and(|b| b & 1 == 1);
    let e_trimmed = match e.iter().position(|&b| b != 0) {
        Some(i) => &e[i..],
        None => &[],
    };
    let e_ge_3 = e_trimmed.len() > 1 || e_trimmed.first().is_some_and(|&b| b >= 3);
    e_odd && e_ge_3 && magnitude_bit_len(e) <= 33
}

/// Reject RSA keys that make verification expensive (modulus above 8192 bits
/// or a huge public exponent) without applying the minimum modulus size.
pub(crate) fn rsa_public_key_within_dos_caps(key: &RsaPublicKey) -> bool {
    let n = key.n();
    let n_odd = n.last().is_some_and(|b| b & 1 == 1);
    key.bit_len() <= MAX_RSA_BITS && n_odd && rsa_exponent_acceptable(&key.e())
}

/// Enforce rustls-webpki / BoringSSL RSA key policy: odd modulus in
/// `[2048, 8192]` bits, odd public exponent `>= 3`, and `e.bit_len() <= 33`.
pub(crate) fn validate_rsa_public_key(key: &RsaPublicKey) -> bool {
    key.bit_len() >= MIN_RSA_BITS && rsa_public_key_within_dos_caps(key)
}

fn parse_and_validate_rsa_public_key(der: &[u8]) -> Option<RsaPublicKey> {
    let mut reader = Reader::new(der);
    let mut seq = reader.read_sequence().ok()?;
    let n = read_strict_positive_integer(&mut seq)?;
    let e = read_strict_positive_integer(&mut seq)?;
    seq.expect_end().ok()?;
    reader.expect_end().ok()?;

    let key = RsaPublicKey::from_components(n, e).ok()?;
    if !validate_rsa_public_key(&key) {
        return None;
    }
    Some(key)
}

pub(crate) fn verify_rsa_pkcs1(
    key: &RsaPublicKey,
    hash: RsaHash,
    message: &[u8],
    signature: &[u8],
) -> Result<(), InvalidSignature> {
    if !validate_rsa_public_key(key) {
        return Err(InvalidSignature);
    }
    key.verify_pkcs1v15(hash.factory(), message, signature)
        .map_err(|_| InvalidSignature)
}

pub(crate) fn verify_rsa_pss(
    key: &RsaPublicKey,
    hash: RsaHash,
    message: &[u8],
    signature: &[u8],
) -> Result<(), InvalidSignature> {
    if !validate_rsa_public_key(key) {
        return Err(InvalidSignature);
    }
    key.verify_pss(hash.factory(), message, signature, hash.salt_len())
        .map_err(|_| InvalidSignature)
}

pub(crate) fn verify_ed25519(
    pk: &Ed25519PublicKey,
    message: &[u8],
    signature: &[u8],
) -> Result<(), InvalidSignature> {
    let sig = Ed25519Signature::from_slice(signature).map_err(|_| InvalidSignature)?;
    pk.verify_strict(message, &sig)
        .map_err(|_| InvalidSignature)
}

pub(crate) fn verify_ecdsa(
    key: &EcdsaPublicKey,
    digest: DigestId,
    message: &[u8],
    signature: &[u8],
) -> Result<(), InvalidSignature> {
    let sig = EcdsaSignature::from_der(signature).map_err(|_| InvalidSignature)?;
    key.verify(digest, message, &sig)
        .map_err(|_| InvalidSignature)
}

pub(crate) fn verify_ml_dsa(
    pk: &MlDsaPublicKey,
    message: &[u8],
    signature: &[u8],
) -> Result<(), InvalidSignature> {
    pk.verify(message, b"", signature)
        .map_err(|_| InvalidSignature)
}

/// Strictly read a canonical DER positive INTEGER (rejecting negative values,
/// zero, and non-minimal leading zero octets).
fn read_strict_positive_integer<'a>(reader: &mut Reader<'a>) -> Option<&'a [u8]> {
    let content = reader.read_expected(der::INTEGER).ok()?;
    match content {
        [] | [0] => None,
        [0, next, ..] if next & 0x80 == 0 => None,
        [0, rest @ ..] => Some(rest),
        [first, ..] if first & 0x80 != 0 => None,
        _ => Some(content),
    }
}

#[cfg(test)]
mod tests {
    use alloc::collections::BTreeSet;

    use crown::ecdsa::EcdsaPrivateKey;
    use crown::ed25519::Ed25519PrivateKey;
    use crown::error::CryptoResult;
    use crown::ml_dsa::MlDsaPrivateKey;
    use crown::rng::CryptoRng;
    use crown::rsa::{der as rsa_der, RsaPrivateKey};

    use super::*;

    struct TestRng(u64);

    impl TestRng {
        const fn new(seed: u64) -> Self {
            Self(seed)
        }

        fn next_u64(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        }
    }

    impl CryptoRng for TestRng {
        fn try_fill_bytes(&mut self, out: &mut [u8]) -> CryptoResult<()> {
            for chunk in out.chunks_mut(8) {
                let bytes = self.next_u64().to_le_bytes();
                chunk.copy_from_slice(&bytes[..chunk.len()]);
            }
            Ok(())
        }
    }

    #[test]
    fn supported_sig_algs_has_no_duplicates_and_mapping_is_consistent() {
        let unique: BTreeSet<_> = SUPPORTED_SIG_ALGS
            .all
            .iter()
            .map(|alg| {
                (
                    alg.public_key_alg_id().as_ref().to_vec(),
                    alg.signature_alg_id().as_ref().to_vec(),
                )
            })
            .collect();
        assert_eq!(unique.len(), SUPPORTED_SIG_ALGS.all.len());

        for &(_, algs) in SUPPORTED_SIG_ALGS.mapping {
            assert!(!algs.is_empty());
            for alg in algs {
                let key = (
                    alg.public_key_alg_id().as_ref().to_vec(),
                    alg.signature_alg_id().as_ref().to_vec(),
                );
                assert!(unique.contains(&key));
            }
        }
    }

    #[test]
    fn rejects_rsa_keys_under_2048_bits_and_bad_policy_params() {
        let mut rng = TestRng::new(0x5253_4131);
        let weak_sk = RsaPrivateKey::generate(1024, 65537, &mut rng).unwrap();
        let msg = b"weak rsa key must be rejected";
        let sig_pkcs1 = weak_sk
            .sign_pkcs1v15_blinded(EvpHash::new_sha256, msg, &mut rng)
            .unwrap();
        let sig_pss = weak_sk
            .sign_pss(EvpHash::new_sha256, msg, 32, &mut rng)
            .unwrap();

        // Confirm the signatures themselves are valid so rejection is due to policy.
        weak_sk
            .public()
            .verify_pkcs1v15(EvpHash::new_sha256, msg, &sig_pkcs1)
            .unwrap();
        weak_sk
            .public()
            .verify_pss(EvpHash::new_sha256, msg, &sig_pss, 32)
            .unwrap();

        let pub_der = rsa_der::rsa_public_key_der(&weak_sk.public().n(), &weak_sk.public().e());
        assert!(matches!(
            RSA_PKCS1_2048_8192_SHA256.verify_signature(&pub_der, msg, &sig_pkcs1),
            Err(InvalidSignature)
        ));
        assert!(matches!(
            RSA_PSS_2048_8192_SHA256.verify_signature(&pub_der, msg, &sig_pss),
            Err(InvalidSignature)
        ));

        // Policy boundaries: even modulus, e = 1, e = 2, and >8192-bit modulus.
        let mut odd_2048 = alloc::vec![0u8; 256];
        odd_2048[0] = 0x80;
        odd_2048[255] = 0x01;
        let mut even_2048 = odd_2048.clone();
        even_2048[255] = 0x00;
        assert!(validate_rsa_public_key(
            &RsaPublicKey::from_components(&odd_2048, &[0x01, 0x00, 0x01]).unwrap()
        ));
        // Even modulus and e < 3 are rejected at RsaPublicKey construction AND
        // rejected when parsed from raw RSAPublicKey DER by verify_signature.
        for (bad_n, bad_e) in [
            (&even_2048[..], &[0x01, 0x00, 0x01][..]),
            (&odd_2048[..], &[0x01][..]),
            (&odd_2048[..], &[0x02][..]),
        ] {
            assert!(RsaPublicKey::from_components(bad_n, bad_e).is_err());
            let bad_der = rsa_der::rsa_public_key_der(bad_n, bad_e);
            assert!(matches!(
                RSA_PKCS1_2048_8192_SHA256.verify_signature(&bad_der, msg, &sig_pkcs1),
                Err(InvalidSignature)
            ));
        }

        let mut oversize = alloc::vec![0u8; 1025]; // 8193 bits
        oversize[0] = 0x01;
        oversize[1024] = 0x01;
        assert!(!validate_rsa_public_key(
            &RsaPublicKey::from_components(&oversize, &[0x01, 0x00, 0x01]).unwrap()
        ));
    }

    #[test]
    fn compressed_ec_point_both_parities_and_tamper_rejection() {
        let mut rng = TestRng::new(0x4543_4453);
        let msg = b"compressed sec1 ec point";

        let curves = [
            (CurveId::P256, DigestId::Sha256, ECDSA_P256_SHA256),
            (CurveId::P384, DigestId::Sha384, ECDSA_P384_SHA384),
            (CurveId::P521, DigestId::Sha512, ECDSA_P521_SHA512),
        ];
        let mut valid_samples = alloc::vec::Vec::with_capacity(curves.len());

        for (curve_id, digest, alg) in curves {
            let field_len = curve_id.field_bytes();
            let mut seen = [false; 2];
            let mut sample: Option<(alloc::vec::Vec<u8>, alloc::vec::Vec<u8>)> = None;

            for k in 1u8..32 {
                let sk = EcdsaPrivateKey::from_bytes(curve_id, &[k]).unwrap();
                let uncompressed = sk.public_key().to_sec1_bytes();
                let y_is_odd = uncompressed[uncompressed.len() - 1] & 1 == 1;
                let parity = usize::from(y_is_odd);
                if seen[parity] {
                    continue;
                }
                seen[parity] = true;

                let mut compressed = alloc::vec![if y_is_odd { 0x03 } else { 0x02 }];
                compressed.extend_from_slice(&uncompressed[1..1 + field_len]);

                let sig = sk.sign(digest, msg, &mut rng).unwrap().to_der();

                assert!(alg.verify_signature(&compressed, msg, &sig).is_ok());
                if sample.is_none() {
                    sample = Some((compressed.clone(), sig.clone()));
                }

                // Flipped parity bit -> wrong y -> rejected.
                let mut flipped_parity = compressed.clone();
                flipped_parity[0] ^= 0x01;
                assert!(matches!(
                    alg.verify_signature(&flipped_parity, msg, &sig),
                    Err(InvalidSignature)
                ));

                // Tampered message & tampered signature -> rejected.
                assert!(matches!(
                    alg.verify_signature(&compressed, b"tampered", &sig),
                    Err(InvalidSignature)
                ));
                let mut bad_sig = sig;
                *bad_sig.last_mut().unwrap() ^= 0x01;
                assert!(matches!(
                    alg.verify_signature(&compressed, msg, &bad_sig),
                    Err(InvalidSignature)
                ));
            }
            assert_eq!(seen, [true, true]);

            let (compressed, sig) = sample.expect("valid compressed sample");
            // Malformed compressed SEC1 inputs: empty, infinity, truncated,
            // trailing byte, and non-canonical x >= p for both parities.
            let truncated = &compressed[..compressed.len() - 1];
            let mut trailing = compressed.clone();
            trailing.push(0x00);
            let mut non_canon_even = alloc::vec![0xffu8; 1 + field_len];
            non_canon_even[0] = 0x02;
            let mut non_canon_odd = alloc::vec![0xffu8; 1 + field_len];
            non_canon_odd[0] = 0x03;

            for bad_pk in [
                &[][..],
                &[0x00][..],
                truncated,
                &trailing,
                &non_canon_even,
                &non_canon_odd,
            ] {
                assert!(matches!(
                    alg.verify_signature(bad_pk, msg, &sig),
                    Err(InvalidSignature)
                ));
            }
            valid_samples.push((alg, compressed, sig));
        }

        // Cross-curve compressed key rejection.
        for i in 0..valid_samples.len() {
            let (alg, _, ref sig) = valid_samples[i];
            let (_, ref other_compressed, ref other_sig) =
                valid_samples[(i + 1) % valid_samples.len()];
            assert!(matches!(
                alg.verify_signature(other_compressed, msg, sig),
                Err(InvalidSignature)
            ));
            assert!(matches!(
                alg.verify_signature(other_compressed, msg, other_sig),
                Err(InvalidSignature)
            ));
        }
    }

    #[test]
    fn strict_der_ecdsa_and_ed25519_mldsa_tamper_rejection() {
        let seed = [0x42u8; 32];
        let msg = b"verify tamper rejection";

        // ECDSA P-256 strict DER rejection through SignatureVerificationAlgorithm:
        // verify a genuinely valid DER signature, reject trailing 0x00 on it, and
        // reject r == 0, negative r, non-minimal leading 0x00, and trailing data.
        let ec_sk = EcdsaPrivateKey::from_bytes(CurveId::P256, &seed).unwrap();
        let ec_pk = ec_sk.public_key().to_sec1_bytes();
        let valid_der = ec_sk
            .sign_deterministic(DigestId::Sha256, msg)
            .unwrap()
            .to_der();
        assert!(ECDSA_P256_SHA256
            .verify_signature(&ec_pk, msg, &valid_der)
            .is_ok());

        let mut valid_with_trailing = valid_der.clone();
        valid_with_trailing.push(0x00);
        assert!(matches!(
            ECDSA_P256_SHA256.verify_signature(&ec_pk, msg, &valid_with_trailing),
            Err(InvalidSignature)
        ));

        for bad_sig in [
            &[0x30, 0x06, 0x02, 0x01, 0x00, 0x02, 0x01, 0x01][..],
            &[0x30, 0x06, 0x02, 0x01, 0x80, 0x02, 0x01, 0x01][..],
            &[0x30, 0x07, 0x02, 0x02, 0x00, 0x7f, 0x02, 0x01, 0x01][..],
            &[0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01, 0x00][..],
        ] {
            assert!(matches!(
                ECDSA_P256_SHA256.verify_signature(&ec_pk, msg, bad_sig),
                Err(InvalidSignature)
            ));
        }

        // Ed25519 valid + tampered signature + wrong message + wrong key.
        let sk = Ed25519PrivateKey::from_bytes(seed);
        let pk = sk.public_key();
        let other_pk = Ed25519PrivateKey::from_bytes([0x43u8; 32]).public_key();
        let sig = sk.sign(msg);
        assert!(ED25519
            .verify_signature(pk.as_bytes(), msg, sig.as_bytes())
            .is_ok());
        assert!(matches!(
            ED25519.verify_signature(pk.as_bytes(), b"wrong", sig.as_bytes()),
            Err(InvalidSignature)
        ));
        assert!(matches!(
            ED25519.verify_signature(other_pk.as_bytes(), msg, sig.as_bytes()),
            Err(InvalidSignature)
        ));
        let mut bad_sig = sig.to_bytes();
        bad_sig[0] ^= 0x80;
        assert!(matches!(
            ED25519.verify_signature(pk.as_bytes(), msg, &bad_sig),
            Err(InvalidSignature)
        ));
        // Small-order (identity) Ed25519 public key must be rejected by strict verification.
        let mut id_point = [0u8; 32];
        id_point[0] = 1;
        let mut forged_small_order_sig = [0u8; 64];
        forged_small_order_sig[0] = 1;
        assert!(matches!(
            ED25519.verify_signature(&id_point, msg, &forged_small_order_sig),
            Err(InvalidSignature)
        ));

        // ML-DSA-44 / 65 / 87 valid + tampered signature + wrong message.
        for (variant, alg) in [
            (MlDsaVariant::MlDsa44, ML_DSA_44),
            (MlDsaVariant::MlDsa65, ML_DSA_65),
            (MlDsaVariant::MlDsa87, ML_DSA_87),
        ] {
            let sk = MlDsaPrivateKey::from_seed(variant, &seed).unwrap();
            let pk = sk.public_key();
            let pk_bytes = pk.to_bytes();
            let mut sig = sk.sign(msg, b"", None).unwrap();
            assert!(alg.verify_signature(&pk_bytes, msg, &sig).is_ok());
            assert!(matches!(
                alg.verify_signature(&pk_bytes, b"wrong", &sig),
                Err(InvalidSignature)
            ));
            sig[0] ^= 0x01;
            assert!(matches!(
                alg.verify_signature(&pk_bytes, msg, &sig),
                Err(InvalidSignature)
            ));
        }
    }
}
