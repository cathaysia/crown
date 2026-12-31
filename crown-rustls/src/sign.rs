//! Private signing keys backed by `crown`.

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::{self, Debug, Formatter};

use crown::ecdsa::{CurveId, DigestId, EcdsaPrivateKey, EcdsaPublicKey};
use crown::ed25519::{Ed25519PrivateKey, Ed25519PublicKey};
use crown::envelope::{EvpHash, HashFactory};
use crown::error::CryptoError;
use crown::ml_dsa::{MlDsaPrivateKey, MlDsaVariant};
use crown::pki::asn1::der::{self, Reader};
use crown::pki::asn1::oid;
use crown::rng::{fill_os_random, OsRng};
use crown::rsa::{der as rsa_der, RsaPrivateKey};
use crown::x509::{PrivateKey, PrivateKeyInfo};
use rustls::crypto::GetRandomFailed;
use rustls::sign::{public_key_to_spki, Signer, SigningKey};
use rustls::{Error, SignatureAlgorithm, SignatureScheme};
use rustls_pki_types::{
    alg_id, AlgorithmIdentifier, PrivateKeyDer, PrivatePkcs1KeyDer, PrivatePkcs8KeyDer,
    PrivateSec1KeyDer, SubjectPublicKeyInfoDer,
};
use zeroize::Zeroizing;

use crate::verify_alg::validate_rsa_public_key;

/// Parse `der` as any supported private key type (PKCS#8, SEC1, or PKCS#1).
pub fn any_supported_type(der: &PrivateKeyDer<'_>) -> Result<Arc<dyn SigningKey>, Error> {
    match der {
        PrivateKeyDer::Pkcs8(pkcs8) => load_pkcs8(pkcs8),
        PrivateKeyDer::Pkcs1(pkcs1) => Ok(Arc::new(RsaSigningKey::from_pkcs1(pkcs1)?)),
        PrivateKeyDer::Sec1(sec1) => Ok(Arc::new(EcdsaSigningKey::from_sec1(sec1)?)),
        _ => Err(Error::General("unsupported private key DER format".into())),
    }
}

/// Parse `der` as an ECDSA signing key (PKCS#8 or SEC1).
pub fn any_ecdsa_type(der: &PrivateKeyDer<'_>) -> Result<Arc<dyn SigningKey>, Error> {
    match der {
        PrivateKeyDer::Sec1(sec1) => Ok(Arc::new(EcdsaSigningKey::from_sec1(sec1)?)),
        PrivateKeyDer::Pkcs8(pkcs8) => {
            let info = PrivateKeyInfo::parse(pkcs8.secret_pkcs8_der())
                .map_err(|_| Error::General("failed to parse PKCS#8 private key".into()))?;
            let key = info
                .decode()
                .map_err(|_| Error::General("failed to decode PKCS#8 private key".into()))?;
            match key {
                PrivateKey::Ec(ec) => Ok(Arc::new(EcdsaSigningKey::new(ec)?)),
                _ => Err(Error::General(
                    "PKCS#8 private key is not an ECDSA key".into(),
                )),
            }
        }
        _ => Err(Error::General(
            "failed to parse ECDSA private key as PKCS#8 or SEC1".into(),
        )),
    }
}

/// Parse `der` as an Ed25519 signing key (PKCS#8).
pub fn any_eddsa_type(der: &PrivatePkcs8KeyDer<'_>) -> Result<Arc<dyn SigningKey>, Error> {
    let info = PrivateKeyInfo::parse(der.secret_pkcs8_der())
        .map_err(|_| Error::General("failed to parse PKCS#8 Ed25519 key".into()))?;
    let key = info
        .decode()
        .map_err(|_| Error::General("failed to decode PKCS#8 Ed25519 key".into()))?;
    match key {
        PrivateKey::Ed25519(ed) => Ok(Arc::new(Ed25519SigningKey::new(ed))),
        _ => Err(Error::General(
            "PKCS#8 private key is not an Ed25519 key".into(),
        )),
    }
}

fn load_pkcs8(der: &PrivatePkcs8KeyDer<'_>) -> Result<Arc<dyn SigningKey>, Error> {
    let info = PrivateKeyInfo::parse(der.secret_pkcs8_der())
        .map_err(|_| Error::General("failed to parse PKCS#8 private key".into()))?;
    let key = info
        .decode()
        .map_err(|_| Error::General("failed to decode PKCS#8 private key".into()))?;

    match key {
        PrivateKey::Rsa(rsa) => Ok(Arc::new(RsaSigningKey::from_rsa(rsa)?)),
        PrivateKey::Ec(ec) => Ok(Arc::new(EcdsaSigningKey::new(ec)?)),
        PrivateKey::Ed25519(ed) => Ok(Arc::new(Ed25519SigningKey::new(ed))),
        PrivateKey::MlDsa(sk) => Ok(Arc::new(MlDsaSigningKey::new(sk))),
        _ => Err(Error::General(
            "unsupported PKCS#8 private key algorithm for TLS".into(),
        )),
    }
}

#[derive(Clone, Copy)]
enum RsaScheme {
    PssSha512,
    PssSha384,
    PssSha256,
    Pkcs1Sha512,
    Pkcs1Sha384,
    Pkcs1Sha256,
}

impl RsaScheme {
    const fn to_signature_scheme(self) -> SignatureScheme {
        match self {
            Self::PssSha512 => SignatureScheme::RSA_PSS_SHA512,
            Self::PssSha384 => SignatureScheme::RSA_PSS_SHA384,
            Self::PssSha256 => SignatureScheme::RSA_PSS_SHA256,
            Self::Pkcs1Sha512 => SignatureScheme::RSA_PKCS1_SHA512,
            Self::Pkcs1Sha384 => SignatureScheme::RSA_PKCS1_SHA384,
            Self::Pkcs1Sha256 => SignatureScheme::RSA_PKCS1_SHA256,
        }
    }
}

static ALL_RSA_SCHEMES: &[RsaScheme] = &[
    RsaScheme::PssSha512,
    RsaScheme::PssSha384,
    RsaScheme::PssSha256,
    RsaScheme::Pkcs1Sha512,
    RsaScheme::Pkcs1Sha384,
    RsaScheme::Pkcs1Sha256,
];

struct RsaSigningKey {
    key: Arc<RsaPrivateKey>,
}

impl RsaSigningKey {
    fn from_rsa(rsa: RsaPrivateKey) -> Result<Self, Error> {
        if !validate_rsa_public_key(rsa.public()) {
            return Err(Error::General(
                "RSA private key modulus size must be between 2048 and 8192 bits".into(),
            ));
        }
        Ok(Self { key: Arc::new(rsa) })
    }

    fn from_pkcs1(der: &PrivatePkcs1KeyDer<'_>) -> Result<Self, Error> {
        let mut reader = Reader::new(der.secret_pkcs1_der());
        let mut seq = reader
            .read_sequence()
            .map_err(|_| Error::General("failed to parse PKCS#1 RSA private key".into()))?;
        let version = seq
            .read_integer_i64()
            .map_err(|_| Error::General("invalid PKCS#1 RSA key version".into()))?;
        if version != 0 {
            return Err(Error::General("unsupported PKCS#1 RSA key version".into()));
        }

        let n = seq
            .read_integer()
            .map_err(|_| Error::General("invalid PKCS#1 RSA modulus".into()))?;
        let e = seq
            .read_integer()
            .map_err(|_| Error::General("invalid PKCS#1 RSA public exponent".into()))?;
        let d = seq
            .read_integer()
            .map_err(|_| Error::General("invalid PKCS#1 RSA private exponent".into()))?;
        let p = seq
            .read_integer()
            .map_err(|_| Error::General("invalid PKCS#1 RSA prime1".into()))?;
        let q = seq
            .read_integer()
            .map_err(|_| Error::General("invalid PKCS#1 RSA prime2".into()))?;
        let dp = seq
            .read_integer()
            .map_err(|_| Error::General("invalid PKCS#1 RSA exponent1".into()))?;
        let dq = seq
            .read_integer()
            .map_err(|_| Error::General("invalid PKCS#1 RSA exponent2".into()))?;
        let qinv = seq
            .read_integer()
            .map_err(|_| Error::General("invalid PKCS#1 RSA coefficient".into()))?;
        seq.expect_end()
            .map_err(|_| Error::General("trailing data in PKCS#1 RSA private key".into()))?;
        reader
            .expect_end()
            .map_err(|_| Error::General("trailing data after PKCS#1 RSA private key".into()))?;

        if !crown::x509::keys::rsa_crt_components_consistent(n, e, d, p, q, dp, dq, qinv) {
            return Err(Error::General(
                "inconsistent PKCS#1 RSA CRT components".into(),
            ));
        }
        let rsa = RsaPrivateKey::from_components(
            n,
            e,
            d,
            Some(p),
            Some(q),
            Some(dp),
            Some(dq),
            Some(qinv),
        )
        .map_err(|_| Error::General("invalid PKCS#1 RSA private key components".into()))?;

        Self::from_rsa(rsa)
    }
}

impl SigningKey for RsaSigningKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        ALL_RSA_SCHEMES
            .iter()
            .find(|scheme| offered.contains(&scheme.to_signature_scheme()))
            .map(|&scheme| {
                Box::new(RsaSigner {
                    key: self.key.clone(),
                    scheme,
                }) as Box<dyn Signer>
            })
    }

    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        let pub_der = rsa_der::rsa_public_key_der(&self.key.public().n(), &self.key.public().e());
        Some(public_key_to_spki(&alg_id::RSA_ENCRYPTION, pub_der))
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::RSA
    }
}

impl Debug for RsaSigningKey {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("RsaSigningKey")
            .field("algorithm", &self.algorithm())
            .finish()
    }
}

struct RsaSigner {
    key: Arc<RsaPrivateKey>,
    scheme: RsaScheme,
}

impl Signer for RsaSigner {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        let res = match self.scheme {
            RsaScheme::PssSha256 => {
                self.key
                    .sign_pss(EvpHash::new_sha256 as HashFactory, message, 32, &mut OsRng)
            }
            RsaScheme::PssSha384 => {
                self.key
                    .sign_pss(EvpHash::new_sha384 as HashFactory, message, 48, &mut OsRng)
            }
            RsaScheme::PssSha512 => {
                self.key
                    .sign_pss(EvpHash::new_sha512 as HashFactory, message, 64, &mut OsRng)
            }
            RsaScheme::Pkcs1Sha256 => self.key.sign_pkcs1v15_blinded(
                EvpHash::new_sha256 as HashFactory,
                message,
                &mut OsRng,
            ),
            RsaScheme::Pkcs1Sha384 => self.key.sign_pkcs1v15_blinded(
                EvpHash::new_sha384 as HashFactory,
                message,
                &mut OsRng,
            ),
            RsaScheme::Pkcs1Sha512 => self.key.sign_pkcs1v15_blinded(
                EvpHash::new_sha512 as HashFactory,
                message,
                &mut OsRng,
            ),
        };
        res.map_err(|err| match err {
            CryptoError::RngError => GetRandomFailed.into(),
            _ => Error::General("RSA signing failed".into()),
        })
    }

    fn scheme(&self) -> SignatureScheme {
        self.scheme.to_signature_scheme()
    }
}

impl Debug for RsaSigner {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("RsaSigner")
            .field("scheme", &self.scheme())
            .finish()
    }
}

struct EcdsaSigningKey {
    key: Arc<EcdsaPrivateKey>,
    scheme: SignatureScheme,
    public_key_bytes: Vec<u8>,
}

impl EcdsaSigningKey {
    fn new(key: EcdsaPrivateKey) -> Result<Self, Error> {
        let scheme = match key.curve() {
            CurveId::P256 => SignatureScheme::ECDSA_NISTP256_SHA256,
            CurveId::P384 => SignatureScheme::ECDSA_NISTP384_SHA384,
            CurveId::P521 => SignatureScheme::ECDSA_NISTP521_SHA512,
            _ => return Err(Error::General("unsupported ECDSA curve".into())),
        };
        let public_key_bytes = key.public_key().to_sec1_bytes();

        Ok(Self {
            key: Arc::new(key),
            scheme,
            public_key_bytes,
        })
    }

    /// Parse RFC 5915 `ECPrivateKey` (SEC1).
    fn from_sec1(der: &PrivateSec1KeyDer<'_>) -> Result<Self, Error> {
        let mut reader = Reader::new(der.secret_sec1_der());
        let mut seq = reader
            .read_sequence()
            .map_err(|_| Error::General("failed to parse SEC1 EC private key".into()))?;
        let version = seq
            .read_integer_i64()
            .map_err(|_| Error::General("invalid SEC1 EC key version".into()))?;
        if version != 1 {
            return Err(Error::General("unsupported SEC1 EC key version".into()));
        }

        let raw_scalar = seq
            .read_octet_string()
            .map_err(|_| Error::General("missing SEC1 EC private key octets".into()))?;
        let mut curve_opt: Option<CurveId> = None;
        let mut embedded_pub: Option<&[u8]> = None;

        while !seq.is_empty() {
            let tag = seq
                .peek_tag()
                .map_err(|_| Error::General("invalid SEC1 EC private key field".into()))?;
            match (tag.class, tag.number) {
                (der::Class::ContextSpecific, 0) => {
                    let mut inner = seq
                        .read_explicit(0)
                        .map_err(|_| Error::General("invalid SEC1 curve parameters".into()))?;
                    let curve_oid = inner
                        .read_oid()
                        .map_err(|_| Error::General("invalid SEC1 curve OID".into()))?;
                    inner
                        .expect_end()
                        .map_err(|_| Error::General("trailing data in SEC1 parameters".into()))?;
                    curve_opt =
                        Some(curve_from_oid(&curve_oid).ok_or_else(|| {
                            Error::General("unsupported SEC1 elliptic curve".into())
                        })?);
                }
                (der::Class::ContextSpecific, 1) => {
                    let mut inner = seq
                        .read_explicit(1)
                        .map_err(|_| Error::General("invalid SEC1 public key field".into()))?;
                    embedded_pub = Some(
                        inner
                            .read_bit_string_bytes()
                            .map_err(|_| Error::General("invalid SEC1 public key".into()))?,
                    );
                    inner
                        .expect_end()
                        .map_err(|_| Error::General("trailing data in SEC1 public key".into()))?;
                }
                _ => {
                    return Err(Error::General(
                        "unexpected field in SEC1 EC private key".into(),
                    ));
                }
            }
        }
        reader
            .expect_end()
            .map_err(|_| Error::General("trailing data after SEC1 EC private key".into()))?;

        let curve = match curve_opt {
            Some(c) => c,
            None => match raw_scalar.len() {
                32 => CurveId::P256,
                48 => CurveId::P384,
                66 => CurveId::P521,
                _ => {
                    return Err(Error::General(
                        "cannot determine SEC1 EC curve from key length".into(),
                    ));
                }
            },
        };

        let private = EcdsaPrivateKey::from_bytes(curve, raw_scalar)
            .map_err(|_| Error::General("ECDSA private scalar out of range".into()))?;
        let key = Self::new(private)?;
        if let Some(pub_bytes) = embedded_pub {
            let parsed = EcdsaPublicKey::from_sec1_bytes(curve, pub_bytes)
                .map_err(|_| Error::General("invalid SEC1 embedded public key".into()))?;
            if parsed.to_sec1_bytes() != key.public_key_bytes {
                return Err(Error::General(
                    "SEC1 public key does not match private scalar".into(),
                ));
            }
        }

        Ok(key)
    }
}

fn curve_from_oid(oid: &oid::ObjectIdentifier) -> Option<CurveId> {
    if oid.matches(oid::OID_SECP256R1) {
        Some(CurveId::P256)
    } else if oid.matches(oid::OID_SECP384R1) {
        Some(CurveId::P384)
    } else if oid.matches(oid::OID_SECP521R1) {
        Some(CurveId::P521)
    } else {
        None
    }
}

impl SigningKey for EcdsaSigningKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        if offered.contains(&self.scheme) {
            Some(Box::new(EcdsaSigner {
                key: self.key.clone(),
                scheme: self.scheme,
            }))
        } else {
            None
        }
    }

    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        let id = match self.key.curve() {
            CurveId::P256 => alg_id::ECDSA_P256,
            CurveId::P384 => alg_id::ECDSA_P384,
            CurveId::P521 => alg_id::ECDSA_P521,
            _ => return None,
        };
        Some(public_key_to_spki(&id, &self.public_key_bytes))
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::ECDSA
    }
}

impl Debug for EcdsaSigningKey {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("EcdsaSigningKey")
            .field("algorithm", &self.algorithm())
            .field("scheme", &self.scheme)
            .finish()
    }
}

struct EcdsaSigner {
    key: Arc<EcdsaPrivateKey>,
    scheme: SignatureScheme,
}

impl Signer for EcdsaSigner {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        let digest = match self.key.curve() {
            CurveId::P256 => DigestId::Sha256,
            CurveId::P384 => DigestId::Sha384,
            CurveId::P521 => DigestId::Sha512,
            _ => return Err(Error::General("unsupported ECDSA curve".into())),
        };
        let sig = self
            .key
            .sign(digest, message, &mut OsRng)
            .map_err(|err| match err {
                CryptoError::RngError => GetRandomFailed.into(),
                _ => Error::General("ECDSA signing failed".into()),
            })?;
        Ok(sig.to_der())
    }

    fn scheme(&self) -> SignatureScheme {
        self.scheme
    }
}

impl Debug for EcdsaSigner {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("EcdsaSigner")
            .field("scheme", &self.scheme)
            .finish()
    }
}

struct Ed25519SigningKey {
    key: Arc<Ed25519PrivateKey>,
    public_key: Ed25519PublicKey,
}

impl Ed25519SigningKey {
    fn new(key: Ed25519PrivateKey) -> Self {
        let public_key = key.public_key();
        Self {
            key: Arc::new(key),
            public_key,
        }
    }
}

impl SigningKey for Ed25519SigningKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        if offered.contains(&SignatureScheme::ED25519) {
            Some(Box::new(Ed25519Signer {
                key: self.key.clone(),
            }))
        } else {
            None
        }
    }

    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        Some(public_key_to_spki(
            &alg_id::ED25519,
            self.public_key.as_bytes().as_slice(),
        ))
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::ED25519
    }
}

impl Debug for Ed25519SigningKey {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ed25519SigningKey")
            .field("algorithm", &self.algorithm())
            .finish()
    }
}

struct Ed25519Signer {
    key: Arc<Ed25519PrivateKey>,
}

impl Signer for Ed25519Signer {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        Ok(self.key.sign(message).as_bytes().to_vec())
    }

    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::ED25519
    }
}

impl Debug for Ed25519Signer {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ed25519Signer")
            .field("scheme", &SignatureScheme::ED25519)
            .finish()
    }
}

struct MlDsaSigningKey {
    key: Arc<MlDsaPrivateKey>,
    public_key_bytes: Vec<u8>,
}

impl MlDsaSigningKey {
    fn new(key: MlDsaPrivateKey) -> Self {
        let public_key_bytes = key.public_key().to_bytes();
        Self {
            key: Arc::new(key),
            public_key_bytes,
        }
    }

    fn scheme(variant: MlDsaVariant) -> Option<SignatureScheme> {
        Some(match variant {
            MlDsaVariant::MlDsa44 => SignatureScheme::ML_DSA_44,
            MlDsaVariant::MlDsa65 => SignatureScheme::ML_DSA_65,
            MlDsaVariant::MlDsa87 => SignatureScheme::ML_DSA_87,
            _ => return None,
        })
    }

    fn alg_id(variant: MlDsaVariant) -> Option<AlgorithmIdentifier> {
        Some(match variant {
            MlDsaVariant::MlDsa44 => alg_id::ML_DSA_44,
            MlDsaVariant::MlDsa65 => alg_id::ML_DSA_65,
            MlDsaVariant::MlDsa87 => alg_id::ML_DSA_87,
            _ => return None,
        })
    }
}

impl SigningKey for MlDsaSigningKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        let scheme = Self::scheme(self.key.variant())?;
        if offered.contains(&scheme) {
            Some(Box::new(MlDsaSigner {
                key: self.key.clone(),
                scheme,
            }))
        } else {
            None
        }
    }

    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        let alg_id = Self::alg_id(self.key.variant())?;
        Some(public_key_to_spki(&alg_id, &self.public_key_bytes))
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::Unknown(0)
    }
}

impl Debug for MlDsaSigningKey {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("MlDsaSigningKey")
            .field("scheme", &Self::scheme(self.key.variant()))
            .finish()
    }
}

struct MlDsaSigner {
    key: Arc<MlDsaPrivateKey>,
    scheme: SignatureScheme,
}

impl Signer for MlDsaSigner {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        let mut rnd = Zeroizing::new([0u8; 32]);
        fill_os_random(&mut *rnd).map_err(|_| GetRandomFailed)?;
        self.key
            .sign(message, b"", Some(&rnd))
            .map_err(|_| Error::General("ML-DSA signing failed".into()))
    }

    fn scheme(&self) -> SignatureScheme {
        self.scheme
    }
}

impl Debug for MlDsaSigner {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("MlDsaSigner")
            .field("scheme", &self.scheme)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use crown::error::CryptoResult;
    use crown::pki::asn1::oid::ObjectIdentifier;
    use crown::rng::CryptoRng;
    use crown::x509::{AlgorithmIdentifier as X509AlgId, PublicKey, SubjectPublicKeyInfo};
    use rustls_pki_types::{InvalidSignature, SignatureVerificationAlgorithm};

    use super::*;
    use crate::verify_alg;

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

    const RSA2048_PKCS1_DER_HEX: &str = concat!(
        "308204a402010002820101009879fc1d01d881390ac6e85790d2bc5a04dcffff",
        "a1c79874463ea16fcc048b4e976ed14a37b3de46f3bd56b63b9a0d64af8768ea",
        "87408a32e42a956c13f260c1b09cb0d2de131294aceff2393dc300599aeb7274",
        "ddbe8d2fc9c511269f95d092b7f20bf9d97278f8b7b8bc3760cfdd6ca380655d",
        "af9324bdf4d44beae75fe5bf14fda1463fe36f6af4cf0985f0eccefb36ac3968",
        "b2fba92d890217e8d83b9145ebc84a453cfa06271df6b2deb050205e1ca20449",
        "a51769221c88be394d3777fc05632e97f2807f86226b3be4fd5e3b77072f6609",
        "4ae6a6341629573867314336363ec82058a234c2e30432eaeb6f29d86e1050e4",
        "16191e556749a47b716261290203010001028201000ec9bf476aef3e1d33abe0",
        "a08edb0ec9d0f0998d87f9c291fdb6c3a92d9ed534a7f592012ce4da2e8478e7",
        "be35dff638e92decb6d900f69bad4b14ac8e44b2d8a63c9433bcb66f2b674315",
        "a43296c539163ae14cc4ad89fb9eb493ba176936ce3c093d85c66eabf2921303",
        "2cd5cc0de6cef6bc1e0ed21512ad4fa26b4e74710f905217e7380029ed670e4a",
        "0d27454aab91957a12486d1efc754b295ddf5edd0869854622adc65d600ace5f",
        "65817a19d3d95594bbd9b01bb09ee2fec335f22c2311119a45c7489237215c60",
        "5ae6d60834664fb8aa041f66a3975f9b65eb0a8a0687e9951c519f1e2f1a4120",
        "237b638a6c00ac91ec67fc2a8c1d37e3577cd2b25f02818100d651a3a82bc6c3",
        "45324f6025c73d2c46f396bb324b9a463273bab2f5b633c79e05d161e3f05e5c",
        "9ab31a2179e619cf1e20390af370bd3eff46c5fabd8297fe391b7fd12efbd776",
        "3240ab808b39a42bae990cac28d6bc93dadf912c03ce7fac5bece15a8d1fa929",
        "2c51d2ee4f52c2942c5a5b0eaf7955ba87a6c9ee9c1ff260ef02818100b62161",
        "0a0e2631a1e5b6517efcdc7c2f98ba8cf4d92826c754b039d543faec68d66c86",
        "ed87aa03bc910da112978c2e1075ee8bcbc0b1eff2ca1f85039ebf436b6d1b53",
        "ee0a144df3188cf9bf32c365b51e0761385669197bfdaef0c71198c88b25a475",
        "d432c26cf5a5c1ec4abdd3e5114b046c6f8a23b397a17233c26f06af67028180",
        "6a480a14b7c0d5cd56e9ae108e017417ab6cb0607cc580d23c39f5cd8c119988",
        "6ff229cd53c237c22fd7618a85e57ea4bdee0bd435b063b14c7399a8a93e9ebf",
        "cb3753912d2ae85e7b5b915f79b244474d76cf5961441b3e8b67fe9fd4a3d3e1",
        "b252ff08c50eaa7064136a42c413e24f2c6fc39499633e214f410ca737e086d9",
        "028181008be9f48c2ef6746674fbac7bab710e0dda7c6550ab8a46d0166512e8",
        "9cc2a4de9ceade749725aa9d2fa992b59faa56b0da8818e8bbed75f1c40896bc",
        "8335576bad73b2f448d5f453ede64eedece762b8d28ac4caecc6ec86ee09787a",
        "d52fd3cfe1690803adc2e2c58b43006d228b278c335f0096673ea9f6b055f521",
        "46fd91bd0281810088054951fee1a9114bf7159a4cc3eb2741ee61d0b397de79",
        "9afa2c95c1b5ca1fb75a831cd73b3dea9519de3312c84849193234ae3b87c47d",
        "025b512d32a17d9260ce4db707b8fa733bb7be492bdb4e436f06e3d7efc5038f",
        "7691cbec4214438770bb601d7d56198785d9e4e4a0f7812cdc7aebec5a07d438",
        "eefa7ae52f6d5aab",
    );

    fn deterministic_rsa2048_pkcs1() -> (RsaPrivateKey, Vec<u8>) {
        let pkcs1: Vec<u8> = (0..RSA2048_PKCS1_DER_HEX.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&RSA2048_PKCS1_DER_HEX[i..i + 2], 16).unwrap())
            .collect();
        let (nb, eb, db, pb, qb, dpb, dqb, qinvb) = rsa_der::parse_rsa_private_key(&pkcs1).unwrap();
        let rsa = RsaPrivateKey::from_components(
            &nb,
            &eb,
            &db,
            Some(&pb),
            Some(&qb),
            Some(&dpb),
            Some(&dqb),
            Some(&qinvb),
        )
        .unwrap();
        (rsa, pkcs1)
    }

    fn encode_sec1(
        version: i64,
        scalar: &[u8],
        curve_oid: Option<&[u64]>,
        pub_key: Option<&[u8]>,
    ) -> Vec<u8> {
        let mut body = der::integer_i64(version);
        body.extend_from_slice(&der::octet_string(scalar));
        if let Some(curve) = curve_oid {
            let oid_bytes = der::oid(&ObjectIdentifier::new(curve).unwrap());
            body.extend_from_slice(&der::explicit(0, &oid_bytes));
        }
        if let Some(pk) = pub_key {
            let bs = der::bit_string(0, pk);
            body.extend_from_slice(&der::explicit(1, &bs));
        }
        der::sequence(&body)
    }

    #[test]
    fn rsa_all_six_schemes_sign_verify_and_reject_tamper() {
        let (rsa, pkcs1_der) = deterministic_rsa2048_pkcs1();
        let pub_der = rsa_der::rsa_public_key_der(&rsa.public().n(), &rsa.public().e());

        let key_der = PrivateKeyDer::Pkcs1(PrivatePkcs1KeyDer::from(pkcs1_der.clone()));
        let signing_key = any_supported_type(&key_der).unwrap();
        assert_eq!(signing_key.algorithm(), SignatureAlgorithm::RSA);
        let rsa_spki = SubjectPublicKeyInfo::parse(
            signing_key
                .public_key()
                .expect("rsa public_key SPKI")
                .as_ref(),
        )
        .unwrap();
        match rsa_spki.public_key {
            PublicKey::Rsa(parsed) => {
                assert_eq!(parsed.n(), rsa.public().n());
                assert_eq!(parsed.e(), rsa.public().e());
            }
            other => panic!("expected RSA SPKI public key, got {other:?}"),
        }
        assert!(signing_key
            .choose_scheme(&[SignatureScheme::ED25519])
            .is_none());

        let msg = b"sign all six rsa schemes";
        let cases: &[(SignatureScheme, &dyn SignatureVerificationAlgorithm)] = &[
            (
                SignatureScheme::RSA_PSS_SHA256,
                verify_alg::RSA_PSS_2048_8192_SHA256,
            ),
            (
                SignatureScheme::RSA_PSS_SHA384,
                verify_alg::RSA_PSS_2048_8192_SHA384,
            ),
            (
                SignatureScheme::RSA_PSS_SHA512,
                verify_alg::RSA_PSS_2048_8192_SHA512,
            ),
            (
                SignatureScheme::RSA_PKCS1_SHA256,
                verify_alg::RSA_PKCS1_2048_8192_SHA256,
            ),
            (
                SignatureScheme::RSA_PKCS1_SHA384,
                verify_alg::RSA_PKCS1_2048_8192_SHA384,
            ),
            (
                SignatureScheme::RSA_PKCS1_SHA512,
                verify_alg::RSA_PKCS1_2048_8192_SHA512,
            ),
        ];

        for &(scheme, alg) in cases {
            let signer = signing_key.choose_scheme(&[scheme]).unwrap();
            assert_eq!(signer.scheme(), scheme);
            let mut sig = signer.sign(msg).unwrap();
            assert!(alg.verify_signature(&pub_der, msg, &sig).is_ok());
            assert!(matches!(
                alg.verify_signature(&pub_der, b"wrong", &sig),
                Err(InvalidSignature)
            ));
            sig[0] ^= 0x01;
            assert!(matches!(
                alg.verify_signature(&pub_der, msg, &sig),
                Err(InvalidSignature)
            ));
        }

        // PKCS#1 negative parser checks with exact error verification.
        let mut with_trailing = pkcs1_der.clone();
        with_trailing.push(0x00);
        assert_eq!(
            any_supported_type(&PrivateKeyDer::Pkcs1(PrivatePkcs1KeyDer::from(
                with_trailing
            )))
            .unwrap_err(),
            Error::General("trailing data after PKCS#1 RSA private key".into())
        );

        // Reuse the valid 2048-bit RSA fields with version=1 so only the version guard triggers.
        let mut seq = Reader::new(&pkcs1_der).read_sequence().unwrap();
        assert_eq!(seq.read_integer_i64().unwrap(), 0);
        let mut bad_ver_body = der::integer_i64(1);
        while !seq.is_empty() {
            bad_ver_body.extend_from_slice(seq.read_raw_tlv().unwrap());
        }
        assert_eq!(
            any_supported_type(&PrivateKeyDer::Pkcs1(PrivatePkcs1KeyDer::from(
                der::sequence(&bad_ver_body)
            )))
            .unwrap_err(),
            Error::General("unsupported PKCS#1 RSA key version".into())
        );

        let mut rng = TestRng::new(0x1024);
        let weak = RsaPrivateKey::generate(1024, 65537, &mut rng).unwrap();
        assert_eq!(
            RsaSigningKey::from_rsa(weak).unwrap_err(),
            Error::General(
                "RSA private key modulus size must be between 2048 and 8192 bits".into()
            )
        );
    }

    #[test]
    fn ecdsa_sec1_inference_validation_and_public_constructors() {
        // Test SEC1 curve inference from scalar length (no [0] OID) across P-256, P-384, P-521.
        for (curve, len, expected_scheme, alg) in [
            (
                CurveId::P256,
                32,
                SignatureScheme::ECDSA_NISTP256_SHA256,
                verify_alg::ECDSA_P256_SHA256,
            ),
            (
                CurveId::P384,
                48,
                SignatureScheme::ECDSA_NISTP384_SHA384,
                verify_alg::ECDSA_P384_SHA384,
            ),
            (
                CurveId::P521,
                66,
                SignatureScheme::ECDSA_NISTP521_SHA512,
                verify_alg::ECDSA_P521_SHA512,
            ),
        ] {
            let mut scalar = alloc::vec![0x11u8; len];
            scalar[0] = 0x01;
            let sec1 = encode_sec1(1, &scalar, None, None);
            let key_der = PrivateKeyDer::Sec1(PrivateSec1KeyDer::from(sec1));
            let key = any_ecdsa_type(&key_der).unwrap();
            assert_eq!(key.algorithm(), SignatureAlgorithm::ECDSA);
            assert!(key.choose_scheme(&[SignatureScheme::ED25519]).is_none());

            let signer = key.choose_scheme(&[expected_scheme]).unwrap();
            let msg = b"sec1 inferred curve";
            let sig = signer.sign(msg).unwrap();
            let pub_bytes = EcdsaPrivateKey::from_bytes(curve, &scalar)
                .unwrap()
                .public_key()
                .to_sec1_bytes();
            let ec_spki = SubjectPublicKeyInfo::parse(
                key.public_key().expect("ecdsa public_key SPKI").as_ref(),
            )
            .unwrap();
            match ec_spki.public_key {
                PublicKey::Ec(parsed) => {
                    assert_eq!(parsed.curve(), curve);
                    assert_eq!(parsed.to_sec1_bytes(), pub_bytes);
                }
                other => panic!("expected EC SPKI public key, got {other:?}"),
            }
            assert!(alg.verify_signature(&pub_bytes, msg, &sig).is_ok());
        }

        // Positive SEC1 baseline with explicit OID and matching embedded public key.
        // NIST P-256 group order n (FIPS 186-4 D.1.2.3).
        const P256_ORDER: [u8; 32] = [
            0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2,
            0xfc, 0x63, 0x25, 0x51,
        ];
        let good_scalar = [0x22u8; 32];
        let good_pub = EcdsaPrivateKey::from_bytes(CurveId::P256, &good_scalar)
            .unwrap()
            .public_key()
            .to_sec1_bytes();
        assert!(
            any_ecdsa_type(&PrivateKeyDer::Sec1(PrivateSec1KeyDer::from(encode_sec1(
                1,
                &good_scalar,
                Some(oid::OID_SECP256R1),
                Some(&good_pub),
            ))))
            .is_ok()
        );

        // Negative SEC1 cases with exact error checks (including exact scalar == curve.n boundary).
        assert_eq!(
            any_ecdsa_type(&PrivateKeyDer::Sec1(PrivateSec1KeyDer::from(encode_sec1(
                2,
                &good_scalar,
                Some(oid::OID_SECP256R1),
                None,
            ))))
            .unwrap_err(),
            Error::General("unsupported SEC1 EC key version".into())
        );
        for bad_scalar in [&[0u8; 32][..], &P256_ORDER[..], &[0xffu8; 32][..]] {
            assert_eq!(
                any_ecdsa_type(&PrivateKeyDer::Sec1(PrivateSec1KeyDer::from(encode_sec1(
                    1,
                    bad_scalar,
                    Some(oid::OID_SECP256R1),
                    None,
                ))))
                .unwrap_err(),
                Error::General("ECDSA private scalar out of range".into())
            );
        }

        let wrong_pub = EcdsaPrivateKey::from_bytes(CurveId::P256, &[7])
            .unwrap()
            .public_key()
            .to_sec1_bytes();
        assert_eq!(
            any_ecdsa_type(&PrivateKeyDer::Sec1(PrivateSec1KeyDer::from(encode_sec1(
                1,
                &good_scalar,
                Some(oid::OID_SECP256R1),
                Some(&wrong_pub),
            ))))
            .unwrap_err(),
            Error::General("SEC1 public key does not match private scalar".into())
        );

        // Positive PKCS#8 loads sign & verify; cross-type rejections assert exact errors.
        let ed_pkcs8 = PrivateKeyInfo {
            algorithm: X509AlgId::new(ObjectIdentifier::new(oid::OID_ED25519).unwrap(), None),
            private_key: der::octet_string(&[0x33u8; 32]),
            attributes: None,
            public_key: None,
        }
        .encode();
        let ec_pkcs8 = PrivateKeyInfo {
            algorithm: X509AlgId::new(
                ObjectIdentifier::new(oid::OID_EC_PUBLIC_KEY).unwrap(),
                Some(der::oid(
                    &ObjectIdentifier::new(oid::OID_SECP256R1).unwrap(),
                )),
            ),
            private_key: encode_sec1(1, &good_scalar, Some(oid::OID_SECP256R1), None),
            attributes: None,
            public_key: None,
        }
        .encode();

        let ed_key = any_eddsa_type(&PrivatePkcs8KeyDer::from(ed_pkcs8.clone())).unwrap();
        assert_eq!(ed_key.algorithm(), SignatureAlgorithm::ED25519);
        assert!(ed_key
            .choose_scheme(&[SignatureScheme::ECDSA_NISTP256_SHA256])
            .is_none());
        let ed_signer = ed_key.choose_scheme(&[SignatureScheme::ED25519]).unwrap();
        let ed_sig = ed_signer.sign(b"ed25519 pkcs8").unwrap();
        let ed_pub = Ed25519PrivateKey::from_bytes([0x33u8; 32]).public_key();
        let ed_spki = SubjectPublicKeyInfo::parse(
            ed_key
                .public_key()
                .expect("ed25519 public_key SPKI")
                .as_ref(),
        )
        .unwrap();
        match ed_spki.public_key {
            PublicKey::Ed25519(parsed) => assert_eq!(parsed.as_bytes(), ed_pub.as_bytes()),
            other => panic!("expected Ed25519 SPKI public key, got {other:?}"),
        }
        assert!(verify_alg::ED25519
            .verify_signature(ed_pub.as_bytes(), b"ed25519 pkcs8", &ed_sig)
            .is_ok());

        let ec_key = any_ecdsa_type(&PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            ec_pkcs8.clone(),
        )))
        .unwrap();
        let ec_signer = ec_key
            .choose_scheme(&[SignatureScheme::ECDSA_NISTP256_SHA256])
            .unwrap();
        let ec_sig = ec_signer.sign(b"ecdsa pkcs8").unwrap();
        assert!(verify_alg::ECDSA_P256_SHA256
            .verify_signature(&good_pub, b"ecdsa pkcs8", &ec_sig)
            .is_ok());

        assert_eq!(
            any_eddsa_type(&PrivatePkcs8KeyDer::from(ec_pkcs8)).unwrap_err(),
            Error::General("PKCS#8 private key is not an Ed25519 key".into())
        );
        assert_eq!(
            any_ecdsa_type(&PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(ed_pkcs8))).unwrap_err(),
            Error::General("PKCS#8 private key is not an ECDSA key".into())
        );
    }

    #[test]
    fn mldsa_all_variants_sign_verify_and_choose_scheme() {
        let seed = [0x77u8; 32];
        let msg = b"ml-dsa all variants";

        for (variant, oid_arcs, expected_scheme, alg) in [
            (
                MlDsaVariant::MlDsa44,
                oid::OID_ML_DSA_44,
                SignatureScheme::ML_DSA_44,
                verify_alg::ML_DSA_44,
            ),
            (
                MlDsaVariant::MlDsa65,
                oid::OID_ML_DSA_65,
                SignatureScheme::ML_DSA_65,
                verify_alg::ML_DSA_65,
            ),
            (
                MlDsaVariant::MlDsa87,
                oid::OID_ML_DSA_87,
                SignatureScheme::ML_DSA_87,
                verify_alg::ML_DSA_87,
            ),
        ] {
            let sk = MlDsaPrivateKey::from_seed(variant, &seed).unwrap();
            let pk = sk.public_key();
            let pkcs8 = PrivateKeyInfo {
                algorithm: X509AlgId::new(ObjectIdentifier::new(oid_arcs).unwrap(), None),
                private_key: sk.to_bytes().to_vec(),
                attributes: None,
                public_key: None,
            }
            .encode();
            let key =
                any_supported_type(&PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8))).unwrap();

            assert!(key.choose_scheme(&[SignatureScheme::ED25519]).is_none());
            let signer = key.choose_scheme(&[expected_scheme]).unwrap();
            assert_eq!(signer.scheme(), expected_scheme);

            let mut sig = signer.sign(msg).unwrap();
            let pk_bytes = pk.to_bytes();
            let ml_spki = SubjectPublicKeyInfo::parse(
                key.public_key().expect("ml-dsa public_key SPKI").as_ref(),
            )
            .unwrap();
            match ml_spki.public_key {
                PublicKey::MlDsa(parsed) => {
                    assert_eq!(parsed.variant(), variant);
                    assert_eq!(parsed.to_bytes(), pk_bytes);
                }
                other => panic!("expected ML-DSA SPKI public key, got {other:?}"),
            }
            assert!(alg.verify_signature(&pk_bytes, msg, &sig).is_ok());
            sig[0] ^= 0x01;
            assert!(matches!(
                alg.verify_signature(&pk_bytes, msg, &sig),
                Err(InvalidSignature)
            ));
        }
    }
}
