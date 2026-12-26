//! Private signing keys backed by `crown`.

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::{self, Debug, Formatter};

use crown::asn1::der::{self, Reader};
use crown::asn1::oid;
use crown::ec::CurveId;
use crown::ecdsa::{DigestId, EcdsaPrivateKey};
use crown::ed25519::{Ed25519PrivateKey, Ed25519PublicKey};
use crown::envelope::EvpHash;
use crown::kdf::HashFactory;
use crown::ml_dsa::{MlDsaPrivateKey, MlDsaVariant};
use crown::rng::fill_os_random;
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

use crate::verify_alg::{parse_sec1_ecdsa_public_key, validate_rsa_public_key};
use crate::CheckedOsRng;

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
                PrivateKey::Ec(ec) => Ok(Arc::new(EcdsaSigningKey::new(ec))),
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
        PrivateKey::Ec(ec) => Ok(Arc::new(EcdsaSigningKey::new(ec))),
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
        let mut rng = CheckedOsRng::new();
        let res = match self.scheme {
            RsaScheme::PssSha256 => {
                self.key
                    .sign_pss(EvpHash::new_sha256 as HashFactory, message, 32, &mut rng)
            }
            RsaScheme::PssSha384 => {
                self.key
                    .sign_pss(EvpHash::new_sha384 as HashFactory, message, 48, &mut rng)
            }
            RsaScheme::PssSha512 => {
                self.key
                    .sign_pss(EvpHash::new_sha512 as HashFactory, message, 64, &mut rng)
            }
            RsaScheme::Pkcs1Sha256 => self.key.sign_pkcs1v15_blinded(
                EvpHash::new_sha256 as HashFactory,
                message,
                &mut rng,
            ),
            RsaScheme::Pkcs1Sha384 => self.key.sign_pkcs1v15_blinded(
                EvpHash::new_sha384 as HashFactory,
                message,
                &mut rng,
            ),
            RsaScheme::Pkcs1Sha512 => self.key.sign_pkcs1v15_blinded(
                EvpHash::new_sha512 as HashFactory,
                message,
                &mut rng,
            ),
        };
        rng.check()?;
        res.map_err(|_| Error::General("RSA signing failed".into()))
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
    fn new(key: EcdsaPrivateKey) -> Self {
        let scheme = match key.curve() {
            CurveId::P256 => SignatureScheme::ECDSA_NISTP256_SHA256,
            CurveId::P384 => SignatureScheme::ECDSA_NISTP384_SHA384,
            CurveId::P521 => SignatureScheme::ECDSA_NISTP521_SHA512,
        };
        let public_key_bytes = key.public_key().to_sec1_bytes();

        Self {
            key: Arc::new(key),
            scheme,
            public_key_bytes,
        }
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
        let key = Self::new(private);
        if let Some(pub_bytes) = embedded_pub {
            let parsed = parse_sec1_ecdsa_public_key(curve, pub_bytes)
                .ok_or_else(|| Error::General("invalid SEC1 embedded public key".into()))?;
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
        };
        let mut rng = CheckedOsRng::new();
        let res = self.key.sign(digest, message, &mut rng);
        rng.check()?;
        let sig = res.map_err(|_| Error::General("ECDSA signing failed".into()))?;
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

    fn scheme(variant: MlDsaVariant) -> SignatureScheme {
        match variant {
            MlDsaVariant::MlDsa44 => SignatureScheme::ML_DSA_44,
            MlDsaVariant::MlDsa65 => SignatureScheme::ML_DSA_65,
            MlDsaVariant::MlDsa87 => SignatureScheme::ML_DSA_87,
        }
    }

    fn alg_id(variant: MlDsaVariant) -> AlgorithmIdentifier {
        match variant {
            MlDsaVariant::MlDsa44 => alg_id::ML_DSA_44,
            MlDsaVariant::MlDsa65 => alg_id::ML_DSA_65,
            MlDsaVariant::MlDsa87 => alg_id::ML_DSA_87,
        }
    }
}

impl SigningKey for MlDsaSigningKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        let scheme = Self::scheme(self.key.variant());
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
        Some(public_key_to_spki(
            &Self::alg_id(self.key.variant()),
            &self.public_key_bytes,
        ))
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
    use crown::asn1::oid::ObjectIdentifier;
    use crown::bn::Bn;
    use crown::ec;
    use crown::rng::Rng;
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

    impl Rng for TestRng {
        fn fill_bytes(&mut self, out: &mut [u8]) {
            for chunk in out.chunks_mut(8) {
                let bytes = self.next_u64().to_le_bytes();
                chunk.copy_from_slice(&bytes[..chunk.len()]);
            }
        }
    }

    fn deterministic_rsa_prime_1024(e: u64, rng: &mut TestRng) -> Bn {
        const SMALL_PRIMES: &[u64] = &[
            3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71, 73, 79, 83,
            89, 97, 101, 103, 107, 109, 113, 127,
        ];
        fn is_probable_prime(n: &Bn, rng: &mut TestRng) -> bool {
            let n_minus_1 = n.sub(&Bn::one()).unwrap();
            let mut d = n_minus_1.clone();
            let mut s = 0usize;
            while !d.is_odd() {
                d.shr1();
                s += 1;
            }
            let two = Bn::from_u64(2);
            let mut buf = [0u8; 16];
            for _ in 0..16 {
                rng.fill_bytes(&mut buf);
                let mut a = Bn::from_be_bytes(&buf).modulus(&n_minus_1);
                if a.lt(&two) {
                    a = two.clone();
                }
                let mut x = a.mod_pow(&d, n).unwrap();
                if x.is_one() || x == n_minus_1 {
                    continue;
                }
                let mut witness = true;
                for _ in 1..s {
                    x = x.modmul(&x, n);
                    if x == n_minus_1 {
                        witness = false;
                        break;
                    }
                }
                if witness {
                    return false;
                }
            }
            true
        }

        let mut buf = [0u8; 128];
        loop {
            rng.fill_bytes(&mut buf);
            buf[0] |= 0xc0;
            buf[127] |= 0x01;
            let cand = Bn::from_be_bytes(&buf);
            if SMALL_PRIMES
                .iter()
                .any(|&p| cand.modulus(&Bn::from_u64(p)).is_zero())
            {
                continue;
            }
            let p_minus_1 = cand.sub(&Bn::one()).unwrap();
            if p_minus_1.modulus(&Bn::from_u64(e)).is_zero() {
                continue;
            }
            if is_probable_prime(&cand, rng) {
                return cand;
            }
        }
    }

    fn deterministic_rsa2048_pkcs1(seed: u64) -> (RsaPrivateKey, Vec<u8>) {
        const E: u64 = 65537;
        let mut rng = TestRng::new(seed);
        let p = deterministic_rsa_prime_1024(E, &mut rng);
        let q = deterministic_rsa_prime_1024(E, &mut rng);
        let n = p.mul(&q);
        let e = Bn::from_u64(E);
        let p1 = p.sub(&Bn::one()).unwrap();
        let q1 = q.sub(&Bn::one()).unwrap();
        let phi = p1.mul(&q1);
        let d = e.mod_inverse(&phi).unwrap();
        let dp = d.modulus(&p1);
        let dq = d.modulus(&q1);
        let qinv = q.mod_inverse(&p).unwrap();

        let (nb, eb, db, pb, qb, dpb, dqb, qinvb) = (
            n.to_be_bytes(),
            e.to_be_bytes(),
            d.to_be_bytes(),
            p.to_be_bytes(),
            q.to_be_bytes(),
            dp.to_be_bytes(),
            dq.to_be_bytes(),
            qinv.to_be_bytes(),
        );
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

        let pkcs1 = rsa_der::rsa_private_key_der(&nb, &eb, &db, &pb, &qb, &dpb, &dqb, &qinvb);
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
        let (rsa, pkcs1_der) = deterministic_rsa2048_pkcs1(0x5253_4132);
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
        let good_scalar = [0x22u8; 32];
        let c256 = ec::curve(CurveId::P256);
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
        for bad_scalar in [&[0u8; 32][..], &c256.n.to_be_bytes()[..], &[0xffu8; 32][..]] {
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
                private_key: sk.to_bytes(),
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
