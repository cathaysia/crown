//! Public/private key structures, SubjectPublicKeyInfo and PKCS#8.

use alloc::vec;
use alloc::vec::Vec;
use zeroize::Zeroize;

use crate::asn1::der::{self, Reader};
use crate::asn1::oid::{self, ObjectIdentifier};
#[cfg(feature = "legacy")]
use crate::dsa::{DsaParams, DsaPrivateKey, DsaPublicKey};
use crate::ecdsa::{EcdsaPrivateKey, EcdsaPublicKey};
use crate::ed25519::{Ed25519PrivateKey, Ed25519PublicKey};
use crate::ed448::{Ed448PrivateKey, Ed448PublicKey};
use crate::error::{CryptoError, CryptoResult};
use crate::internal::bn::Bn;
#[cfg(test)]
use crate::internal::ec;
pub use crate::internal::ec::CurveId;
#[cfg(feature = "pqc")]
use crate::ml_dsa::{MlDsaPrivateKey, MlDsaPublicKey, MlDsaVariant};
use crate::rng::CryptoRng;
use crate::rsa::{RsaPrivateKey, RsaPublicKey};
#[cfg(feature = "pqc")]
use crate::slh_dsa::{SlhDsaPrivateKey, SlhDsaPublicKey, SlhDsaVariant};
use crate::sm2::{Sm2PrivateKey, Sm2PublicKey};
use crate::x25519::{X25519PrivateKey, X25519PublicKey};
use crate::x448::{X448PrivateKey, X448PublicKey};

use super::algorithm::{AlgorithmIdentifier, SignatureAlgorithm};

/// A parsed public key of any supported type.
#[derive(Clone)]
#[non_exhaustive]
pub enum PublicKey {
    /// RSA public key.
    Rsa(RsaPublicKey),
    /// Short-Weierstrass NIST curve public key.
    Ec(EcdsaPublicKey),
    /// Ed25519 public key.
    Ed25519(Ed25519PublicKey),
    /// Ed448 public key.
    Ed448(Ed448PublicKey),
    /// X25519 public key (key agreement only).
    X25519(X25519PublicKey),
    /// X448 public key (key agreement only).
    X448(X448PublicKey),
    /// SM2 public key.
    Sm2(Sm2PublicKey),
    /// DSA public key with its domain parameters.
    #[cfg(feature = "legacy")]
    #[cfg_attr(docsrs, doc(cfg(feature = "legacy")))]
    Dsa(DsaPublicKey),
    /// ML-DSA public key.
    #[cfg(feature = "pqc")]
    #[cfg_attr(docsrs, doc(cfg(feature = "pqc")))]
    MlDsa(MlDsaPublicKey),
    /// SLH-DSA public key.
    #[cfg(feature = "pqc")]
    #[cfg_attr(docsrs, doc(cfg(feature = "pqc")))]
    SlhDsa(SlhDsaPublicKey),
    /// An algorithm crown does not implement.
    Unknown {
        /// The key's algorithm identifier.
        algorithm: AlgorithmIdentifier,
        /// The raw BIT STRING payload.
        key: Vec<u8>,
    },
}

impl PartialEq for PublicKey {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Rsa(a), Self::Rsa(b)) => a == b,
            (Self::Ec(a), Self::Ec(b)) => a == b,
            (Self::Ed25519(a), Self::Ed25519(b)) => a == b,
            (Self::Ed448(a), Self::Ed448(b)) => a == b,
            (Self::X25519(a), Self::X25519(b)) => a == b,
            (Self::X448(a), Self::X448(b)) => a == b,
            (Self::Sm2(a), Self::Sm2(b)) => a == b,
            #[cfg(feature = "legacy")]
            (Self::Dsa(a), Self::Dsa(b)) => a == b,
            #[cfg(feature = "pqc")]
            (Self::MlDsa(a), Self::MlDsa(b)) => a == b,
            #[cfg(feature = "pqc")]
            (Self::SlhDsa(a), Self::SlhDsa(b)) => a == b,
            (
                Self::Unknown {
                    algorithm: a1,
                    key: k1,
                },
                Self::Unknown {
                    algorithm: a2,
                    key: k2,
                },
            ) => a1 == a2 && k1 == k2,
            _ => false,
        }
    }
}

impl Eq for PublicKey {}

impl core::fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            PublicKey::Rsa(_) => f.write_str("PublicKey::Rsa"),
            PublicKey::Ec(key) => write!(f, "PublicKey::Ec({:?})", key.curve()),
            PublicKey::Ed25519(_) => f.write_str("PublicKey::Ed25519"),
            PublicKey::Ed448(_) => f.write_str("PublicKey::Ed448"),
            PublicKey::X25519(_) => f.write_str("PublicKey::X25519"),
            PublicKey::X448(_) => f.write_str("PublicKey::X448"),
            PublicKey::Sm2(_) => f.write_str("PublicKey::Sm2"),
            #[cfg(feature = "legacy")]
            PublicKey::Dsa(_) => f.write_str("PublicKey::Dsa"),
            #[cfg(feature = "pqc")]
            PublicKey::MlDsa(key) => write!(f, "PublicKey::MlDsa({:?})", key.variant()),
            #[cfg(feature = "pqc")]
            PublicKey::SlhDsa(key) => write!(f, "PublicKey::SlhDsa({:?})", key.variant()),
            PublicKey::Unknown { algorithm, .. } => {
                write!(f, "PublicKey::Unknown({})", algorithm.oid)
            }
        }
    }
}

/// `SubjectPublicKeyInfo ::= SEQUENCE { algorithm, subjectPublicKey BIT STRING }`.
#[derive(Clone)]
pub struct SubjectPublicKeyInfo {
    /// Algorithm identifier.
    pub algorithm: AlgorithmIdentifier,
    /// The raw BIT STRING payload.
    pub key: Vec<u8>,
    /// The decoded public key.
    pub public_key: PublicKey,
}

impl PartialEq for SubjectPublicKeyInfo {
    fn eq(&self, other: &Self) -> bool {
        self.algorithm == other.algorithm
            && self.key == other.key
            && self.public_key == other.public_key
    }
}

impl Eq for SubjectPublicKeyInfo {}

impl core::fmt::Debug for SubjectPublicKeyInfo {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SubjectPublicKeyInfo")
            .field("algorithm", &self.algorithm.oid)
            .field("public_key", &self.public_key)
            .finish()
    }
}

impl SubjectPublicKeyInfo {
    /// Parse DER `SubjectPublicKeyInfo`.
    pub fn parse(der: &[u8]) -> CryptoResult<Self> {
        let mut reader = Reader::new(der);
        let mut seq = reader.read_sequence()?;
        let algorithm = AlgorithmIdentifier::parse(&mut seq)?;
        let key = seq.read_bit_string_bytes()?.to_vec();
        seq.expect_end()?;
        reader.expect_end()?;
        let public_key = PublicKey::from_algorithm(&algorithm, &key)?;
        Ok(SubjectPublicKeyInfo {
            algorithm,
            key,
            public_key,
        })
    }

    /// Encode as DER.
    pub fn encode(&self) -> Vec<u8> {
        let mut content = self.algorithm.encode();
        content.extend_from_slice(&der::bit_string(0, &self.key));
        der::sequence(&content)
    }

    /// Build from a decoded public key.
    pub fn from_public_key(public_key: &PublicKey) -> CryptoResult<Self> {
        let (algorithm, key) = public_key.to_algorithm_and_key()?;
        Ok(SubjectPublicKeyInfo {
            algorithm,
            key,
            public_key: public_key.clone(),
        })
    }

    /// The RFC 5280 method-1 key identifier: SHA-1 of the BIT STRING
    /// contents.
    pub fn key_identifier(&self) -> CryptoResult<Vec<u8>> {
        let digest = super::algorithm::Hash::Sha1.digest(&self.key)?;
        Ok(digest)
    }
}

impl PublicKey {
    /// Decode a key from an SPKI algorithm identifier and BIT STRING
    /// contents.
    pub fn from_algorithm(algorithm: &AlgorithmIdentifier, key: &[u8]) -> CryptoResult<Self> {
        if algorithm.oid.matches(oid::OID_RSA_ENCRYPTION) {
            let (n, e) = crate::rsa::der::parse_rsa_public_key(key)?;
            return Ok(PublicKey::Rsa(RsaPublicKey::from_components(&n, &e)?));
        }
        if algorithm.oid.matches(oid::OID_SM2) {
            // Bare SM2 algorithm; parameters, when present, must be the SM2
            // curve OID.
            if let Some(params) = &algorithm.parameters {
                if !algorithm.is_null() {
                    let mut reader = Reader::new(params);
                    let params_oid = reader.read_oid()?;
                    reader.expect_end()?;
                    if !params_oid.matches(oid::OID_SM2) {
                        return Err(CryptoError::UnsupportedOperation(
                            "x509: unsupported SM2 parameters",
                        ));
                    }
                }
            }
            return Ok(PublicKey::Sm2(Sm2PublicKey::from_sec1_bytes(key)?));
        }
        if algorithm.oid.matches(oid::OID_EC_PUBLIC_KEY) {
            let params = algorithm
                .parameters
                .as_deref()
                .ok_or(CryptoError::PkiError(
                    crate::error::PkiError::MalformedCertificate,
                ))?;
            let mut reader = Reader::new(params);
            let curve_oid = reader.read_oid()?;
            reader.expect_end()?;
            if curve_oid.matches(oid::OID_SM2) {
                return Ok(PublicKey::Sm2(Sm2PublicKey::from_sec1_bytes(key)?));
            }
            if curve_oid.matches(oid::OID_SECP256K1) {
                return Err(CryptoError::UnsupportedOperation(
                    "x509: secp256k1 is not implemented",
                ));
            }
            let curve_id = curve_id_from_oid(&curve_oid).ok_or(
                CryptoError::UnsupportedOperation("x509: unsupported named curve"),
            )?;
            return Ok(PublicKey::Ec(EcdsaPublicKey::from_sec1_bytes(
                curve_id, key,
            )?));
        }
        if algorithm.oid.matches(oid::OID_ED25519) {
            let key = Ed25519PublicKey::from_slice(key)
                .map_err(|_| CryptoError::PkiError(crate::error::PkiError::MalformedCertificate))?;
            return Ok(PublicKey::Ed25519(key));
        }
        if algorithm.oid.matches(oid::OID_ED448) {
            let key = Ed448PublicKey::from_slice(key)
                .map_err(|_| CryptoError::PkiError(crate::error::PkiError::MalformedCertificate))?;
            return Ok(PublicKey::Ed448(key));
        }
        if algorithm.oid.matches(oid::OID_X25519) {
            let key = X25519PublicKey::from_slice(key)
                .map_err(|_| CryptoError::PkiError(crate::error::PkiError::MalformedCertificate))?;
            return Ok(PublicKey::X25519(key));
        }
        if algorithm.oid.matches(oid::OID_X448) {
            let key = X448PublicKey::from_slice(key)
                .map_err(|_| CryptoError::PkiError(crate::error::PkiError::MalformedCertificate))?;
            return Ok(PublicKey::X448(key));
        }
        #[cfg(feature = "legacy")]
        if algorithm.oid.matches(oid::OID_DSA) {
            let params_der = algorithm
                .parameters
                .as_deref()
                .ok_or(CryptoError::PkiError(
                    crate::error::PkiError::MalformedCertificate,
                ))?;
            let params = parse_dsa_params(params_der)?;
            let mut reader = Reader::new(key);
            let y_bytes = reader.read_integer()?;
            reader.expect_end()?;
            return Ok(PublicKey::Dsa(DsaPublicKey::from_bytes(params, y_bytes)?));
        }
        #[cfg(feature = "pqc")]
        if let Some(variant) = ml_dsa_from_oid(&algorithm.oid) {
            let key = MlDsaPublicKey::from_bytes(variant, key)?;
            return Ok(PublicKey::MlDsa(key));
        }
        #[cfg(feature = "pqc")]
        if let Some(variant) = slh_dsa_from_oid(&algorithm.oid) {
            let key = SlhDsaPublicKey::from_bytes(variant, key)?;
            return Ok(PublicKey::SlhDsa(key));
        }
        Err(CryptoError::UnsupportedOperation(
            "x509: unsupported public key algorithm",
        ))
    }

    /// Encode as `(AlgorithmIdentifier, BIT STRING payload)`.
    pub fn to_algorithm_and_key(&self) -> CryptoResult<(AlgorithmIdentifier, Vec<u8>)> {
        match self {
            PublicKey::Rsa(key) => Ok((
                AlgorithmIdentifier::with_null(ObjectIdentifier::from_static(
                    oid::OID_RSA_ENCRYPTION,
                )),
                crate::rsa::der::rsa_public_key_der(&key.n(), &key.e()),
            )),
            PublicKey::Ec(key) => {
                let curve_oid = curve_id_to_oid(key.curve());
                Ok((
                    AlgorithmIdentifier::new(
                        ObjectIdentifier::from_static(oid::OID_EC_PUBLIC_KEY),
                        Some(der::oid(&ObjectIdentifier::from_static(curve_oid))),
                    ),
                    key.to_sec1_bytes(),
                ))
            }
            PublicKey::Ed25519(key) => Ok((
                AlgorithmIdentifier::new(ObjectIdentifier::from_static(oid::OID_ED25519), None),
                key.as_bytes().to_vec(),
            )),
            PublicKey::Ed448(key) => Ok((
                AlgorithmIdentifier::new(ObjectIdentifier::from_static(oid::OID_ED448), None),
                key.as_bytes().to_vec(),
            )),
            PublicKey::X25519(key) => Ok((
                AlgorithmIdentifier::new(ObjectIdentifier::from_static(oid::OID_X25519), None),
                key.as_bytes().to_vec(),
            )),
            PublicKey::X448(key) => Ok((
                AlgorithmIdentifier::new(ObjectIdentifier::from_static(oid::OID_X448), None),
                key.as_bytes().to_vec(),
            )),
            PublicKey::Sm2(key) => Ok((
                AlgorithmIdentifier::new(
                    ObjectIdentifier::from_static(oid::OID_EC_PUBLIC_KEY),
                    Some(der::oid(&ObjectIdentifier::from_static(oid::OID_SM2))),
                ),
                key.to_sec1_bytes(),
            )),
            #[cfg(feature = "legacy")]
            PublicKey::Dsa(key) => {
                let params = key.params();
                let mut params_content = der::integer(&params.p_bytes());
                params_content.extend_from_slice(&der::integer(&params.q_bytes()));
                params_content.extend_from_slice(&der::integer(&params.g_bytes()));
                Ok((
                    AlgorithmIdentifier::new(
                        ObjectIdentifier::from_static(oid::OID_DSA),
                        Some(der::sequence(&params_content)),
                    ),
                    der::integer(&key.y_bytes()),
                ))
            }
            #[cfg(feature = "pqc")]
            PublicKey::MlDsa(key) => Ok((
                AlgorithmIdentifier::new(
                    ObjectIdentifier::from_static(ml_dsa_oid(key.variant())),
                    None,
                ),
                key.to_bytes(),
            )),
            #[cfg(feature = "pqc")]
            PublicKey::SlhDsa(key) => Ok((
                AlgorithmIdentifier::new(
                    ObjectIdentifier::from_static(slh_dsa_oid(key.variant())),
                    None,
                ),
                key.to_bytes().to_vec(),
            )),
            PublicKey::Unknown { algorithm, key } => Ok((algorithm.clone(), key.clone())),
        }
    }
}

/// A private key of any supported type.
///
/// Every variant zeroizes its own secret material on [`Drop`].
#[derive(Clone)]
#[non_exhaustive]
pub enum PrivateKey {
    /// RSA private key.
    Rsa(RsaPrivateKey),
    /// NIST-curve EC private key.
    Ec(EcdsaPrivateKey),
    /// Ed25519 private key.
    Ed25519(Ed25519PrivateKey),
    /// Ed448 private key.
    Ed448(Ed448PrivateKey),
    /// X25519 private key (key agreement only).
    X25519(X25519PrivateKey),
    /// X448 private key (key agreement only).
    X448(X448PrivateKey),
    /// SM2 private key.
    Sm2(Sm2PrivateKey),
    /// DSA private key.
    #[cfg(feature = "legacy")]
    #[cfg_attr(docsrs, doc(cfg(feature = "legacy")))]
    Dsa(DsaPrivateKey),
    /// ML-DSA private key.
    #[cfg(feature = "pqc")]
    #[cfg_attr(docsrs, doc(cfg(feature = "pqc")))]
    MlDsa(MlDsaPrivateKey),
    /// SLH-DSA private key.
    #[cfg(feature = "pqc")]
    #[cfg_attr(docsrs, doc(cfg(feature = "pqc")))]
    SlhDsa(SlhDsaPrivateKey),
}

impl core::fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            PrivateKey::Rsa(_) => f.write_str("PrivateKey::Rsa"),
            PrivateKey::Ec(key) => write!(f, "PrivateKey::Ec({:?})", key.curve()),
            PrivateKey::Ed25519(_) => f.write_str("PrivateKey::Ed25519"),
            PrivateKey::Ed448(_) => f.write_str("PrivateKey::Ed448"),
            PrivateKey::X25519(_) => f.write_str("PrivateKey::X25519"),
            PrivateKey::X448(_) => f.write_str("PrivateKey::X448"),
            PrivateKey::Sm2(_) => f.write_str("PrivateKey::Sm2"),
            #[cfg(feature = "legacy")]
            PrivateKey::Dsa(_) => f.write_str("PrivateKey::Dsa"),
            #[cfg(feature = "pqc")]
            PrivateKey::MlDsa(key) => write!(f, "PrivateKey::MlDsa({:?})", key.variant()),
            #[cfg(feature = "pqc")]
            PrivateKey::SlhDsa(key) => write!(f, "PrivateKey::SlhDsa({:?})", key.variant()),
        }
    }
}

impl PrivateKey {
    /// Derive the matching public key.
    pub fn public_key(&self) -> CryptoResult<PublicKey> {
        match self {
            PrivateKey::Rsa(key) => Ok(PublicKey::Rsa(key.public().clone())),
            PrivateKey::Ec(key) => Ok(PublicKey::Ec(key.public_key())),
            PrivateKey::Ed25519(key) => Ok(PublicKey::Ed25519(key.public_key())),
            PrivateKey::Ed448(key) => Ok(PublicKey::Ed448(key.public_key())),
            PrivateKey::X25519(key) => Ok(PublicKey::X25519(key.public_key())),
            PrivateKey::X448(key) => Ok(PublicKey::X448(key.public_key())),
            PrivateKey::Sm2(key) => Ok(PublicKey::Sm2(key.public_key())),
            #[cfg(feature = "legacy")]
            PrivateKey::Dsa(key) => Ok(PublicKey::Dsa(key.public_key())),
            #[cfg(feature = "pqc")]
            PrivateKey::MlDsa(key) => Ok(PublicKey::MlDsa(key.public_key())),
            #[cfg(feature = "pqc")]
            PrivateKey::SlhDsa(key) => Ok(PublicKey::SlhDsa(key.public_key())),
        }
    }

    /// Sign `msg` with the given algorithm.
    ///
    /// SM2 signatures use the GM/T default identity; see
    /// [`Self::sign_with_sm2_id`] for a different one.
    pub fn sign(
        &self,
        algorithm: SignatureAlgorithm,
        msg: &[u8],
        rng: &mut impl CryptoRng,
    ) -> CryptoResult<Vec<u8>> {
        self.sign_with_sm2_id(algorithm, msg, crate::sm2::DEFAULT_ID, rng)
    }

    /// Sign `msg` with an explicit SM2 identity.
    pub fn sign_with_sm2_id(
        &self,
        algorithm: SignatureAlgorithm,
        msg: &[u8],
        sm2_id: &[u8],
        rng: &mut impl CryptoRng,
    ) -> CryptoResult<Vec<u8>> {
        use SignatureAlgorithm as Alg;
        match (algorithm, self) {
            (Alg::RsaPkcs1v15(hash), PrivateKey::Rsa(key)) => {
                key.sign_pkcs1v15(hash.factory(), msg)
            }
            (Alg::RsaPss { hash, salt_len }, PrivateKey::Rsa(key)) => {
                key.sign_pss(hash.factory(), msg, salt_len, rng)
            }
            (Alg::Ecdsa(hash), PrivateKey::Ec(key)) => {
                let digest = hash.digest_id().ok_or(CryptoError::UnsupportedOperation(
                    "x509: digest not usable with ECDSA",
                ))?;
                Ok(key.sign(digest, msg, rng)?.to_der())
            }
            (Alg::Ed25519, PrivateKey::Ed25519(key)) => Ok(key.sign(msg).to_bytes().to_vec()),
            (Alg::Ed448, PrivateKey::Ed448(key)) => Ok(key.sign(msg, b"")?.to_bytes().to_vec()),
            (Alg::Sm2, PrivateKey::Sm2(key)) => Ok(key.sign(msg, sm2_id, rng)?.to_der()),
            #[cfg(feature = "legacy")]
            (Alg::Dsa(hash), PrivateKey::Dsa(key)) => {
                let digest = hash.digest_id().ok_or(CryptoError::UnsupportedOperation(
                    "x509: digest not usable with DSA",
                ))?;
                Ok(key.sign(digest, msg, rng)?.to_der())
            }
            #[cfg(feature = "pqc")]
            (Alg::MlDsa(variant), PrivateKey::MlDsa(key)) if key.variant() == variant => {
                key.sign(msg, b"", None)
            }
            #[cfg(feature = "pqc")]
            (Alg::SlhDsa(variant), PrivateKey::SlhDsa(key)) if key.variant() == variant => {
                key.sign(msg, b"", false)
            }
            _ => Err(CryptoError::UnsupportedOperation(
                "x509: signature algorithm does not match private key",
            )),
        }
    }
}

/// PKCS#8 `PrivateKeyInfo`.
#[derive(Clone)]
pub struct PrivateKeyInfo {
    /// Key algorithm.
    pub algorithm: AlgorithmIdentifier,
    /// The private key octets.
    pub private_key: Vec<u8>,
    /// Raw `[0] IMPLICIT` attributes, when present.
    pub attributes: Option<Vec<u8>>,
    /// Raw `[1] IMPLICIT` public-key BIT STRING payload, when present.
    pub public_key: Option<Vec<u8>>,
}

impl core::fmt::Debug for PrivateKeyInfo {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PrivateKeyInfo")
            .field("algorithm", &self.algorithm.oid)
            .finish_non_exhaustive()
    }
}

impl Drop for PrivateKeyInfo {
    fn drop(&mut self) {
        self.zeroize_secrets();
    }
}

impl PrivateKeyInfo {
    fn zeroize_secrets(&mut self) {
        self.private_key.zeroize();
    }

    /// Parse DER `PrivateKeyInfo`.
    pub fn parse(der: &[u8]) -> CryptoResult<Self> {
        let mut reader = Reader::new(der);
        let mut seq = reader.read_sequence()?;
        let _version = seq.read_integer()?;
        let algorithm = AlgorithmIdentifier::parse(&mut seq)?;
        let private_key = seq.read_octet_string()?.to_vec();
        let mut attributes = None;
        let mut public_key = None;
        while !seq.is_empty() {
            let tag = seq.peek_tag()?;
            match (tag.class, tag.number) {
                (der::Class::ContextSpecific, 0) => {
                    attributes = Some(seq.read_implicit(0, true)?.to_vec());
                }
                (der::Class::ContextSpecific, 1) => {
                    let content = seq.read_implicit(1, false)?;
                    let (unused, data) = content.split_first().ok_or(CryptoError::PkiError(
                        crate::error::PkiError::MalformedCertificate,
                    ))?;
                    if *unused != 0 {
                        return Err(CryptoError::PkiError(
                            crate::error::PkiError::MalformedCertificate,
                        ));
                    }
                    public_key = Some(data.to_vec());
                }
                _ => {
                    return Err(CryptoError::PkiError(
                        crate::error::PkiError::MissingAttribute,
                    ))
                }
            }
        }
        reader.expect_end()?;
        Ok(PrivateKeyInfo {
            algorithm,
            private_key,
            attributes,
            public_key,
        })
    }

    /// Encode as DER.
    pub fn encode(&self) -> Vec<u8> {
        let mut content = der::integer(&[]);
        content.extend_from_slice(&self.algorithm.encode());
        content.extend_from_slice(&der::octet_string(&self.private_key));
        if let Some(attributes) = &self.attributes {
            content.extend_from_slice(&der::implicit(0, true, attributes));
        }
        if let Some(public_key) = &self.public_key {
            let mut bit_string_content = vec![0u8];
            bit_string_content.extend_from_slice(public_key);
            content.extend_from_slice(&der::implicit(1, false, &bit_string_content));
        }
        der::sequence(&content)
    }

    /// Decode the private key according to its algorithm.
    pub fn decode(&self) -> CryptoResult<PrivateKey> {
        let oid = &self.algorithm.oid;
        if oid.matches(oid::OID_RSA_ENCRYPTION) {
            let mut rsa = crate::rsa::der::parse_rsa_private_key(&self.private_key)?;
            let res = RsaPrivateKey::from_components(
                &rsa.0,
                &rsa.1,
                &rsa.2,
                Some(&rsa.3),
                Some(&rsa.4),
                Some(&rsa.5),
                Some(&rsa.6),
                Some(&rsa.7),
            );
            rsa.2.zeroize();
            rsa.3.zeroize();
            rsa.4.zeroize();
            rsa.5.zeroize();
            rsa.6.zeroize();
            rsa.7.zeroize();
            return Ok(PrivateKey::Rsa(res?));
        }
        if oid.matches(oid::OID_EC_PUBLIC_KEY) || oid.matches(oid::OID_SM2) {
            let (curve_oid, mut scalar) = parse_ec_private_key(&self.private_key, &self.algorithm)?;
            if curve_oid.matches(oid::OID_SM2) {
                return Ok(PrivateKey::Sm2(Sm2PrivateKey::from_bn(scalar)?));
            }
            let Some(curve_id) = curve_id_from_oid(&curve_oid) else {
                scalar.zeroize();
                return Err(CryptoError::UnsupportedOperation(
                    "x509: unsupported named curve",
                ));
            };
            return Ok(PrivateKey::Ec(EcdsaPrivateKey::from_bn(curve_id, scalar)?));
        }
        if oid.matches(oid::OID_ED25519) {
            let raw = unwrap_curve_key(&self.private_key, crate::ed25519::SECRET_KEY_SIZE)?;
            return Ok(PrivateKey::Ed25519(Ed25519PrivateKey::from_slice(raw)?));
        }
        if oid.matches(oid::OID_ED448) {
            let raw = unwrap_curve_key(&self.private_key, crate::ed448::SECRET_KEY_SIZE)?;
            return Ok(PrivateKey::Ed448(Ed448PrivateKey::from_slice(raw)?));
        }
        if oid.matches(oid::OID_X25519) {
            let raw = unwrap_curve_key(&self.private_key, crate::x25519::PRIVATE_KEY_SIZE)?;
            return Ok(PrivateKey::X25519(X25519PrivateKey::from_slice(raw)?));
        }
        if oid.matches(oid::OID_X448) {
            let raw = unwrap_curve_key(&self.private_key, crate::x448::PRIVATE_KEY_SIZE)?;
            return Ok(PrivateKey::X448(X448PrivateKey::from_slice(raw)?));
        }
        #[cfg(feature = "legacy")]
        if oid.matches(oid::OID_DSA) {
            let params_der = self
                .algorithm
                .parameters
                .as_deref()
                .ok_or(CryptoError::PkiError(
                    crate::error::PkiError::MalformedCertificate,
                ))?;
            let params = parse_dsa_params(params_der)?;
            let mut reader = Reader::new(&self.private_key);
            let x_bytes = reader.read_integer()?;
            if !reader.is_empty() {
                return Err(CryptoError::PkiError(
                    crate::error::PkiError::MalformedCertificate,
                ));
            }
            return Ok(PrivateKey::Dsa(DsaPrivateKey::from_bytes(params, x_bytes)?));
        }
        #[cfg(feature = "pqc")]
        if let Some(variant) = ml_dsa_from_oid(oid) {
            return Ok(PrivateKey::MlDsa(decode_ml_dsa_private_key(
                variant,
                &self.private_key,
            )?));
        }
        #[cfg(feature = "pqc")]
        if let Some(variant) = slh_dsa_from_oid(oid) {
            let key = if self.private_key.len() == variant.private_key_len() {
                SlhDsaPrivateKey::from_bytes(variant, &self.private_key)?
            } else {
                SlhDsaPrivateKey::from_seed(variant, &self.private_key)?
            };
            return Ok(PrivateKey::SlhDsa(key));
        }
        Err(CryptoError::UnsupportedOperation(
            "x509: unsupported private key algorithm",
        ))
    }
}

/// PKCS#8 `EncryptedPrivateKeyInfo`.
#[derive(Clone)]
pub struct EncryptedPrivateKeyInfo {
    /// Encryption algorithm identifier (PBES2 or a legacy PBE).
    pub algorithm: AlgorithmIdentifier,
    /// The encrypted PKCS#8 octets.
    pub encrypted_data: Vec<u8>,
}

impl core::fmt::Debug for EncryptedPrivateKeyInfo {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("EncryptedPrivateKeyInfo")
            .field("algorithm", &self.algorithm.oid)
            .finish()
    }
}

impl EncryptedPrivateKeyInfo {
    /// Parse DER `EncryptedPrivateKeyInfo`.
    pub fn parse(der: &[u8]) -> CryptoResult<Self> {
        let mut reader = Reader::new(der);
        let mut seq = reader.read_sequence()?;
        let algorithm = AlgorithmIdentifier::parse(&mut seq)?;
        let encrypted_data = seq.read_octet_string()?.to_vec();
        seq.expect_end()?;
        reader.expect_end()?;
        Ok(EncryptedPrivateKeyInfo {
            algorithm,
            encrypted_data,
        })
    }

    /// Encode as DER.
    pub fn encode(&self) -> Vec<u8> {
        let mut content = self.algorithm.encode();
        content.extend_from_slice(&der::octet_string(&self.encrypted_data));
        der::sequence(&content)
    }
}

/// Whether PKCS#1 RSA CRT components are consistent with `n`, `e`, and `d`.
///
/// Requires `n = p*q`, `dp = d mod (p-1)`, `dq = d mod (q-1)`,
/// `e*dp ≡ 1 (mod p-1)`, `e*dq ≡ 1 (mod q-1)`, and `q*qinv ≡ 1 (mod p)`.
#[allow(clippy::too_many_arguments)]
#[must_use]
pub fn rsa_crt_components_consistent(
    n: &[u8],
    e: &[u8],
    d: &[u8],
    p: &[u8],
    q: &[u8],
    dp: &[u8],
    dq: &[u8],
    qinv: &[u8],
) -> bool {
    let n = Bn::from_be_bytes(n);
    let e = Bn::from_be_bytes(e);
    let d = Bn::from_be_bytes(d);
    let p = Bn::from_be_bytes(p);
    let q = Bn::from_be_bytes(q);
    let dp = Bn::from_be_bytes(dp);
    let dq = Bn::from_be_bytes(dq);
    let qinv = Bn::from_be_bytes(qinv);
    if p.is_zero() || q.is_zero() || n.is_zero() || e.is_zero() || d.is_zero() {
        return false;
    }
    if p.mul(&q) != n {
        return false;
    }
    let Ok(p1) = p.sub(&Bn::one()) else {
        return false;
    };
    let Ok(q1) = q.sub(&Bn::one()) else {
        return false;
    };
    if p1.is_zero() || q1.is_zero() {
        return false;
    }
    dp == d.modulus(&p1)
        && dq == d.modulus(&q1)
        && e.mul(&dp).modulus(&p1).is_one()
        && e.mul(&dq).modulus(&q1).is_one()
        && q.mul(&qinv).modulus(&p).is_one()
}

/// Encode an EC private key as RFC 5915 `ECPrivateKey`, including the public
/// key.
#[cfg(test)]
pub(crate) fn encode_ec_private_key(
    curve_oid: &'static [u64],
    scalar: &Bn,
    public_key: Option<&[u8]>,
) -> CryptoResult<Vec<u8>> {
    let curve = ec_curve_from_oid(curve_oid)?;
    let width = ec::field_bytes(&curve);
    let mut content = der::integer(&[1]);
    let mut scalar_bytes = scalar.to_be_bytes_padded(width)?;
    content.extend_from_slice(&der::octet_string(&scalar_bytes));
    scalar_bytes.zeroize();
    content.extend_from_slice(&der::explicit(
        0,
        &der::oid(&ObjectIdentifier::from_static(curve_oid)),
    ));
    if let Some(public_key) = public_key {
        content.extend_from_slice(&der::explicit(1, &der::bit_string(0, public_key)));
    }
    Ok(der::sequence(&content))
}

/// Parse an RFC 5915 `ECPrivateKey`, returning the curve OID and scalar.
///
/// The curve is taken from the embedded `[0] parameters` when present,
/// falling back to the PKCS#8 algorithm parameters.
pub(crate) fn parse_ec_private_key(
    der: &[u8],
    algorithm: &AlgorithmIdentifier,
) -> CryptoResult<(ObjectIdentifier, Bn)> {
    let mut reader = Reader::new(der);
    let mut seq = reader.read_sequence()?;
    let version = seq.read_integer_i64()?;
    if version != 1 {
        return Err(CryptoError::PkiError(
            crate::error::PkiError::MalformedCertificate,
        ));
    }
    let mut scalar = Bn::from_be_bytes(seq.read_octet_string()?);
    let curve_result = (|| -> CryptoResult<ObjectIdentifier> {
        let mut curve_oid = None;
        while !seq.is_empty() {
            let tag = seq.peek_tag()?;
            match tag.number {
                0 if tag.class == der::Class::ContextSpecific => {
                    let mut inner = seq.read_explicit(0)?;
                    let oid = inner.read_oid()?;
                    inner.expect_end()?;
                    curve_oid = Some(oid);
                }
                1 if tag.class == der::Class::ContextSpecific => {
                    // RFC 5915 uses EXPLICIT tags: [1] wraps a BIT STRING.
                    let mut inner = seq.read_explicit(1)?;
                    inner.read_bit_string()?;
                    inner.expect_end()?;
                }
                _ => {
                    return Err(CryptoError::PkiError(
                        crate::error::PkiError::MalformedCertificate,
                    ))
                }
            }
        }
        match curve_oid {
            Some(value) => Ok(value),
            None => {
                let params = algorithm
                    .parameters
                    .as_deref()
                    .ok_or(CryptoError::PkiError(
                        crate::error::PkiError::MalformedCertificate,
                    ))?;
                let mut reader = Reader::new(params);
                let oid = reader.read_oid()?;
                reader.expect_end()?;
                Ok(oid)
            }
        }
    })();
    reader.expect_end()?;
    match curve_result {
        Ok(curve_oid) => Ok((curve_oid, scalar)),
        Err(err) => {
            scalar.zeroize();
            Err(err)
        }
    }
}

/// Unwrap an RFC 8410 `CurvePrivateKey` octet string, tolerating both the
/// nested OCTET STRING form OpenSSL emits and the bare form.
fn unwrap_curve_key(bytes: &[u8], expected_len: usize) -> CryptoResult<&[u8]> {
    let inner: &[u8] = if bytes.len() == expected_len {
        bytes
    } else {
        let mut reader = Reader::new(bytes);
        reader.read_octet_string()?
    };
    if inner.len() != expected_len {
        return Err(CryptoError::PkiError(
            crate::error::PkiError::MalformedCertificate,
        ));
    }
    Ok(inner)
}

/// Parse `DSA-Params ::= SEQUENCE { p, q, g }`.
#[cfg(feature = "legacy")]
pub(crate) fn parse_dsa_params(der: &[u8]) -> CryptoResult<DsaParams> {
    let mut reader = Reader::new(der);
    let mut seq = reader.read_sequence()?;
    let p = seq.read_integer()?;
    let q = seq.read_integer()?;
    let g = seq.read_integer()?;
    seq.expect_end()?;
    reader.expect_end()?;
    DsaParams::from_components(p, q, g)
}

/// Decode an ML-DSA private key from PKCS#8 octets.
///
/// Accepts the bare FIPS 204 encoding, the 32-byte seed, and the OpenSSL
/// wrapper `SEQUENCE { OCTET STRING seed, OCTET STRING expanded-key }`.
#[cfg(feature = "pqc")]
fn decode_ml_dsa_private_key(variant: MlDsaVariant, bytes: &[u8]) -> CryptoResult<MlDsaPrivateKey> {
    if let Ok(seed) = <&[u8; 32]>::try_from(bytes) {
        return MlDsaPrivateKey::from_seed(variant, seed);
    }
    if bytes.len() == crate::ml_dsa::private_key_size(variant) {
        return MlDsaPrivateKey::from_bytes(variant, bytes);
    }
    let mut reader = Reader::new(bytes);
    let mut seq = reader.read_sequence()?;
    let first = seq.read_octet_string()?;
    if let Ok(seed) = <&[u8; 32]>::try_from(first) {
        return MlDsaPrivateKey::from_seed(variant, seed);
    }
    MlDsaPrivateKey::from_bytes(variant, first)
}

/// Map an EC curve OID to its [`Curve`](crate::internal::ec::Curve).
#[cfg(test)]
pub(crate) fn ec_curve_from_oid(oid: &[u64]) -> CryptoResult<crate::internal::ec::Curve> {
    if oid == oid::OID_SM2 {
        return Ok(crate::sm2::sm2_curve());
    }
    let curve_id = curve_id_from_oid_slice(oid).ok_or(CryptoError::UnsupportedOperation(
        "x509: unsupported named curve",
    ))?;
    Ok(ec::curve(curve_id))
}

/// Map a curve OID to the NIST curve id.
pub(crate) fn curve_id_from_oid(oid: &ObjectIdentifier) -> Option<CurveId> {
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

#[cfg(test)]
fn curve_id_from_oid_slice(oid: &[u64]) -> Option<CurveId> {
    if oid == oid::OID_SECP256R1 {
        Some(CurveId::P256)
    } else if oid == oid::OID_SECP384R1 {
        Some(CurveId::P384)
    } else if oid == oid::OID_SECP521R1 {
        Some(CurveId::P521)
    } else {
        None
    }
}

/// The OID of a NIST curve.
pub(crate) fn curve_id_to_oid(curve: CurveId) -> &'static [u64] {
    match curve {
        CurveId::P256 => oid::OID_SECP256R1,
        CurveId::P384 => oid::OID_SECP384R1,
        CurveId::P521 => oid::OID_SECP521R1,
    }
}

/// The OID of an ML-DSA parameter set.
#[cfg(feature = "pqc")]
pub(crate) fn ml_dsa_oid(variant: MlDsaVariant) -> &'static [u64] {
    match variant {
        MlDsaVariant::MlDsa44 => oid::OID_ML_DSA_44,
        MlDsaVariant::MlDsa65 => oid::OID_ML_DSA_65,
        MlDsaVariant::MlDsa87 => oid::OID_ML_DSA_87,
    }
}

/// Look up an ML-DSA parameter set by OID.
#[cfg(feature = "pqc")]
pub(crate) fn ml_dsa_from_oid(oid: &ObjectIdentifier) -> Option<MlDsaVariant> {
    [
        MlDsaVariant::MlDsa44,
        MlDsaVariant::MlDsa65,
        MlDsaVariant::MlDsa87,
    ]
    .into_iter()
    .find(|variant| oid.matches(ml_dsa_oid(*variant)))
}

/// The OID of an SLH-DSA parameter set.
#[cfg(feature = "pqc")]
pub(crate) fn slh_dsa_oid(variant: SlhDsaVariant) -> &'static [u64] {
    match variant {
        SlhDsaVariant::Sha2_128s => oid::OID_SLH_DSA_SHA2_128S,
        SlhDsaVariant::Sha2_128f => oid::OID_SLH_DSA_SHA2_128F,
        SlhDsaVariant::Sha2_192s => oid::OID_SLH_DSA_SHA2_192S,
        SlhDsaVariant::Sha2_192f => oid::OID_SLH_DSA_SHA2_192F,
        SlhDsaVariant::Sha2_256s => oid::OID_SLH_DSA_SHA2_256S,
        SlhDsaVariant::Sha2_256f => oid::OID_SLH_DSA_SHA2_256F,
        SlhDsaVariant::Shake_128s => oid::OID_SLH_DSA_SHAKE_128S,
        SlhDsaVariant::Shake_128f => oid::OID_SLH_DSA_SHAKE_128F,
        SlhDsaVariant::Shake_192s => oid::OID_SLH_DSA_SHAKE_192S,
        SlhDsaVariant::Shake_192f => oid::OID_SLH_DSA_SHAKE_192F,
        SlhDsaVariant::Shake_256s => oid::OID_SLH_DSA_SHAKE_256S,
        SlhDsaVariant::Shake_256f => oid::OID_SLH_DSA_SHAKE_256F,
    }
}

/// Look up an SLH-DSA parameter set by OID.
#[cfg(feature = "pqc")]
pub(crate) fn slh_dsa_from_oid(oid: &ObjectIdentifier) -> Option<SlhDsaVariant> {
    SlhDsaVariant::all()
        .iter()
        .find(|variant| oid.matches(slh_dsa_oid(**variant)))
        .copied()
}

#[cfg(test)]
mod zeroize_tests {
    use super::*;
    use alloc::format;

    #[test]
    fn private_key_debug_is_redacted_across_all_variants() {
        let ed = PrivateKey::Ed25519(Ed25519PrivateKey::from_bytes([0x42u8; 32]));
        assert_eq!(format!("{ed:?}"), "PrivateKey::Ed25519");

        let ec = PrivateKey::Ec(EcdsaPrivateKey::from_bytes(CurveId::P256, &[0x77u8; 32]).unwrap());
        assert_eq!(format!("{ec:?}"), "PrivateKey::Ec(P256)");

        let sm2 = PrivateKey::Sm2(Sm2PrivateKey::from_bytes(&[0x55u8; 32]).unwrap());
        assert_eq!(format!("{sm2:?}"), "PrivateKey::Sm2");

        let ed448 = PrivateKey::Ed448(Ed448PrivateKey::from_bytes([0x22u8; 57]));
        assert_eq!(format!("{ed448:?}"), "PrivateKey::Ed448");

        let x25519 = PrivateKey::X25519(X25519PrivateKey::from_bytes([0x44u8; 32]));
        assert_eq!(format!("{x25519:?}"), "PrivateKey::X25519");

        let x448 = PrivateKey::X448(X448PrivateKey::from_bytes([0x33u8; 56]));
        assert_eq!(format!("{x448:?}"), "PrivateKey::X448");

        let rsa_sk = RsaPrivateKey::from_components(
            &[15],
            &[3],
            &[3],
            Some(&[5]),
            Some(&[3]),
            Some(&[3]),
            Some(&[1]),
            Some(&[2]),
        )
        .unwrap();
        assert_eq!(format!("{:?}", PrivateKey::Rsa(rsa_sk)), "PrivateKey::Rsa");

        #[cfg(feature = "legacy")]
        {
            let params = DsaParams::from_components(&[23], &[11], &[2]).unwrap();
            let dsa_sk = DsaPrivateKey::from_bytes(params, &[7]).unwrap();
            assert_eq!(format!("{:?}", PrivateKey::Dsa(dsa_sk)), "PrivateKey::Dsa");
        }

        #[cfg(feature = "pqc")]
        {
            let ml_sk = MlDsaPrivateKey::from_seed(MlDsaVariant::MlDsa44, &[0x61u8; 32]).unwrap();
            assert_eq!(
                format!("{:?}", PrivateKey::MlDsa(ml_sk)),
                "PrivateKey::MlDsa(MlDsa44)"
            );

            let slh_sk =
                SlhDsaPrivateKey::from_seed(SlhDsaVariant::Sha2_128f, &[0x62u8; 48]).unwrap();
            assert_eq!(
                format!("{:?}", PrivateKey::SlhDsa(slh_sk)),
                "PrivateKey::SlhDsa(Sha2_128f)"
            );
        }
    }

    #[test]
    fn private_key_info_debug_is_redacted_and_zeroize_clears_bytes() {
        let mut info = PrivateKeyInfo {
            algorithm: AlgorithmIdentifier::new(
                ObjectIdentifier::from_static(oid::OID_ED25519),
                None,
            ),
            private_key: vec![0x99u8; 34],
            attributes: None,
            public_key: None,
        };
        assert_eq!(
            format!("{info:?}"),
            format!(
                "PrivateKeyInfo {{ algorithm: {:?}, .. }}",
                info.algorithm.oid
            )
        );
        assert!(!info.private_key.is_empty());

        info.zeroize_secrets();
        assert!(info.private_key.is_empty());
    }
}
