//! Unit tests for the X.509 / PKCS support.
//!
//! The fixtures under `tests/data/pki` were generated with the vendored
//! OpenSSL 3.5.8 CLI (see `docs/algorithms-status.md` section 3):
//!
//! ```text
//! openssl req -x509 -newkey rsa:2048 ...            # ca.pem (CA:TRUE, pathlen:1)
//! openssl x509 -req -CA ca.pem -CAkey ca.key ...    # leaf.pem (SAN/KU/EKU/AKI)
//! openssl req -x509 -newkey ec|ed25519|...          # ec/ed/sm2/mldsa/slhdsa
//! openssl ca -gencrl                                # crl.pem
//! openssl pkcs8 -topk8 [-v1 PBE-SHA1-3DES] ...      # *pkcs8*.pem (pass: crown-test)
//! ```

use alloc::string::ToString;
use alloc::vec::Vec;

use crate::asn1::der::Reader;
use crate::asn1::oid;
use crate::asn1::pem;
use crate::asn1::time::Asn1Time;
use crate::error::CryptoError;
use crate::x509::algorithm::{Hash, SignatureAlgorithm};
use crate::x509::cert::{Certificate, CertificateBuilder};
use crate::x509::crl::{CertificateList, RevokedCertificate};
use crate::x509::csr::CertificationRequest;
use crate::x509::extensions::{
    basic_constraints, extended_key_usage, key_usage, subject_alt_name, GeneralName, KeyUsage,
};
use crate::x509::keys::{
    EncryptedPrivateKeyInfo, PrivateKey, PrivateKeyInfo, PublicKey, SubjectPublicKeyInfo,
};
use crate::x509::name::Name;

const CA_PEM: &str = include_str!("../../tests/data/pki/ca.pem");
const LEAF_PEM: &str = include_str!("../../tests/data/pki/leaf.pem");
const LEAF_CSR_PEM: &str = include_str!("../../tests/data/pki/leaf.csr");
const EC_PEM: &str = include_str!("../../tests/data/pki/ec.pem");
const ED_PEM: &str = include_str!("../../tests/data/pki/ed.pem");
const SM2_PEM: &str = include_str!("../../tests/data/pki/sm2.pem");
const SM2_STDID_PEM: &str = include_str!("../../tests/data/pki/sm2_stdid.pem");
#[cfg(feature = "pqc")]
const MLDSA_PEM: &str = include_str!("../../tests/data/pki/mldsa.pem");
#[cfg(feature = "pqc")]
const SLHDSA_PEM: &str = include_str!("../../tests/data/pki/slhdsa.pem");
const CRL_PEM: &str = include_str!("../../tests/data/pki/crl.pem");
const POLICIES_PEM: &str = include_str!("../../tests/data/pki/policies.pem");
const CRLDP_PEM: &str = include_str!("../../tests/data/pki/crldp.pem");
const RSA_PKCS8_PEM: &str = include_str!("../../tests/data/pki/rsa_pkcs8.pem");
const RSA_PKCS8_PBES2_PEM: &str = include_str!("../../tests/data/pki/rsa_pkcs8_pbes2.pem");
const RSA_PKCS8_3DES_PEM: &str = include_str!("../../tests/data/pki/rsa_pkcs8_3des.pem");
const EC_PKCS8_PEM: &str = include_str!("../../tests/data/pki/ec_pkcs8.pem");
const ED_PKCS8_PEM: &str = include_str!("../../tests/data/pki/ed_pkcs8.pem");
const SM2_PKCS8_PEM: &str = include_str!("../../tests/data/pki/sm2_pkcs8.pem");
#[cfg(feature = "pqc")]
const MLDSA_PKCS8_PEM: &str = include_str!("../../tests/data/pki/mldsa_pkcs8.pem");
const EC_PKCS8_PBES2_PEM: &str = include_str!("../../tests/data/pki/ec_pkcs8_pbes2.pem");

const PASSWORD: &[u8] = b"crown-test";

/// A deterministic RNG for signing tests.
struct TestRng(u64);

impl crate::rng::CryptoRng for TestRng {
    fn try_fill_bytes(&mut self, out: &mut [u8]) -> crate::error::CryptoResult<()> {
        for byte in out.iter_mut() {
            self.0 = self
                .0
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            *byte = (self.0 >> 33) as u8;
        }
        Ok(())
    }
}

fn cert(pem_text: &str) -> Certificate {
    Certificate::from_pem(pem_text).unwrap()
}

fn der_of(pem_text: &str) -> Vec<u8> {
    pem::parse_first(pem_text).unwrap().into_data()
}

fn private_key(pem_text: &str) -> PrivateKey {
    let block = pem::parse_first(pem_text).unwrap();
    let info = PrivateKeyInfo::parse(&block.data).unwrap();
    info.decode().unwrap()
}

/// `(algorithm, key)` from a PKCS#8 public/private pair.
fn key_pair(key_pem: &str) -> (PrivateKey, PublicKey) {
    let key = private_key(key_pem);
    let public = key.public_key().unwrap();
    (key, public)
}

#[test]
fn rsa_chain_parses_and_verifies() {
    let ca = cert(CA_PEM);
    let leaf = cert(LEAF_PEM);

    assert_eq!(ca.tbs().version, 2);
    assert!(ca.tbs().is_ca());
    assert_eq!(ca.tbs().basic_constraints().unwrap().path_len, Some(1));
    assert_eq!(ca.subject().common_name().unwrap(), "Crown Test Root CA");
    assert_eq!(ca.subject().country().unwrap(), "CN");
    assert_eq!(
        ca.subject().to_string(),
        "C=CN,O=Crown Test,CN=Crown Test Root CA"
    );
    assert!(ca.is_self_signed());
    ca.verify_signature(ca.public_key()).unwrap();

    assert_eq!(leaf.subject().common_name().unwrap(), "leaf.crown.example");
    assert_eq!(leaf.issuer().common_name().unwrap(), "Crown Test Root CA");
    assert!(!leaf.tbs().is_ca());
    leaf.verify_signature(ca.public_key()).unwrap();

    // Extension decoding.
    let san = leaf.tbs().subject_alt_names().unwrap();
    assert_eq!(san.len(), 3);
    assert!(matches!(&san[0], GeneralName::DnsName(name) if name == "leaf.crown.example"));
    assert!(matches!(&san[1], GeneralName::DnsName(name) if name == "alt.crown.example"));
    assert!(matches!(&san[2], GeneralName::IpAddress(ip) if ip == &[127, 0, 0, 1]));
    let ku = leaf.tbs().key_usage().unwrap();
    assert!(ku.digital_signature && ku.key_encipherment);
    assert!(!ku.key_cert_sign);
    let eku = leaf.tbs().extended_key_usage().unwrap();
    assert!(eku.contains(oid::OID_KP_SERVER_AUTH));
    assert!(eku.contains(oid::OID_KP_CLIENT_AUTH));
    assert!(!eku.contains(oid::OID_KP_CODE_SIGNING));
    assert!(leaf.tbs().subject_key_identifier().is_some());
    assert!(leaf.tbs().authority_key_identifier().is_some());

    // Chain verification with an explicit "now" inside the validity window.
    let now = 1_800_000_000; // 2027-01
    assert_eq!(leaf.verify(&ca, Some(now)), Ok(()));
    // A time before the certificate exists must fail.
    assert_eq!(
        leaf.verify(&ca, Some(0)),
        Err(CryptoError::PkiError(crate::error::PkiError::Validity))
    );

    // Re-encoding is byte-exact.
    assert_eq!(leaf.encode(), der_of(LEAF_PEM));
    assert_eq!(ca.encode(), der_of(CA_PEM));
}

#[test]
fn self_signed_algorithms_verify() {
    #[allow(unused_mut)]
    let mut cases = alloc::vec![("ec", EC_PEM), ("ed", ED_PEM), ("sm2-stdid", SM2_STDID_PEM),];
    #[cfg(feature = "pqc")]
    cases.extend([("mldsa", MLDSA_PEM), ("slhdsa", SLHDSA_PEM)]);
    let expected = cases.len();
    let mut checked = 0;
    for (name, pem_text) in cases {
        let certificate = cert(pem_text);
        assert!(certificate.is_self_signed(), "{name}: not self-signed");
        assert!(
            certificate
                .verify_signature(certificate.public_key())
                .is_ok(),
            "{name}: self-signature did not verify"
        );
        assert_eq!(certificate.encode(), der_of(pem_text), "{name}: re-encode");
        assert_eq!(
            certificate.to_pem(),
            pem_text.replace("\r\n", "\n"),
            "{name}: PEM roundtrip"
        );
        checked += 1;
    }
    assert_eq!(checked, expected, "only {checked} algorithms verified");

    // OpenSSL's provider CLI signs SM2 with an empty ID unless `distid` is
    // set, so that fixture verifies only through the explicit-ID API; the
    // default (GM/T) identity must not verify it.
    let open_ssl_default = cert(SM2_PEM);
    open_ssl_default
        .verify_signature_with_sm2_id(open_ssl_default.public_key(), b"")
        .unwrap();
    assert_eq!(
        open_ssl_default.verify_signature(open_ssl_default.public_key()),
        Err(crate::error::CryptoError::AuthenticationFailed)
    );
}

#[test]
fn tampered_signature_is_rejected() {
    let ca = cert(CA_PEM);
    let mut der = der_of(LEAF_PEM);
    let last = der.len() - 1;
    der[last] ^= 0x01;
    let tampered = Certificate::parse(&der).unwrap();
    let result = tampered.verify_signature(ca.public_key());
    assert_eq!(result, Err(CryptoError::AuthenticationFailed));

    // A mismatch between the inner TBSCertificate signature algorithm and the
    // outer Certificate signatureAlgorithm must fail authentication.
    let leaf = cert(LEAF_PEM);
    let mut mismatched_content = leaf.tbs_der().to_vec();
    mismatched_content.extend_from_slice(
        &SignatureAlgorithm::RsaPkcs1v15(Hash::Sha384)
            .to_identifier()
            .encode(),
    );
    mismatched_content.extend_from_slice(&crate::asn1::der::bit_string(0, leaf.signature()));
    let mismatched = Certificate::parse(&crate::asn1::der::sequence(&mismatched_content)).unwrap();
    assert_eq!(
        mismatched.verify_signature(ca.public_key()),
        Err(CryptoError::AuthenticationFailed)
    );
}

#[test]
fn csr_parses_verifies_and_builds() {
    let csr = CertificationRequest::from_pem(LEAF_CSR_PEM).unwrap();
    assert_eq!(csr.info().version, 0);
    assert_eq!(
        csr.info().subject.common_name().unwrap(),
        "leaf.crown.example"
    );
    csr.verify_signature().unwrap();
    assert_eq!(csr.encode(), der_of(LEAF_CSR_PEM));

    // Tampering with the CSR signature fails authentication.
    let mut tampered_csr_der = der_of(LEAF_CSR_PEM);
    let last = tampered_csr_der.len() - 1;
    tampered_csr_der[last] ^= 0x01;
    let tampered_csr = CertificationRequest::parse(&tampered_csr_der).unwrap();
    assert_eq!(
        tampered_csr.verify_signature(),
        Err(CryptoError::AuthenticationFailed)
    );

    // Build one with our own key.
    let (key, public) = key_pair(EC_PKCS8_PEM);
    let spki = SubjectPublicKeyInfo::from_public_key(&public).unwrap();
    let mut rng = TestRng(42);
    let built = CertificationRequest::build(
        Name::from_common_name("built.crown.example"),
        spki,
        Vec::new(),
        SignatureAlgorithm::Ecdsa(Hash::Sha256),
        &key,
        &mut rng,
    )
    .unwrap();
    built.verify_signature().unwrap();
    let reparsed = CertificationRequest::parse(&built.encode()).unwrap();
    reparsed.verify_signature().unwrap();
    assert_eq!(
        reparsed.info().subject.common_name().unwrap(),
        "built.crown.example"
    );
}

#[test]
fn crl_parses_and_verifies() {
    let ca = cert(CA_PEM);
    let crl = CertificateList::from_pem(CRL_PEM).unwrap();
    assert_eq!(crl.tbs().issuer, ca.tbs().subject);
    crl.verify_signature(ca.public_key()).unwrap();
    assert_eq!(crl.encode(), der_of(CRL_PEM));
    assert_eq!(crl.to_pem(), CRL_PEM.replace("\r\n", "\n"));
    // The freshly generated CRL has no revoked entries.
    assert!(crl.tbs().revoked_certificates.is_empty());
    assert!(crl.is_revoked(&[0x01]).is_none());

    // A CRL we build ourselves is verifiable.
    let (key, _) = key_pair(RSA_PKCS8_PEM);
    let mut rng = TestRng(7);
    let built = CertificateList::build(
        ca.tbs().subject.clone(),
        Asn1Time::from_unix(1_800_000_000, true),
        Some(Asn1Time::from_unix(1_802_000_000, true)),
        alloc::vec![RevokedCertificate {
            serial_number: alloc::vec![0x2a],
            revocation_date: Asn1Time::from_unix(1_790_000_000, true),
            extensions: Vec::new(),
        }],
        Vec::new(),
        SignatureAlgorithm::RsaPkcs1v15(Hash::Sha256),
        &key,
        &mut rng,
    )
    .unwrap();
    let signer = key.public_key().unwrap();
    built.verify_signature(&signer).unwrap();
    assert!(built.is_revoked(&[0x2a]).is_some());
    let reparsed = CertificateList::parse(&built.encode()).unwrap();
    reparsed.verify_signature(&signer).unwrap();
    assert_eq!(reparsed.tbs().revoked_certificates.len(), 1);
}

#[test]
fn pkcs8_keys_decode_to_matching_public_keys() {
    assert_eq!(
        private_key(RSA_PKCS8_PEM)
            .public_key()
            .unwrap()
            .to_algorithm_and_key()
            .unwrap(),
        cert(LEAF_PEM).public_key().to_algorithm_and_key().unwrap()
    );
    #[allow(unused_mut)]
    let mut cases = alloc::vec![
        ("ec", EC_PKCS8_PEM, EC_PEM),
        ("ed", ED_PKCS8_PEM, ED_PEM),
        ("sm2", SM2_PKCS8_PEM, SM2_PEM),
    ];
    #[cfg(feature = "pqc")]
    cases.push(("mldsa", MLDSA_PKCS8_PEM, MLDSA_PEM));
    let expected = cases.len();
    let mut checked = 0;
    for (name, key_pem, cert_pem) in cases {
        let key = private_key(key_pem);
        let expected = cert(cert_pem);
        assert_eq!(
            key.public_key().unwrap().to_algorithm_and_key().unwrap(),
            expected.public_key().to_algorithm_and_key().unwrap(),
            "{name}: private key does not match certificate"
        );
        checked += 1;
    }
    assert_eq!(checked, expected, "only {checked} key pairs checked");
}

#[test]
fn pkcs8_encrypted_keys_decrypt() {
    for (name, pem_text) in [
        ("pbes2-rsa", RSA_PKCS8_PBES2_PEM),
        ("pbes2-ec", EC_PKCS8_PBES2_PEM),
        ("legacy-3des", RSA_PKCS8_3DES_PEM),
    ] {
        let block = pem::parse_first(pem_text).unwrap();
        assert_eq!(block.label, "ENCRYPTED PRIVATE KEY");
        let info = EncryptedPrivateKeyInfo::parse(&block.data).unwrap();
        let decrypted = crate::x509::pbe::decrypt_private_key(&info, PASSWORD).unwrap();
        let key = decrypted.decode().unwrap();
        assert!(
            key.public_key().is_ok(),
            "{name}: decrypted key did not decode"
        );
        // Wrong password must fail (never silently succeed).
        let wrong = crate::x509::pbe::decrypt_private_key(&info, b"wrong");
        assert_eq!(
            wrong.err(),
            Some(CryptoError::PkiError(crate::error::PkiError::Other(
                "pkcs: invalid padding"
            ))),
            "{name}: wrong password accepted"
        );
    }

    // The PBES2-encrypted RSA key must equal the plaintext one.
    let block = pem::parse_first(RSA_PKCS8_PBES2_PEM).unwrap();
    let info = EncryptedPrivateKeyInfo::parse(&block.data).unwrap();
    let decrypted = crate::x509::pbe::decrypt_private_key(&info, PASSWORD).unwrap();
    assert_eq!(
        decrypted
            .decode()
            .unwrap()
            .public_key()
            .unwrap()
            .to_algorithm_and_key()
            .unwrap(),
        private_key(RSA_PKCS8_PEM)
            .public_key()
            .unwrap()
            .to_algorithm_and_key()
            .unwrap()
    );
}

#[test]
fn encrypted_key_roundtrip_through_our_encoder() {
    let key = private_key(EC_PKCS8_PEM);
    let PrivateKey::Ec(ec_sk) = &key else {
        unreachable!()
    };
    let scalar = crate::internal::bn::Bn::from_be_bytes(&ec_sk.to_bytes());
    let point = match key.public_key().unwrap() {
        PublicKey::Ec(ec_pk) => ec_pk.to_sec1_bytes(),
        _ => unreachable!(),
    };
    let ec_key =
        crate::x509::keys::encode_ec_private_key(oid::OID_SECP256R1, &scalar, Some(&point))
            .unwrap();
    let info = PrivateKeyInfo {
        algorithm: crate::x509::algorithm::AlgorithmIdentifier::new(
            crate::asn1::oid::ObjectIdentifier::new(oid::OID_EC_PUBLIC_KEY).unwrap(),
            Some(crate::asn1::der::oid(
                &crate::asn1::oid::ObjectIdentifier::new(oid::OID_SECP256R1).unwrap(),
            )),
        ),
        private_key: ec_key,
        attributes: None,
        public_key: Some(point),
    };
    let mut rng = TestRng(11);
    let encrypted = crate::x509::pbe::encrypt_private_key(
        &info.encode(),
        PASSWORD,
        crate::x509::pbe::Pbes2Cipher::Aes256Cbc { iv: Vec::new() },
        2048,
        &mut rng,
    )
    .unwrap();
    let decrypted = crate::x509::pbe::decrypt_private_key(&encrypted, PASSWORD).unwrap();
    let decoded = decrypted.decode().unwrap();
    assert_eq!(
        decoded
            .public_key()
            .unwrap()
            .to_algorithm_and_key()
            .unwrap(),
        key.public_key().unwrap().to_algorithm_and_key().unwrap()
    );
    // Roundtrip the EncryptedPrivateKeyInfo container itself.
    let reparsed = EncryptedPrivateKeyInfo::parse(&encrypted.encode()).unwrap();
    assert_eq!(reparsed.algorithm, encrypted.algorithm);
}

#[test]
fn certificate_builder_signs_and_parses() {
    let (key, public) = key_pair(EC_PKCS8_PEM);
    let subject = Name::from_common_name("builder.crown.example");
    let spki = SubjectPublicKeyInfo::from_public_key(&public).unwrap();
    let mut builder = CertificateBuilder::new(
        subject.clone(),
        spki,
        SignatureAlgorithm::Ecdsa(Hash::Sha256),
    );
    builder = builder
        .serial(alloc::vec![0x01, 0x00])
        .validity(
            Asn1Time::from_unix(1_700_000_000, true),
            Asn1Time::from_unix(2_000_000_000, true),
        )
        .extension(basic_constraints(true, Some(0)))
        .extension(key_usage(KeyUsage {
            key_cert_sign: true,
            crl_sign: true,
            ..Default::default()
        }))
        .extension(subject_alt_name(
            &["builder.crown.example".to_string()],
            &[[10, 0, 0, 1]],
        ))
        .extension(extended_key_usage(&[oid::OID_KP_SERVER_AUTH]));
    let mut rng = TestRng(3);
    let built = builder.sign(&key, &mut rng).unwrap();

    built.verify_signature(built.public_key()).unwrap();
    assert_eq!(built.serial_number(), &[0x01, 0x00]);
    assert!(built.tbs().is_ca());
    assert_eq!(built.tbs().basic_constraints().unwrap().path_len, Some(0));
    let san = built.tbs().subject_alt_names().unwrap();
    assert_eq!(san.len(), 2);
    assert!(matches!(&san[0], GeneralName::DnsName(name) if name == "builder.crown.example"));
    assert!(matches!(&san[1], GeneralName::IpAddress(ip) if ip == &[10, 0, 0, 1]));

    // The generated DER must parse back into an equivalent structure.
    let reparsed = Certificate::parse(&built.encode()).unwrap();
    reparsed.verify_signature(reparsed.public_key()).unwrap();
    assert_eq!(
        reparsed.subject().common_name().unwrap(),
        "builder.crown.example"
    );
    assert_eq!(reparsed.encode(), built.encode());
    assert_eq!(
        reparsed.public_key().to_algorithm_and_key().unwrap(),
        key.public_key().unwrap().to_algorithm_and_key().unwrap()
    );
}

#[test]
fn signing_algorithms_roundtrip() {
    let mut rng = TestRng(99);
    let message = b"crown x509 signing test";
    #[allow(unused_mut)]
    let mut cases = alloc::vec![
        (
            private_key(RSA_PKCS8_PEM),
            SignatureAlgorithm::RsaPkcs1v15(Hash::Sha256),
        ),
        (
            private_key(RSA_PKCS8_PEM),
            SignatureAlgorithm::RsaPss {
                hash: Hash::Sha256,
                salt_len: 32,
            },
        ),
        (
            private_key(EC_PKCS8_PEM),
            SignatureAlgorithm::Ecdsa(Hash::Sha384),
        ),
        (private_key(ED_PKCS8_PEM), SignatureAlgorithm::Ed25519),
        (private_key(SM2_PKCS8_PEM), SignatureAlgorithm::Sm2),
    ];
    #[cfg(feature = "pqc")]
    cases.push((
        private_key(MLDSA_PKCS8_PEM),
        SignatureAlgorithm::MlDsa(crate::ml_dsa::MlDsaVariant::MlDsa65),
    ));
    let expected = cases.len();
    let mut checked = 0;
    for (key, algorithm) in cases {
        let signature = key.sign(algorithm, message, &mut rng).unwrap();
        assert!(
            algorithm
                .verify(&key.public_key().unwrap(), message, &signature)
                .is_ok(),
            "{algorithm:?} signature did not verify"
        );
        // A different message must fail.
        let bad = algorithm.verify(&key.public_key().unwrap(), b"other", &signature);
        assert_eq!(
            bad,
            Err(crate::error::CryptoError::AuthenticationFailed),
            "{algorithm:?} verified the wrong message"
        );
        checked += 1;
    }
    assert_eq!(
        checked, expected,
        "only {checked} signature algorithms verified"
    );
}

#[test]
fn der_signature_helpers() {
    use crate::internal::bn::Bn;
    let r = Bn::from_be_bytes(&[0x80]);
    let s = Bn::from_be_bytes(&[0x7f]);
    let encoded = crate::x509::algorithm::encode_ecdsa_signature(&r, &s);
    let (r2, s2) = crate::x509::algorithm::decode_ecdsa_signature(&encoded).unwrap();
    assert_eq!(r, r2);
    assert_eq!(s, s2);
    // Known encoding: SEQUENCE { INTEGER 0x0080, INTEGER 0x7f }.
    assert_eq!(
        encoded,
        alloc::vec![0x30, 0x07, 0x02, 0x02, 0x00, 0x80, 0x02, 0x01, 0x7f]
    );
}

#[test]
fn algorithm_identifier_mapping() {
    for algorithm in [
        SignatureAlgorithm::RsaPkcs1v15(Hash::Sha256),
        SignatureAlgorithm::RsaPss {
            hash: Hash::Sha384,
            salt_len: 48,
        },
        SignatureAlgorithm::Ecdsa(Hash::Sha512),
        SignatureAlgorithm::Ed25519,
        SignatureAlgorithm::Ed448,
        SignatureAlgorithm::Sm2,
        #[cfg(feature = "legacy")]
        SignatureAlgorithm::Dsa(Hash::Sha256),
        #[cfg(feature = "pqc")]
        SignatureAlgorithm::MlDsa(crate::ml_dsa::MlDsaVariant::MlDsa44),
        #[cfg(feature = "pqc")]
        SignatureAlgorithm::SlhDsa(crate::slh_dsa::SlhDsaVariant::Sha2_128f),
    ] {
        let identifier = algorithm.to_identifier();
        let parsed = SignatureAlgorithm::from_identifier(&identifier).unwrap();
        assert_eq!(algorithm, parsed, "roundtrip failed for {algorithm:?}");
        // And the identifier survives DER encoding.
        let encoded = identifier.encode();
        let mut reader = Reader::new(&encoded);
        let reparsed = crate::x509::algorithm::AlgorithmIdentifier::parse(&mut reader).unwrap();
        assert_eq!(identifier, reparsed);
    }
}

#[cfg(not(feature = "legacy"))]
#[test]
fn legacy_signature_oids_rejected_without_legacy_feature() {
    use crate::asn1::oid::ObjectIdentifier;
    use crate::error::CryptoError;
    use crate::x509::algorithm::AlgorithmIdentifier;

    let legacy_oids: &[(&str, &[u64])] = &[
        ("md2WithRSAEncryption", oid::OID_MD2_WITH_RSA),
        ("md4WithRSAEncryption", oid::OID_MD4_WITH_RSA),
        ("md5WithRSAEncryption", oid::OID_MD5_WITH_RSA),
        ("dsaWithSHA1", oid::OID_DSA_WITH_SHA1),
        ("dsaWithSHA256", oid::OID_DSA_WITH_SHA256),
    ];

    for &(name, arcs) in legacy_oids {
        let alg = AlgorithmIdentifier::with_null(ObjectIdentifier::new(arcs).unwrap());
        let res = SignatureAlgorithm::from_identifier(&alg);
        assert!(
            matches!(res, Err(CryptoError::UnsupportedOperation(_))),
            "expected UnsupportedOperation for {name}, got {res:?}"
        );
    }
}

#[test]
fn name_parsing_and_rendering() {
    let ca = cert(CA_PEM);
    let name = ca.subject();
    assert_eq!(
        name.get(oid::OID_AT_COMMON_NAME).unwrap().text().unwrap(),
        "Crown Test Root CA"
    );
    assert_eq!(name.get_all(oid::OID_AT_ORGANIZATION).len(), 1);
    assert_eq!(name.organization().unwrap(), "Crown Test");
    // Roundtrip.
    let encoded = name.encode();
    let mut reader = Reader::new(&encoded);
    let reparsed = Name::parse(&mut reader).unwrap();
    assert_eq!(&reparsed, name);
    assert_eq!(reparsed.to_string(), name.to_string());
}

#[test]
fn extension_value_parsing_errors_are_reported() {
    // A basicConstraints value that is not a SEQUENCE must error.
    let extension = crate::x509::extensions::Extension::new(
        crate::asn1::oid::ObjectIdentifier::new(oid::OID_BASIC_CONSTRAINTS).unwrap(),
        true,
        alloc::vec![0x02, 0x01, 0x00],
    );
    assert_eq!(
        extension.parsed(),
        Err(CryptoError::Asn1Error(
            crate::error::Asn1Error::UnexpectedTag
        ))
    );
}

#[test]
fn validity_window_helpers() {
    let not_before = Asn1Time::parse_utc(b"230101000000Z").unwrap();
    let not_after = Asn1Time::parse_utc(b"280101000000Z").unwrap();
    let validity = crate::x509::cert::Validity {
        not_before,
        not_after,
    };
    let inside = Asn1Time::parse_utc(b"250101000000Z").unwrap().to_unix();
    assert!(validity.contains(inside));
    assert!(!validity.contains(not_before.to_unix() - 1));
}

#[test]
fn certificate_policies_parse_losslessly() {
    use crate::x509::extensions::{CertificatePolicies, ParsedExtension, PolicyQualifier};

    let certificate = cert(POLICIES_PEM);
    let extension = certificate
        .tbs()
        .extension(oid::OID_CERTIFICATE_POLICIES)
        .expect("certificatePolicies present");
    let ParsedExtension::CertificatePolicies(policies) = extension.parsed().unwrap() else {
        panic!("not certificatePolicies");
    };

    assert_eq!(policies.policies.len(), 2);
    assert_eq!(
        policies.policy_identifiers()[0].to_string(),
        "2.23.140.1.2.1"
    );
    let first = &policies.policies[0];
    assert_eq!(first.qualifiers.len(), 2);
    match &first.qualifiers[0] {
        PolicyQualifier::CpsUri(uri) => assert_eq!(uri, "http://cps.crown.example"),
        other => panic!("expected CPS URI, got {other:?}"),
    }
    match &first.qualifiers[1] {
        PolicyQualifier::UserNotice(notice) => {
            let text = notice.explicit_text.as_ref().expect("explicitText");
            assert_eq!(text.text().unwrap(), "crown test notice");
            // OpenSSL encodes DisplayText as VisibleString; the tag survives.
            assert_eq!(text.tag, crate::asn1::der::VISIBLE_STRING);
            let reference = notice.notice_ref.as_ref().expect("noticeRef");
            assert_eq!(reference.organization.text().unwrap(), "Crown Fixture");
            assert_eq!(reference.notice_numbers, vec![1, 2, 3]);
        }
        other => panic!("expected userNotice, got {other:?}"),
    }
    assert!(policies.policies[1].qualifiers.is_empty());
    assert_eq!(
        policies.policies[1].policy_identifier.to_string(),
        "1.2.3.4.5"
    );
    assert!(policies.contains(&[2, 23, 140, 1, 2, 1]));
    assert!(!policies.contains(&[1, 2, 3]));

    // The structured form re-encodes byte-exactly.
    assert_eq!(policies.encode(), extension.value);
    let reparsed = CertificatePolicies::parse(&extension.value).unwrap();
    assert_eq!(reparsed, policies);

    // An unknown qualifier survives a roundtrip as raw DER.
    let qualifier = PolicyQualifier::Other {
        oid: crate::asn1::oid::ObjectIdentifier::new(&[1, 2, 3, 4]).unwrap(),
        value: crate::asn1::der::octet_string(b"opaque"),
    };
    let encoded = qualifier.encode();
    assert_eq!(
        PolicyQualifier::parse(&mut Reader::new(&encoded)).unwrap(),
        qualifier
    );
}

#[test]
fn crl_distribution_points_parse_losslessly() {
    use crate::x509::extensions::{
        AuthorityInfoAccess, CrlDistributionPoints, GeneralName, ParsedExtension,
    };

    let certificate = cert(CRLDP_PEM);
    let extension = certificate
        .tbs()
        .extension(oid::OID_CRL_DISTRIBUTION_POINTS)
        .expect("crlDistributionPoints present");
    let ParsedExtension::CrlDistributionPoints(points) = extension.parsed().unwrap() else {
        panic!("not crlDistributionPoints");
    };

    assert_eq!(points.points.len(), 1);
    let point = &points.points[0];
    let name = point.distribution_point.as_ref().expect("fullName");
    assert_eq!(
        name.full_name.as_deref(),
        Some(
            &[GeneralName::Uri(String::from(
                "http://crl.crown.example/root.crl"
            ))][..]
        )
    );
    assert!(name.relative_name.is_none());
    // Key compromise (bit 1) and cessation of operation (bit 5).
    assert_eq!(point.reasons, Some(0x22));
    assert!(point.has_reason(1) && point.has_reason(5));
    assert!(!point.has_reason(2));
    assert_eq!(
        point.crl_issuer,
        vec![GeneralName::Uri(String::from("http://ca.crown.example"))]
    );
    assert_eq!(points.uris(), vec!["http://crl.crown.example/root.crl"]);

    // Byte-exact re-encode.
    assert_eq!(points.encode(), extension.value);
    assert_eq!(
        CrlDistributionPoints::parse(&extension.value).unwrap(),
        points
    );

    // The authorityInfoAccess next to it keeps every AccessDescription.
    let access = certificate
        .tbs()
        .extension(oid::OID_AUTHORITY_INFO_ACCESS)
        .expect("authorityInfoAccess present");
    let ParsedExtension::AuthorityInfoAccess(access) = access.parsed().unwrap() else {
        panic!("not authorityInfoAccess");
    };
    assert_eq!(access.descriptions.len(), 2);
    assert!(access.descriptions[0].method.matches(oid::OID_AD_OCSP));
    assert!(access.descriptions[1]
        .method
        .matches(oid::OID_AD_CA_ISSUERS));
    assert_eq!(access.ocsp_uris(), vec!["http://ocsp.crown.example"]);
    assert_eq!(
        access.ca_issuers_uris(),
        vec!["http://certs.crown.example/ca.crt"]
    );
    assert_eq!(access.encode(), access_extension_value(&certificate));
    assert_eq!(
        AuthorityInfoAccess::parse(&access_extension_value(&certificate)).unwrap(),
        access
    );
}

/// The raw value of a certificate's `authorityInfoAccess` extension.
fn access_extension_value(certificate: &Certificate) -> Vec<u8> {
    certificate
        .tbs()
        .extension(oid::OID_AUTHORITY_INFO_ACCESS)
        .expect("authorityInfoAccess present")
        .value
        .clone()
}

#[test]
fn subject_directory_attributes_roundtrip() {
    use crate::x509::extensions::{ParsedExtension, SubjectDirectoryAttributes};

    let attributes = SubjectDirectoryAttributes {
        attributes: alloc::vec![alloc::vec![crate::x509::attribute::Attribute::new(
            crate::asn1::oid::ObjectIdentifier::new(&[2, 5, 4, 3]).unwrap(),
            alloc::vec![crate::asn1::der::utf8_string("Dir Attribute")],
        )]],
    };
    let extension = crate::x509::extensions::Extension::new(
        crate::asn1::oid::ObjectIdentifier::new(oid::OID_SUBJECT_DIRECTORY_ATTRIBUTES).unwrap(),
        false,
        attributes.encode(),
    );
    let ParsedExtension::SubjectDirectoryAttributes(parsed) = extension.parsed().unwrap() else {
        panic!("not subjectDirectoryAttributes");
    };
    assert_eq!(parsed, attributes);
    assert_eq!(
        parsed.attributes[0][0].first_text().as_deref(),
        Some("Dir Attribute")
    );
    assert_eq!(parsed.encode(), attributes.encode());
}

#[test]
fn append_certs_from_pem_handles_bom_unclosed_blocks_non_utf8_headers_and_dedup() {
    use crate::ed25519::Ed25519PrivateKey;
    use crate::x509::{
        CertificateBuilder, Name, PrivateKey, SignatureAlgorithm, Store, SubjectPublicKeyInfo,
    };

    let mut rng = TestRng(0x5045_4d31);
    let make_ca = |cn: &str, seed: u8, rng: &mut TestRng| -> Certificate {
        let sk = PrivateKey::Ed25519(Ed25519PrivateKey::from_bytes([seed; 32]));
        let spki = SubjectPublicKeyInfo::from_public_key(&sk.public_key().unwrap()).unwrap();
        let dn = Name::from_common_name(cn);
        CertificateBuilder::new(dn.clone(), spki, SignatureAlgorithm::Ed25519)
            .serial(alloc::vec![seed])
            .validity(
                crate::asn1::time::Asn1Time::new(2025, 1, 1, 0, 0, 0, true).unwrap(),
                crate::asn1::time::Asn1Time::new(2035, 1, 1, 0, 0, 0, true).unwrap(),
            )
            .issuer(dn)
            .sign(&sk, rng)
            .unwrap()
    };

    let ca1 = make_ca("Crown Test Root 1", 0x11, &mut rng);
    let ca2 = make_ca("Crown Test Root 2", 0x22, &mut rng);
    let ca3 = make_ca("Crown Test Root 3", 0x33, &mut rng);

    // Leading UTF-8 BOM right before `-----BEGIN CERTIFICATE-----` must not skip ca1.
    let mut bom_single = alloc::vec![0xef, 0xbb, 0xbf];
    bom_single.extend_from_slice(ca1.to_pem().as_bytes());
    let mut bom_store = Store::new();
    assert!(bom_store.append_certs_from_pem(&bom_single));
    assert_eq!(bom_store.trusted_certificates().len(), 1);

    let mut bundle = Vec::new();
    // Non-UTF-8 Latin-1 comment bytes before first PEM block.
    bundle.extend_from_slice(b"# Operator: \xff\xfe R\xe9seau Root CA\r\n");
    bundle.extend_from_slice(ca1.to_pem().as_bytes());
    // Block with RFC 1421 headers must be skipped (Go `len(block.Headers) != 0`).
    bundle.extend_from_slice(
        b"-----BEGIN CERTIFICATE-----\nProc-Type: 4,ENCRYPTED\nYWJjZA==\n-----END CERTIFICATE-----\n",
    );
    // Non-certificate PEM block must be skipped.
    bundle.extend_from_slice(b"-----BEGIN PUBLIC KEY-----\nYWJjZA==\n-----END PUBLIC KEY-----\n");
    // Corrupt base64 / truncated DER CERTIFICATE block must be skipped without aborting.
    bundle.extend_from_slice(b"-----BEGIN CERTIFICATE-----\nYWJjZA==\n-----END CERTIFICATE-----\n");
    // Unclosed PEM blocks (missing `-----END ...-----`) must NOT swallow the next valid block.
    bundle.extend_from_slice(b"-----BEGIN CERTIFICATE-----\nYWJjZA==\n");
    bundle.extend_from_slice(ca2.to_pem().replace('\n', "\r\n").as_bytes());
    bundle.extend_from_slice(b"-----BEGIN PUBLIC KEY-----\nYWJjZA==\n");
    bundle.extend_from_slice(ca3.to_pem().as_bytes());
    // Trailing unclosed BEGIN at EOF.
    bundle.extend_from_slice(b"-----BEGIN CERTIFICATE-----\nYWJjZA==");

    let mut store = Store::new();
    assert!(!store.append_certs_from_pem(b"not a pem block"));
    assert!(store.append_certs_from_pem(&bundle));
    assert_eq!(store.trusted_certificates().len(), 3);
    // Appending or adding duplicates keeps deduplicated count at 3.
    assert!(store.append_certs_from_pem(ca1.to_pem().as_bytes()));
    store.add_trusted_certificate(ca2.clone());
    assert_eq!(store.trusted_certificates().len(), 3);
}

#[test]
fn root_and_self_issued_name_constraints_empty_subject_and_system_fallback() {
    use crate::asn1::oid::{self, ObjectIdentifier};
    use crate::asn1::time::Asn1Time;
    use crate::ed25519::Ed25519PrivateKey;
    use crate::x509::extensions::{
        basic_constraints, encode_general_names, name_constraints, Extension, GeneralName,
        GeneralSubtree,
    };
    use crate::x509::verify::{
        fallback_after_system_verify_err, post_check_system_chain, verify_certificate, Purpose,
        Store, VerifyError, VerifyOptions,
    };
    use crate::x509::{
        CertificateBuilder, Name, PrivateKey, SignatureAlgorithm, SubjectPublicKeyInfo,
    };

    let mut rng = TestRng(0x4e43_5254);
    let t_before = Asn1Time::new(2025, 1, 1, 0, 0, 0, true).unwrap();
    let t_after = Asn1Time::new(2035, 1, 1, 0, 0, 0, true).unwrap();
    let now = 1_781_481_600i64;

    // 1. Self-signed Root CA with NameConstraints (`Permitted: DNS:.corp.test`,
    //    `DirectoryName: CN=Allowed Org`, `Excluded: DNS:blocked.sub.corp.test`).
    let root_sk = PrivateKey::Ed25519(Ed25519PrivateKey::from_bytes([0x61; 32]));
    let root_spki = SubjectPublicKeyInfo::from_public_key(&root_sk.public_key().unwrap()).unwrap();
    let root_dn = Name::from_common_name("Constrained Root CA");
    let allowed_dir = Name::from_common_name("Allowed Org");
    let root = CertificateBuilder::new(root_dn.clone(), root_spki, SignatureAlgorithm::Ed25519)
        .serial(alloc::vec![0x01])
        .validity(t_before, t_after)
        .issuer(root_dn.clone())
        .extension(basic_constraints(true, None))
        .extension(name_constraints(
            &[
                GeneralSubtree {
                    base: GeneralName::DnsName(".corp.test".into()),
                    minimum: 0,
                    maximum: None,
                },
                GeneralSubtree {
                    base: GeneralName::DirectoryName(allowed_dir.clone()),
                    minimum: 0,
                    maximum: None,
                },
            ],
            &[GeneralSubtree {
                base: GeneralName::DnsName("blocked.sub.corp.test".into()),
                minimum: 0,
                maximum: None,
            }],
        ))
        .sign(&root_sk, &mut rng)
        .unwrap();

    // Intermediate 1 has `subject = Allowed Org` (satisfies root DirectoryName constraint).
    let inter1_sk = PrivateKey::Ed25519(Ed25519PrivateKey::from_bytes([0x62; 32]));
    let inter1_spki =
        SubjectPublicKeyInfo::from_public_key(&inter1_sk.public_key().unwrap()).unwrap();
    let inter1 = CertificateBuilder::new(
        allowed_dir.clone(),
        inter1_spki,
        SignatureAlgorithm::Ed25519,
    )
    .serial(alloc::vec![0x02])
    .validity(t_before, t_after)
    .issuer(root_dn)
    .extension(basic_constraints(true, None))
    .sign(&root_sk, &mut rng)
    .unwrap();

    // Self-issued Intermediate 2 (`subject == issuer == Allowed Org`) narrows DNS to
    // `.sub.corp.test`. Its own NameConstraints MUST be enforced on leaves below it.
    let inter2_sk = PrivateKey::Ed25519(Ed25519PrivateKey::from_bytes([0x63; 32]));
    let inter2_spki =
        SubjectPublicKeyInfo::from_public_key(&inter2_sk.public_key().unwrap()).unwrap();
    let inter2 = CertificateBuilder::new(
        allowed_dir.clone(),
        inter2_spki,
        SignatureAlgorithm::Ed25519,
    )
    .serial(alloc::vec![0x03])
    .validity(t_before, t_after)
    .issuer(allowed_dir)
    .extension(basic_constraints(true, None))
    .extension(name_constraints(
        &[GeneralSubtree {
            base: GeneralName::DnsName(".sub.corp.test".into()),
            minimum: 0,
            maximum: None,
        }],
        &[],
    ))
    .sign(&inter1_sk, &mut rng)
    .unwrap();

    let issue_san_only_leaf = |dns: &str, seed: u8, rng: &mut TestRng| -> Certificate {
        let sk = PrivateKey::Ed25519(Ed25519PrivateKey::from_bytes([seed; 32]));
        let spki = SubjectPublicKeyInfo::from_public_key(&sk.public_key().unwrap()).unwrap();
        // Empty Subject DN (`rdns: []`) with critical SAN (RFC 5280 4.1.2.6).
        let empty_subject = Name { rdns: Vec::new() };
        CertificateBuilder::new(empty_subject, spki, SignatureAlgorithm::Ed25519)
            .serial(alloc::vec![seed])
            .validity(t_before, t_after)
            .issuer(inter2.subject().clone())
            .extension(Extension::new(
                ObjectIdentifier::new(oid::OID_SUBJECT_ALT_NAME).unwrap(),
                true,
                encode_general_names(&[GeneralName::DnsName(dns.into())]),
            ))
            .sign(&inter2_sk, rng)
            .unwrap()
    };

    let mut store = Store::new();
    store.add_trusted_certificate(root.clone());
    let opts = VerifyOptions {
        time: Some(now),
        untrusted: alloc::vec![inter1.clone(), inter2.clone()],
        ..VerifyOptions::default()
    };

    // Valid SAN-only leaf under `.sub.corp.test` with empty Subject DN succeeds even
    // though `root` constrains `DirectoryName`.
    let good_leaf = issue_san_only_leaf("api.sub.corp.test", 0x64, &mut rng);
    assert!(verify_certificate(&store, &good_leaf, &opts).is_ok());

    // Leaf outside root's `.corp.test` constraint is rejected with PermittedViolation.
    let outside_root_leaf = issue_san_only_leaf("api.other.test", 0x65, &mut rng);
    assert_eq!(
        verify_certificate(&store, &outside_root_leaf, &opts).unwrap_err(),
        VerifyError::PermittedViolation
    );

    // Leaf inside root's `.corp.test` but outside self-issued inter2's `.sub.corp.test`.
    let outside_self_issued_leaf = issue_san_only_leaf("api.other.corp.test", 0x66, &mut rng);
    assert_eq!(
        verify_certificate(&store, &outside_self_issued_leaf, &opts).unwrap_err(),
        VerifyError::PermittedViolation
    );

    // Leaf matching root's excluded subtree `blocked.sub.corp.test`.
    let excluded_leaf = issue_san_only_leaf("blocked.sub.corp.test", 0x67, &mut rng);
    assert_eq!(
        verify_certificate(&store, &excluded_leaf, &opts).unwrap_err(),
        VerifyError::ExcludedViolation
    );

    // 2. `post_check_system_chain` enforces `max_depth`.
    let full_chain = alloc::vec![
        good_leaf.clone(),
        inter2.clone(),
        inter1.clone(),
        root.clone()
    ];
    assert!(post_check_system_chain(&store, &full_chain, Some(now), &opts).is_ok());
    let shallow_opts = VerifyOptions {
        max_depth: 2,
        ..opts.clone()
    };
    assert_eq!(
        post_check_system_chain(&store, &full_chain, Some(now), &shallow_opts).unwrap_err(),
        VerifyError::PathLengthExceeded
    );

    // 3. `fallback_after_system_verify_err` preserves specific platform errors (e.g. Expired /
    //    Revoked / InvalidPurpose) when extra roots do not anchor an unrelated public cert,
    //    while still reporting `check_chain` errors for certs anchored in extra roots.
    let unanchored_sk = PrivateKey::Ed25519(Ed25519PrivateKey::from_bytes([0x68; 32]));
    let unanchored_spki =
        SubjectPublicKeyInfo::from_public_key(&unanchored_sk.public_key().unwrap()).unwrap();
    let unanchored_leaf = CertificateBuilder::new(
        Name::from_common_name("public-expired.corp.test"),
        unanchored_spki,
        SignatureAlgorithm::Ed25519,
    )
    .serial(alloc::vec![0x68])
    .validity(t_before, t_after)
    .issuer(Name::from_common_name("Some Public Root CA"))
    .sign(&unanchored_sk, &mut rng)
    .unwrap();

    for preserved_err in [
        VerifyError::CertificateExpired,
        VerifyError::CertificateNotYetValid,
        VerifyError::CertificateRevoked,
        VerifyError::CertificateUntrusted,
        VerifyError::InvalidPurpose,
    ] {
        assert_eq!(
            fallback_after_system_verify_err(
                &store,
                &unanchored_leaf,
                &VerifyOptions::at(now).purpose(Purpose::SslServer),
                preserved_err,
            )
            .unwrap_err(),
            preserved_err
        );
    }

    let expired_time = Asn1Time::new(2036, 1, 1, 0, 0, 0, true).unwrap().to_unix();
    let expired_opts = VerifyOptions {
        time: Some(expired_time),
        ..opts
    };
    assert_eq!(
        fallback_after_system_verify_err(
            &store,
            &good_leaf,
            &expired_opts,
            VerifyError::UnableToGetIssuerCertificateLocally,
        )
        .unwrap_err(),
        VerifyError::CertificateExpired
    );
}
#[cfg(feature = "platform-cert")]
#[test]
fn system_roots_on_disk_loader_and_system_store_isolation() {
    use crate::asn1::oid::{self, ObjectIdentifier};
    use crate::asn1::time::Asn1Time;
    use crate::ed25519::Ed25519PrivateKey;
    #[cfg(feature = "pqc")]
    use crate::ml_dsa::{MlDsaPrivateKey, MlDsaVariant};
    use crate::x509::extensions::{BasicConstraints, Extension};
    use crate::x509::{
        verify_certificate, CertificateBuilder, Name, PrivateKey, Purpose, SignatureAlgorithm,
        Store, SubjectPublicKeyInfo, VerifyError, VerifyOptions,
    };

    let mut rng = TestRng(0x5359_5352);
    let tmp = std::env::temp_dir().join(format!("crown_x509_sys_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let dir_a = tmp.join("certs_a");
    let dir_b = tmp.join("certs_b");
    let ext_dir = tmp.join("external");
    std::fs::create_dir_all(&dir_a).unwrap();
    std::fs::create_dir_all(&dir_b).unwrap();
    std::fs::create_dir_all(&ext_dir).unwrap();

    let make_ed_ca = |cn: &str, seed: u8, rng: &mut TestRng| -> (PrivateKey, Certificate) {
        let sk = PrivateKey::Ed25519(Ed25519PrivateKey::from_bytes([seed; 32]));
        let spki = SubjectPublicKeyInfo::from_public_key(&sk.public_key().unwrap()).unwrap();
        let dn = Name::from_common_name(cn);
        let cert = CertificateBuilder::new(dn.clone(), spki, SignatureAlgorithm::Ed25519)
            .serial(alloc::vec![seed])
            .validity(
                Asn1Time::new(2025, 1, 1, 0, 0, 0, true).unwrap(),
                Asn1Time::new(2035, 1, 1, 0, 0, 0, true).unwrap(),
            )
            .issuer(dn)
            .extension(Extension::new(
                ObjectIdentifier::new(oid::OID_BASIC_CONSTRAINTS).unwrap(),
                true,
                BasicConstraints {
                    ca: true,
                    path_len: None,
                }
                .encode(),
            ))
            .sign(&sk, rng)
            .unwrap();
        (sk, cert)
    };

    let (_ca1_sk, ca1) = make_ed_ca("Disk Root 1", 0x31, &mut rng);
    let (_ca2_sk, ca2) = make_ed_ca("Disk Root 2", 0x32, &mut rng);
    let (ca3_sk, ca3) = make_ed_ca("Disk Root 3", 0x33, &mut rng);

    let bundle_file = tmp.join("bundle.pem");
    std::fs::write(&bundle_file, ca1.to_pem()).unwrap();
    std::fs::write(dir_a.join("ca2.pem"), ca2.to_pem()).unwrap();
    std::fs::write(ext_dir.join("ca3.pem"), ca3.to_pem()).unwrap();

    #[cfg(unix)]
    {
        // Same-directory OpenSSL c_rehash symlink (`12345678.0 -> ca2.pem`) is skipped,
        // while cross-directory symlink (`ca3_link.pem -> ../external/ca3.pem`) is followed.
        std::os::unix::fs::symlink("ca2.pem", dir_a.join("12345678.0")).unwrap();
        std::os::unix::fs::symlink("../external/ca3.pem", dir_b.join("ca3_link.pem")).unwrap();
    }
    #[cfg(not(unix))]
    {
        std::fs::write(dir_b.join("ca3.pem"), ca3.to_pem()).unwrap();
    }

    let joined_dirs = std::env::join_paths([&dir_a, &dir_b]).unwrap();
    let loaded =
        super::system::load_on_disk_roots(Some(bundle_file.as_os_str()), Some(&joined_dirs))
            .unwrap();
    assert_eq!(loaded.trusted_certificates().len(), 3);

    // Issue a leaf signed by ca3 and verify against the loaded on-disk store.
    let leaf_sk = PrivateKey::Ed25519(Ed25519PrivateKey::from_bytes([0x44; 32]));
    let leaf_spki = SubjectPublicKeyInfo::from_public_key(&leaf_sk.public_key().unwrap()).unwrap();
    let leaf = CertificateBuilder::new(
        Name::from_common_name("leaf.crown.internal"),
        leaf_spki,
        SignatureAlgorithm::Ed25519,
    )
    .serial(alloc::vec![0x99])
    .validity(
        Asn1Time::new(2025, 1, 1, 0, 0, 0, true).unwrap(),
        Asn1Time::new(2035, 1, 1, 0, 0, 0, true).unwrap(),
    )
    .issuer(ca3.subject().clone())
    .sign(&ca3_sk, &mut rng)
    .unwrap();

    let opts = VerifyOptions::at(1_781_481_600).purpose(Purpose::SslServer);
    assert!(verify_certificate(&loaded, &leaf, &opts).is_ok());

    let _ = std::fs::remove_dir_all(&tmp);

    // Verify `Store::system()` loads cleanly, isolates mutations across clones,
    // and supports custom post-quantum ML-DSA-65 roots appended on top of system roots.
    #[cfg(all(target_os = "linux", not(feature = "pqc")))]
    let sys_store = Store::system().unwrap();
    #[cfg(feature = "pqc")]
    let mut sys_store = Store::system().unwrap();
    #[cfg(target_os = "linux")]
    if std::path::Path::new("/etc/ssl/certs/ca-certificates.crt").exists() {
        assert!(!sys_store.is_system_pool());
        assert!(sys_store.trusted_certificates().len() >= 10);
    }

    #[cfg(feature = "pqc")]
    {
        let pqc_ca_sk = PrivateKey::MlDsa(
            MlDsaPrivateKey::from_seed(MlDsaVariant::MlDsa65, &[0x77; 32]).unwrap(),
        );
        let pqc_ca_spki =
            SubjectPublicKeyInfo::from_public_key(&pqc_ca_sk.public_key().unwrap()).unwrap();
        let pqc_ca_dn = Name::from_common_name("Crown PQC Enterprise Root");
        let pqc_ca = CertificateBuilder::new(
            pqc_ca_dn.clone(),
            pqc_ca_spki,
            SignatureAlgorithm::MlDsa(MlDsaVariant::MlDsa65),
        )
        .serial(alloc::vec![0x71])
        .validity(
            Asn1Time::new(2025, 1, 1, 0, 0, 0, true).unwrap(),
            Asn1Time::new(2035, 1, 1, 0, 0, 0, true).unwrap(),
        )
        .issuer(pqc_ca_dn.clone())
        .extension(Extension::new(
            ObjectIdentifier::new(oid::OID_BASIC_CONSTRAINTS).unwrap(),
            true,
            BasicConstraints {
                ca: true,
                path_len: None,
            }
            .encode(),
        ))
        .sign(&pqc_ca_sk, &mut rng)
        .unwrap();

        let pqc_leaf_sk = PrivateKey::MlDsa(
            MlDsaPrivateKey::from_seed(MlDsaVariant::MlDsa65, &[0x78; 32]).unwrap(),
        );
        let pqc_leaf_spki =
            SubjectPublicKeyInfo::from_public_key(&pqc_leaf_sk.public_key().unwrap()).unwrap();
        let pqc_leaf = CertificateBuilder::new(
            Name::from_common_name("pqc.crown.internal"),
            pqc_leaf_spki,
            SignatureAlgorithm::MlDsa(MlDsaVariant::MlDsa65),
        )
        .serial(alloc::vec![0x72])
        .validity(
            Asn1Time::new(2025, 1, 1, 0, 0, 0, true).unwrap(),
            Asn1Time::new(2035, 1, 1, 0, 0, 0, true).unwrap(),
        )
        .issuer(pqc_ca_dn)
        .sign(&pqc_ca_sk, &mut rng)
        .unwrap();

        // Without adding pqc_ca, system store rejects the unknown PQC leaf.
        assert_eq!(
            verify_certificate(&sys_store, &pqc_leaf, &opts).unwrap_err(),
            VerifyError::UnableToGetIssuerCertificateLocally
        );

        // Adding pqc_ca to `sys_store` enables verification without mutating fresh `Store::system()` copies.
        sys_store.add_trusted_certificate(pqc_ca);
        assert!(verify_certificate(&sys_store, &pqc_leaf, &opts).is_ok());

        let fresh_sys_store = Store::system().unwrap();
        assert_eq!(
            verify_certificate(&fresh_sys_store, &pqc_leaf, &opts).unwrap_err(),
            VerifyError::UnableToGetIssuerCertificateLocally
        );
    }
}

#[cfg(feature = "platform-cert")]
#[test]
fn platform_error_mappings_and_windows_filetime_saturation() {
    use crate::asn1::time::Asn1Time;
    use crate::ed25519::Ed25519PrivateKey;
    use crate::x509::system::{
        map_darwin_error, map_windows_trust_status, unix_secs_to_filetime, Filetime,
    };
    use crate::x509::{
        CertificateBuilder, Name, PrivateKey, SignatureAlgorithm, SubjectPublicKeyInfo, VerifyError,
    };

    let mut rng = TestRng(0x504c_4d50);
    let make_cert = |cn: &str, nb_year: i32, na_year: i32, rng: &mut TestRng| -> Certificate {
        let sk = PrivateKey::Ed25519(Ed25519PrivateKey::from_bytes([0x91; 32]));
        let spki = SubjectPublicKeyInfo::from_public_key(&sk.public_key().unwrap()).unwrap();
        let dn = Name::from_common_name(cn);
        CertificateBuilder::new(dn.clone(), spki, SignatureAlgorithm::Ed25519)
            .serial(alloc::vec![0x01])
            .validity(
                Asn1Time::new(nb_year, 1, 1, 0, 0, 0, true).unwrap(),
                Asn1Time::new(na_year, 1, 1, 0, 0, 0, true).unwrap(),
            )
            .issuer(dn)
            .sign(&sk, rng)
            .unwrap()
    };

    let valid_leaf = make_cert("valid.corp.test", 2025, 2035, &mut rng);
    let future_inter = make_cert("Future Intermediate", 2030, 2035, &mut rng);
    let now_2026 = Asn1Time::new(2026, 6, 1, 0, 0, 0, true).unwrap().to_unix();
    let now_2036 = Asn1Time::new(2036, 6, 1, 0, 0, 0, true).unwrap().to_unix();

    // macOS `SecBase.h` error codes, including SSL EKU (-67629), TrustSettingDeny (-67654),
    // and intermediate `NotYetValid` disambiguation when `errSecCertificateExpired` (-67818) fires.
    assert_eq!(
        map_darwin_error(-67629, &valid_leaf, &[], Some(now_2026)),
        VerifyError::InvalidPurpose
    );
    assert_eq!(
        map_darwin_error(-67654, &valid_leaf, &[], Some(now_2026)),
        VerifyError::CertificateUntrusted
    );
    assert_eq!(
        map_darwin_error(-67591, &valid_leaf, &[], Some(now_2026)),
        VerifyError::CertificateSignatureFailure
    );
    assert_eq!(
        map_darwin_error(-67603, &valid_leaf, &[], Some(now_2026)),
        VerifyError::UnhandledCriticalExtension
    );
    assert_eq!(
        map_darwin_error(-67611, &valid_leaf, &[], Some(now_2026)),
        VerifyError::PathLengthExceeded
    );
    assert_eq!(
        map_darwin_error(-67900, &valid_leaf, &[], Some(now_2026)),
        VerifyError::ExcludedViolation
    );
    assert_eq!(
        map_darwin_error(
            -67818,
            &valid_leaf,
            std::slice::from_ref(&future_inter),
            Some(now_2026),
        ),
        VerifyError::CertificateNotYetValid
    );
    assert_eq!(
        map_darwin_error(-67818, &valid_leaf, &[], Some(now_2036)),
        VerifyError::CertificateExpired
    );

    // Windows `CERT_TRUST_*` bitmasks: untrusted root + expired must report UnknownIssuer
    // rather than Expired, while trusted-root time failure disambiguates intermediate NotYetValid.
    assert_eq!(
        map_windows_trust_status(0x0000_0020 | 0x0000_0001, &valid_leaf, &[], Some(now_2036)),
        Err(VerifyError::UnableToGetIssuerCertificateLocally)
    );
    assert_eq!(
        map_windows_trust_status(0x0000_0001, &valid_leaf, &[future_inter], Some(now_2026)),
        Err(VerifyError::CertificateNotYetValid)
    );
    assert_eq!(
        map_windows_trust_status(0x0000_0001, &valid_leaf, &[], Some(now_2036)),
        Err(VerifyError::CertificateExpired)
    );
    assert_eq!(
        map_windows_trust_status(0x0000_8000, &valid_leaf, &[], Some(now_2026)),
        Err(VerifyError::ExcludedViolation)
    );
    assert_eq!(
        map_windows_trust_status(0x0000_4000, &valid_leaf, &[], Some(now_2026)),
        Err(VerifyError::PermittedViolation)
    );
    assert_eq!(
        map_windows_trust_status(0x0100_0000, &valid_leaf, &[], Some(now_2026)),
        Err(VerifyError::UnableToGetCrl)
    );
    assert_eq!(
        map_windows_trust_status(0x0800_0000, &valid_leaf, &[], Some(now_2026)),
        Err(VerifyError::UnhandledCriticalExtension)
    );
    assert_eq!(
        map_windows_trust_status(0x0010_0000, &valid_leaf, &[], Some(now_2026)),
        Err(VerifyError::CertificateSignatureFailure)
    );
    assert_eq!(
        map_darwin_error(-67843, &valid_leaf, &[], Some(now_2026)),
        VerifyError::CertificateUntrusted
    );
    assert_eq!(
        map_darwin_error(-67844, &valid_leaf, &[], Some(now_2026)),
        VerifyError::CertificateSignatureFailure
    );
    assert_eq!(
        map_darwin_error(-67901, &valid_leaf, &[], Some(now_2026)),
        VerifyError::CertificateExpired
    );

    // `unix_secs_to_filetime` must clamp at `[0, u64::MAX]` instead of wrapping modulo 2^64.
    assert_eq!(
        unix_secs_to_filetime(i64::MIN),
        Filetime {
            low_date_time: 0,
            high_date_time: 0,
        }
    );
    assert_eq!(
        unix_secs_to_filetime(i64::MAX),
        Filetime {
            low_date_time: u32::MAX,
            high_date_time: u32::MAX,
        }
    );
    let unix_epoch = unix_secs_to_filetime(0);
    let epoch_ticks =
        ((unix_epoch.high_date_time as u64) << 32) | (unix_epoch.low_date_time as u64);
    assert_eq!(epoch_ticks, 116_444_736_000_000_000);
}

#[test]
fn openssl_aki_serial_and_other_name_wire_format() {
    use crate::asn1::der::{self, Reader};
    use crate::asn1::oid::ObjectIdentifier;
    use crate::x509::extensions::{
        AuthorityKeyIdentifier, CrlDistributionPoints, DistributionPoint, GeneralName,
        NameConstraints,
    };

    // Captured from `openssl req -x509 -addext authorityKeyIdentifier=keyid:always,issuer:always`.
    // authorityCertSerialNumber is `[2] IMPLICIT INTEGER` (`82 14` + raw magnitude),
    // not an inner `02` INTEGER TLV.
    let openssl_aki = [
        0x30, 0x4C, 0x80, 0x14, 0xE2, 0x46, 0xD8, 0x41, 0x69, 0xFE, 0x4E, 0x45, 0x9E, 0x4A, 0x85,
        0x64, 0x36, 0xFC, 0x5C, 0x1E, 0xA7, 0x43, 0xEF, 0x47, 0xA1, 0x1E, 0xA4, 0x1C, 0x30, 0x1A,
        0x31, 0x18, 0x30, 0x16, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0C, 0x0F, 0x61, 0x6B, 0x69, 0x2D,
        0x73, 0x65, 0x72, 0x69, 0x61, 0x6C, 0x2D, 0x74, 0x65, 0x73, 0x74, 0x82, 0x14, 0x37, 0x9C,
        0xC8, 0x13, 0x16, 0x3D, 0xF8, 0xCE, 0x75, 0x14, 0xE5, 0x1C, 0xFA, 0x7A, 0x35, 0xC5, 0x62,
        0x41, 0x27, 0x91,
    ];
    let parsed = AuthorityKeyIdentifier::parse(&openssl_aki).unwrap();
    assert_eq!(parsed.encode(), openssl_aki);
    assert_eq!(
        parsed.authority_cert_serial.as_deref(),
        Some(
            [
                0x37, 0x9C, 0xC8, 0x13, 0x16, 0x3D, 0xF8, 0xCE, 0x75, 0x14, 0xE5, 0x1C, 0xFA, 0x7A,
                0x35, 0xC5, 0x62, 0x41, 0x27, 0x91,
            ]
            .as_slice()
        )
    );
    assert!(openssl_aki.windows(2).any(|window| window == [0x82, 0x14]));
    assert!(!openssl_aki
        .windows(3)
        .any(|window| window == [0x02, 0x14, 0x37]));
    // Positive INTEGER content with the high bit set keeps the leading 0x00.
    let encoded = AuthorityKeyIdentifier {
        authority_cert_serial: Some(vec![0x00, 0x80, 0x01]),
        ..Default::default()
    }
    .encode();
    assert_eq!(encoded, vec![0x30, 0x05, 0x82, 0x03, 0x00, 0x80, 0x01]);
    assert_eq!(
        AuthorityKeyIdentifier::parse(&encoded)
            .unwrap()
            .authority_cert_serial,
        Some(vec![0x00, 0x80, 0x01])
    );
    let negative = AuthorityKeyIdentifier {
        authority_cert_serial: Some(vec![0x80, 0x01]),
        ..Default::default()
    }
    .encode();
    assert!(AuthorityKeyIdentifier::parse(&negative).is_err());

    // otherName [0] IMPLICIT: type-id OID then [0] EXPLICIT value, no nested SEQUENCE.
    let oid = ObjectIdentifier::from_static(&[1, 2, 3, 4]);
    let value = der::explicit(0, &der::utf8_string("a"));
    let name = GeneralName::OtherName {
        oid: oid.clone(),
        value: value.clone(),
    };
    let wire = vec![
        0xA0, 0x0A, 0x06, 0x03, 0x2A, 0x03, 0x04, 0xA0, 0x03, 0x0C, 0x01, b'a',
    ];
    assert_eq!(name.encode(), wire);
    let mut reader = Reader::new(&wire);
    assert_eq!(GeneralName::parse(&mut reader).unwrap(), name);
    reader.expect_end().unwrap();

    // ReasonFlags bit 8 (aACompromise) is the high bit of the second octet.
    let points = CrlDistributionPoints {
        points: alloc::vec![DistributionPoint {
            reasons: Some(1 << 8),
            ..Default::default()
        }],
    };
    let encoded = points.encode();
    assert!(
        encoded
            .windows(3)
            .any(|window| window == [0x07, 0x00, 0x80]),
        "reason flags were byte-reversed: {encoded:02x?}"
    );
    let parsed = CrlDistributionPoints::parse(&encoded).unwrap();
    assert_eq!(parsed.points[0].reasons, Some(1 << 8));
    assert!(parsed.points[0].has_reason(8));
    assert!(!parsed.points[0].has_reason(16));

    assert!(NameConstraints::parse(&der::sequence(&[])).is_err());
}
