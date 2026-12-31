#![cfg(feature = "pki")]

//! RFC 5280 / WebPKI / PKI-protocol edge cases that have failed open in other stacks.

use std::time::{Duration, Instant};

use crown::ed25519::Ed25519PrivateKey;
use crown::error::{CryptoError, PkiError};
use crown::pki::asn1::der;
use crown::pki::asn1::oid::{self, ObjectIdentifier};
use crown::pki::asn1::Asn1Time;
use crown::pki::ocsp::{
    BasicOcspResponse, CertId, CertStatus, OcspResponder, ResponderId, ResponseData, SingleResponse,
};
use crown::pki::pkcs7::{EncapsulatedContentInfo, SignedData, SignerIdentifier, SignerInfo};
use crown::pki::ts::{TimeStampReq, TimeStampSigner, PKI_STATUS_REJECTION};
use crown::rng::CryptoRng;
use crown::x509::algorithm::{AlgorithmIdentifier, Hash, SignatureAlgorithm};
use crown::x509::attribute::Attribute;
use crown::x509::cert::{Certificate, CertificateBuilder};
use crown::x509::extensions::{
    basic_constraints, encode_general_names, extended_key_usage, key_usage, name_constraints,
    AuthorityKeyIdentifier, ExtendedKeyUsage, Extension, GeneralName, GeneralSubtree, KeyUsage,
    NameConstraints,
};
use crown::x509::keys::{PrivateKey, SubjectPublicKeyInfo};
use crown::x509::name::Name;
use crown::x509::verify::{
    verify_certificate, Purpose, Store, VerifyError, VerifyFlags, VerifyOptions,
};
use crown::x509::{
    AttCertIssuer, AttCertValidityPeriod, AttributeCertificate, AttributeCertificateInfo, Holder,
};

struct TestRng(u64);

impl CryptoRng for TestRng {
    fn try_fill_bytes(&mut self, out: &mut [u8]) -> crown::error::CryptoResult<()> {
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

fn time(year: i32) -> Asn1Time {
    Asn1Time::new(year, 1, 1, 0, 0, 0, true).unwrap()
}

fn now() -> i64 {
    time(2026).to_unix()
}

fn ed_key(seed: u8) -> PrivateKey {
    PrivateKey::Ed25519(Ed25519PrivateKey::from_bytes([seed; 32]))
}

fn spki(key: &PrivateKey) -> SubjectPublicKeyInfo {
    SubjectPublicKeyInfo::from_public_key(&key.public_key().unwrap()).unwrap()
}

fn ca_usage() -> Extension {
    key_usage(KeyUsage {
        key_cert_sign: true,
        crl_sign: true,
        ..KeyUsage::default()
    })
}

fn san(names: &[GeneralName]) -> Extension {
    Extension::new(
        ObjectIdentifier::from_static(oid::OID_SUBJECT_ALT_NAME),
        false,
        encode_general_names(names),
    )
}

fn subtree(base: GeneralName) -> GeneralSubtree {
    GeneralSubtree {
        base,
        minimum: 0,
        maximum: None,
    }
}

fn issue(
    subject: &str,
    issuer: &Certificate,
    issuer_key: &PrivateKey,
    subject_key: &PrivateKey,
    serial: u8,
    extensions: Vec<Extension>,
    rng: &mut TestRng,
) -> Certificate {
    let mut builder = CertificateBuilder::new(
        Name::from_common_name(subject),
        spki(subject_key),
        SignatureAlgorithm::Ed25519,
    )
    .serial(vec![serial])
    .validity(time(2020), time(2040))
    .issuer(issuer.subject().clone());
    for extension in extensions {
        builder = builder.extension(extension);
    }
    builder.sign(issuer_key, rng).unwrap()
}

fn root_with(
    name: &str,
    key: &PrivateKey,
    extra: Vec<Extension>,
    rng: &mut TestRng,
) -> Certificate {
    let mut builder = CertificateBuilder::new(
        Name::from_common_name(name),
        spki(key),
        SignatureAlgorithm::Ed25519,
    )
    .serial(vec![1])
    .validity(time(2020), time(2040))
    .issuer(Name::from_common_name(name))
    .extension(basic_constraints(true, None))
    .extension(ca_usage());
    for extension in extra {
        builder = builder.extension(extension);
    }
    builder.sign(key, rng).unwrap()
}

fn store_of(root: Certificate) -> Store {
    let mut store = Store::new();
    store.add_trusted_certificate(root);
    store
}

fn opts() -> VerifyOptions {
    VerifyOptions::at(now())
}

#[test]
fn excluded_dns_trailing_dot_cannot_bypass() {
    let mut rng = TestRng(0xD07);
    let key = ed_key(1);
    let leaf_key = ed_key(2);
    let root = root_with(
        "Excluded Dot Root",
        &key,
        vec![name_constraints(
            &[],
            &[subtree(GeneralName::DnsName("evil.com".into()))],
        )],
        &mut rng,
    );
    let leaf = issue(
        "leaf",
        &root,
        &key,
        &leaf_key,
        2,
        vec![san(&[GeneralName::DnsName("evil.com.".into())])],
        &mut rng,
    );
    let store = store_of(root);
    assert_eq!(
        verify_certificate(&store, &leaf, &opts()).unwrap_err(),
        VerifyError::ExcludedViolation
    );
}

#[test]
fn email_and_uri_name_constraints_follow_rfc5280_case_rules() {
    let user = subtree(GeneralName::Rfc822Name("User@Example.COM".into()));
    assert!(user.matches(&GeneralName::Rfc822Name("User@example.com".into())));
    assert!(!user.matches(&GeneralName::Rfc822Name("user@example.com".into())));
    assert!(!user.matches(&GeneralName::Rfc822Name("User@example.org".into())));

    let exact = subtree(GeneralName::Uri("example.com".into()));
    assert!(exact.matches(&GeneralName::Uri("https://example.com/a".into())));
    assert!(exact.matches(&GeneralName::Uri("https://EXAMPLE.com:8443/a".into())));
    assert!(!exact.matches(&GeneralName::Uri("https://www.example.com/a".into())));
    let sub = subtree(GeneralName::Uri(".example.com".into()));
    assert!(sub.matches(&GeneralName::Uri("https://www.example.com/a".into())));
    assert!(!sub.matches(&GeneralName::Uri("https://example.com/a".into())));

    let mut rng = TestRng(0xEA11);
    let key = ed_key(3);
    let leaf_key = ed_key(4);
    let root = root_with(
        "Mail Root",
        &key,
        vec![name_constraints(&[], &[user])],
        &mut rng,
    );
    let store = store_of(root.clone());
    let rejected = issue(
        "mail",
        &root,
        &key,
        &leaf_key,
        2,
        vec![san(&[GeneralName::Rfc822Name("User@example.com".into())])],
        &mut rng,
    );
    assert_eq!(
        verify_certificate(&store, &rejected, &opts()).unwrap_err(),
        VerifyError::ExcludedViolation
    );
    let allowed = issue(
        "mail",
        &root,
        &key,
        &leaf_key,
        3,
        vec![san(&[GeneralName::Rfc822Name("user@example.com".into())])],
        &mut rng,
    );
    assert!(verify_certificate(&store, &allowed, &opts()).is_ok());

    let uri_root = root_with(
        "URI Root",
        &key,
        vec![name_constraints(&[], &[exact])],
        &mut rng,
    );
    let uri_store = store_of(uri_root.clone());
    let uri_hit = issue(
        "uri",
        &uri_root,
        &key,
        &leaf_key,
        4,
        vec![san(&[GeneralName::Uri("https://example.com/index".into())])],
        &mut rng,
    );
    assert_eq!(
        verify_certificate(&uri_store, &uri_hit, &opts()).unwrap_err(),
        VerifyError::ExcludedViolation
    );
    let uri_miss = issue(
        "uri",
        &uri_root,
        &key,
        &leaf_key,
        5,
        vec![san(&[GeneralName::Uri(
            "https://www.example.com/index".into(),
        )])],
        &mut rng,
    );
    assert!(verify_certificate(&uri_store, &uri_miss, &opts()).is_ok());

    let dot_root = root_with(
        "URI Dot Root",
        &key,
        vec![name_constraints(&[], &[sub])],
        &mut rng,
    );
    let dot_store = store_of(dot_root.clone());
    let dot_hit = issue(
        "uri",
        &dot_root,
        &key,
        &leaf_key,
        6,
        vec![san(&[GeneralName::Uri("https://a.example.com/x".into())])],
        &mut rng,
    );
    assert_eq!(
        verify_certificate(&dot_store, &dot_hit, &opts()).unwrap_err(),
        VerifyError::ExcludedViolation
    );
    let dot_apex = issue(
        "uri",
        &dot_root,
        &key,
        &leaf_key,
        7,
        vec![san(&[GeneralName::Uri("https://example.com/x".into())])],
        &mut rng,
    );
    assert!(verify_certificate(&dot_store, &dot_apex, &opts()).is_ok());

    assert!(NameConstraints::parse(&[0x30, 0x00]).is_err());
}

#[test]
fn aki_serial_and_other_name_use_implicit_wire_format() {
    let aki = AuthorityKeyIdentifier {
        key_identifier: None,
        authority_cert_issuer: None,
        authority_cert_serial: Some(vec![0x01, 0x02]),
    };
    let der_bytes = aki.encode();
    // [2] IMPLICIT INTEGER: tag 0x82, raw magnitude, no nested universal INTEGER.
    assert_eq!(der_bytes, vec![0x30, 0x04, 0x82, 0x02, 0x01, 0x02]);
    assert!(!der_bytes.windows(2).any(|window| window == [0x02, 0x02]));
    let parsed = AuthorityKeyIdentifier::parse(&der_bytes).unwrap();
    assert_eq!(
        parsed.authority_cert_serial.as_deref(),
        Some(&[0x01, 0x02][..])
    );

    let other = GeneralName::OtherName {
        oid: ObjectIdentifier::new(&[1, 2, 3]).unwrap(),
        value: der::explicit(0, &der::integer(&[0x05])),
    };
    let encoded = other.encode();
    assert_eq!(encoded[0], 0xA0);
    assert!(!encoded.contains(&0x30));
    assert_eq!(
        encoded,
        vec![0xA0, 0x09, 0x06, 0x02, 0x2A, 0x03, 0xA0, 0x03, 0x02, 0x01, 0x05]
    );
    let names = crown::x509::extensions::parse_general_names(&encode_general_names(
        std::slice::from_ref(&other),
    ))
    .unwrap();
    assert_eq!(names, vec![other]);
}

#[test]
fn ca_basic_constraints_rejected_for_tls_leaf() {
    let mut rng = TestRng(0xCA);
    let key = ed_key(8);
    let leaf_key = ed_key(9);
    let root = root_with("TLS Root", &key, vec![], &mut rng);
    let leaf = issue(
        "ca-leaf.example",
        &root,
        &key,
        &leaf_key,
        2,
        vec![
            basic_constraints(true, Some(0)),
            san(&[GeneralName::DnsName("ca-leaf.example".into())]),
        ],
        &mut rng,
    );
    let store = store_of(root);
    for purpose in [Purpose::SslServer, Purpose::SslClient] {
        let err = verify_certificate(&store, &leaf, &opts().purpose(purpose)).unwrap_err();
        assert_eq!(err, VerifyError::InvalidNonCa);
    }
}

#[test]
fn v1_and_v2_intermediates_without_basic_constraints_are_rejected() {
    let mut rng = TestRng(0x712);
    let root_key = ed_key(10);
    let inter_key = ed_key(11);
    let leaf_key = ed_key(12);
    let root = root_with("Strict Root", &root_key, vec![], &mut rng);

    for (version, serial) in [(0u8, 2u8), (1u8, 3u8)] {
        let mut builder = CertificateBuilder::new(
            Name::from_common_name("Legacy Intermediate"),
            spki(&inter_key),
            SignatureAlgorithm::Ed25519,
        )
        .serial(vec![serial])
        .validity(time(2020), time(2040))
        .issuer(root.subject().clone());
        builder.version = version;
        let intermediate = builder.sign(&root_key, &mut rng).unwrap();
        assert!(intermediate.tbs().basic_constraints().is_none());

        let leaf = issue(
            "leaf.example",
            &intermediate,
            &inter_key,
            &leaf_key,
            9,
            vec![san(&[GeneralName::DnsName("leaf.example".into())])],
            &mut rng,
        );
        let store = store_of(root.clone());
        let flags = VerifyFlags {
            x509_strict: true,
            ..VerifyFlags::default()
        };
        let strict_opts = opts().untrusted(intermediate.clone()).flags(flags);
        let strict = verify_certificate(&store, &leaf, &strict_opts).unwrap_err();
        assert_eq!(strict, VerifyError::InvalidCa);
        // RFC 5280 §6.1.4(k) rejects the same omission without the strict flag.
        let rfc_opts = opts().untrusted(intermediate);
        let rfc = verify_certificate(&store, &leaf, &rfc_opts).unwrap_err();
        assert_eq!(rfc, VerifyError::InvalidCa);
    }
}

#[test]
fn subject_cn_fallback_is_disabled_when_san_is_present() {
    let mut rng = TestRng(0xC0FF);
    let key = ed_key(13);
    let leaf_key = ed_key(14);
    let root = root_with(
        "CN Root",
        &key,
        vec![name_constraints(
            &[],
            &[subtree(GeneralName::DnsName("evil.com".into()))],
        )],
        &mut rng,
    );
    let store = store_of(root.clone());

    // No SAN: the CN is constrained and the trailing-dot host is excluded.
    let cn_only = issue("evil.com", &root, &key, &leaf_key, 2, vec![], &mut rng);
    assert_eq!(
        verify_certificate(&store, &cn_only, &opts()).unwrap_err(),
        VerifyError::ExcludedViolation
    );

    // An IP SAN (and a malformed SAN) suppresses that CN fallback.
    let ip_san = issue(
        "evil.com",
        &root,
        &key,
        &leaf_key,
        3,
        vec![san(&[GeneralName::IpAddress(vec![192, 0, 2, 10])])],
        &mut rng,
    );
    assert!(verify_certificate(&store, &ip_san, &opts()).is_ok());
    assert!(!ip_san.check_host("evil.com"));

    // Malformed SAN is checked without name constraints so parsing it does not
    // fail the path before the hostname check. CN fallback must stay off.
    let plain = root_with("Plain Root", &key, vec![], &mut rng);
    let plain_store = store_of(plain.clone());
    let malformed = issue(
        "www.example.com",
        &plain,
        &key,
        &leaf_key,
        4,
        vec![Extension::new(
            ObjectIdentifier::from_static(oid::OID_SUBJECT_ALT_NAME),
            false,
            vec![0x01],
        )],
        &mut rng,
    );
    assert!(!malformed.check_host("www.example.com"));
    let hostname = opts().dns_name("www.example.com");
    assert_eq!(
        verify_certificate(&plain_store, &malformed, &hostname).unwrap_err(),
        VerifyError::HostnameMismatch
    );

    let named = issue(
        "www.example.com",
        &root,
        &key,
        &leaf_key,
        5,
        vec![san(&[
            GeneralName::DnsName("www.example.com".into()),
            GeneralName::IpAddress(vec![192, 0, 2, 1]),
        ])],
        &mut rng,
    );
    // dns_name never falls back to the subject CN.
    assert_eq!(
        verify_certificate(&store, &ip_san, &opts().dns_name("evil.com")).unwrap_err(),
        VerifyError::HostnameMismatch
    );
    assert_eq!(
        verify_certificate(&store, &cn_only, &opts().dns_name("evil.com")).unwrap_err(),
        VerifyError::HostnameMismatch
    );
    assert!(verify_certificate(&store, &named, &opts().dns_name("www.example.com")).is_ok());
}

#[test]
fn ip_literals_reject_leading_zeros_and_do_not_alias_mapped_ipv6() {
    let mut rng = TestRng(0x1B);
    let key = ed_key(15);
    let leaf_key = ed_key(16);
    let root = root_with("IP Root", &key, vec![], &mut rng);
    let leaf = issue(
        "ip.example",
        &root,
        &key,
        &leaf_key,
        2,
        vec![san(&[
            GeneralName::IpAddress(vec![1, 2, 3, 4]),
            GeneralName::IpAddress(vec![192, 0, 2, 1]),
        ])],
        &mut rng,
    );
    assert!(leaf.check_ip_asc("1.2.3.4"));
    assert!(leaf.check_ip_asc("192.0.2.1"));
    assert!(!leaf.check_ip_asc("01.02.03.04"));
    assert!(!leaf.check_ip_asc("+1.2.3.4"));
    assert!(!leaf.check_ip_asc("[[::1"));
    assert!(!leaf.check_ip_asc("::ffff:192.0.2.1"));
    assert!(crown::x509::matching::parse_ip("01.02.03.04").is_none());
    assert!(crown::x509::matching::parse_ip("+1.2.3.4").is_none());
    assert!(crown::x509::matching::parse_ip("[[::1").is_none());
    let mapped = crown::x509::matching::parse_ip("::ffff:192.0.2.1").unwrap();
    assert_eq!(mapped.len(), 16);
    assert!(!leaf.check_ip(&mapped));

    let store = store_of(root);
    assert!(verify_certificate(&store, &leaf, &opts().dns_name("192.0.2.1")).is_ok());
    assert_eq!(
        verify_certificate(&store, &leaf, &opts().dns_name("01.02.03.04")).unwrap_err(),
        VerifyError::HostnameMismatch
    );
    assert_eq!(
        verify_certificate(&store, &leaf, &opts().dns_name("::ffff:192.0.2.1")).unwrap_err(),
        VerifyError::HostnameMismatch
    );
    assert_eq!(
        verify_certificate(&store, &leaf, &opts().dns_name("[[::1")).unwrap_err(),
        VerifyError::HostnameMismatch
    );
}

#[test]
fn timestamp_response_rejects_embedded_attacker_cert_and_non_granted_status() {
    let mut rng = TestRng(0x751A);
    let tsa_key = ed_key(20);
    let attacker_key = ed_key(21);
    let eku = Extension::new(
        ObjectIdentifier::from_static(oid::OID_EXTENDED_KEY_USAGE),
        true,
        ExtendedKeyUsage {
            purposes: vec![ObjectIdentifier::from_static(oid::OID_KP_TIME_STAMPING)],
        }
        .encode(),
    );
    let tsa = root_with("TSA", &tsa_key, vec![eku.clone()], &mut rng);
    let attacker = root_with("Attacker TSA", &attacker_key, vec![eku], &mut rng);
    let request = TimeStampReq::for_data(b"stamped", Hash::Sha256, true).unwrap();
    let policy = ObjectIdentifier::new(&[1, 2, 3, 4, 1]).unwrap();
    let signer = TimeStampSigner::new(tsa.clone(), tsa_key, vec![], SignatureAlgorithm::Ed25519);
    let response = signer
        .reply(&request, policy.clone(), &[1], time(2026), None, &mut rng)
        .unwrap();
    assert!(response.verify(&tsa).is_ok());

    let attacker_signer = TimeStampSigner::new(
        attacker.clone(),
        attacker_key,
        vec![],
        SignatureAlgorithm::Ed25519,
    );
    let forged = attacker_signer
        .reply(&request, policy, &[2], time(2026), None, &mut rng)
        .unwrap();
    let embedded = forged.verify(&tsa).unwrap_err();
    assert!(matches!(
        embedded,
        CryptoError::PkiError(PkiError::SignerNotFound)
    ));

    let mut rejected = response;
    rejected.status.status = PKI_STATUS_REJECTION;
    let status = rejected.verify(&tsa).unwrap_err();
    assert!(matches!(
        status,
        CryptoError::PkiError(PkiError::StatusNotGranted)
    ));
}

#[test]
fn pkcs7_rejects_empty_signers_and_missing_content_type() {
    let content_type = ObjectIdentifier::from_static(oid::OID_PKCS7_DATA);
    let empty = SignedData {
        version: 1,
        digest_algorithms: vec![],
        encap_content_info: EncapsulatedContentInfo {
            content_type: content_type.clone(),
            content: Some(b"body".to_vec()),
        },
        certificates: vec![],
        crls: vec![],
        signer_infos: vec![],
    };
    let err = empty.verify(None).unwrap_err();
    assert!(matches!(err, CryptoError::PkiError(PkiError::NoSigners)));

    let mut rng = TestRng(0x7C57);
    let key = ed_key(22);
    let cert = root_with("PKCS7 Signer", &key, vec![], &mut rng);
    let body = b"signed-body";
    let digest = Hash::Sha256.digest(body).unwrap();
    let missing_ct = SignedData {
        version: 1,
        digest_algorithms: vec![AlgorithmIdentifier::with_null(
            ObjectIdentifier::from_static(oid::OID_SHA256),
        )],
        encap_content_info: EncapsulatedContentInfo {
            content_type,
            content: Some(body.to_vec()),
        },
        certificates: vec![cert.clone()],
        crls: vec![],
        signer_infos: vec![SignerInfo {
            version: 1,
            sid: SignerIdentifier::IssuerAndSerialNumber {
                issuer: cert.issuer().clone(),
                serial_number: cert.serial_number().to_vec(),
            },
            digest_algorithm: AlgorithmIdentifier::with_null(ObjectIdentifier::from_static(
                oid::OID_SHA256,
            )),
            signed_attrs: Some(vec![Attribute::new(
                ObjectIdentifier::from_static(oid::OID_PKCS9_MESSAGE_DIGEST),
                vec![der::octet_string(&digest)],
            )]),
            signed_attrs_der: Some(vec![]),
            signature_algorithm: SignatureAlgorithm::Ed25519.to_identifier(),
            signature: vec![0; 64],
            unsigned_attrs: vec![],
        }],
    };
    let err = missing_ct.verify(None).unwrap_err();
    assert!(matches!(
        err,
        CryptoError::PkiError(PkiError::MissingAttribute)
    ));
}

#[test]
fn ocsp_verifies_noncanonical_tbs_and_rejects_any_eku_responder() {
    let mut rng = TestRng(0x0C59);
    let issuer_key = ed_key(30);
    let issuer = root_with("OCSP Issuer", &issuer_key, vec![], &mut rng);
    let leaf_key = ed_key(31);
    let leaf = issue("leaf", &issuer, &issuer_key, &leaf_key, 4, vec![], &mut rng);
    let produced = time(2026);
    let mut tbs = ResponseData {
        version: Some(0),
        responder_id: ResponderId::ByName(issuer.subject().clone()),
        produced_at: produced,
        responses: vec![SingleResponse::new(
            CertId::for_certificate(&leaf, &issuer, Hash::Sha1).unwrap(),
            CertStatus::Good,
            produced,
        )],
        response_extensions: vec![],
    }
    .encode();
    widen_first_integer(&mut tbs).expect("non-canonical integer");
    assert!(tbs
        .windows(4)
        .any(|window| window == [0x02, 0x02, 0x00, 0x00]));
    let signature = issuer_key
        .sign(SignatureAlgorithm::Ed25519, &tbs, &mut rng)
        .unwrap();
    let mut body = tbs.clone();
    body.extend_from_slice(&SignatureAlgorithm::Ed25519.to_identifier().encode());
    body.extend_from_slice(&der::bit_string(0, &signature));
    let parsed = BasicOcspResponse::parse(&der::sequence(&body)).unwrap();
    parsed.verify(&issuer).expect("raw tbs verifies");

    let responder_key = ed_key(32);
    let any_eku = extended_key_usage(&[oid::OID_ANY_EXTENDED_KEY_USAGE]);
    let responder = issue(
        "OCSP Responder",
        &issuer,
        &issuer_key,
        &responder_key,
        8,
        vec![any_eku],
        &mut rng,
    );
    let ocsp_eku = extended_key_usage(&[oid::OID_KP_OCSP_SIGNING]);
    let allowed = issue(
        "OCSP Responder",
        &issuer,
        &issuer_key,
        &responder_key,
        9,
        vec![ocsp_eku],
        &mut rng,
    );
    let mut response_for = |cert: &Certificate, key: PrivateKey| {
        OcspResponder::for_certificate(cert, key, SignatureAlgorithm::Ed25519, false)
            .unwrap()
            .respond(
                vec![SingleResponse::new(
                    CertId::for_certificate(&leaf, &issuer, Hash::Sha1).unwrap(),
                    CertStatus::Good,
                    produced,
                )],
                produced,
                None,
                None,
                &mut rng,
            )
            .unwrap()
    };
    let denied = response_for(&responder, ed_key(32));
    let err = denied.verify(&issuer).unwrap_err();
    assert!(matches!(err, CryptoError::PkiError(PkiError::Purpose)));
    let ok = response_for(&allowed, ed_key(32));
    ok.verify(&issuer).expect("ocspSigning EKU");
}

#[test]
fn colliding_intermediates_terminate_within_the_chain_budget() {
    let mut rng = TestRng(0xD05);
    let root_key = ed_key(40);
    let root = root_with("Unrelated Root", &root_key, vec![], &mut rng);
    let name = Name::from_common_name("Collider");
    let mut untrusted = Vec::with_capacity(100);
    for i in 0..100u8 {
        let key = ed_key(50u8.wrapping_add(i));
        // Same subject and issuer, distinct keys. Self-signature verification
        // fails, so path building has to walk the colliding pool.
        let mut builder =
            CertificateBuilder::new(name.clone(), spki(&key), SignatureAlgorithm::Ed25519)
                .serial(vec![i.wrapping_add(1), 0xC0])
                .validity(time(2020), time(2040))
                .issuer(name.clone());
        builder.version = 2;
        builder = builder
            .extension(basic_constraints(true, None))
            .extension(ca_usage());
        // Signed by the unrelated root key, so the certificate is not self-signed.
        untrusted.push(builder.sign(&root_key, &mut rng).unwrap());
    }
    let leaf_key = ed_key(49);
    let leaf = CertificateBuilder::new(
        Name::from_common_name("leaf"),
        spki(&leaf_key),
        SignatureAlgorithm::Ed25519,
    )
    .serial(vec![7])
    .validity(time(2020), time(2040))
    .issuer(name)
    .sign(&leaf_key, &mut rng)
    .unwrap();

    let store = store_of(root);
    let mut options = opts();
    for certificate in untrusted {
        options = options.untrusted(certificate);
    }
    let started = Instant::now();
    let err = verify_certificate(&store, &leaf, &options);
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "path building hung"
    );
    assert!(err.is_err());
}

#[test]
fn attribute_certificate_rejects_mismatched_signature_algorithm() {
    let mut rng = TestRng(0xAC);
    let key = ed_key(60);
    let subject = Name::from_common_name("Holder");
    let issuer_name = Name::from_common_name("AC Issuer");
    let info = AttributeCertificateInfo::build(
        Holder {
            entity_name: Some(vec![GeneralName::DirectoryName(subject)]),
            ..Holder::default()
        },
        AttCertIssuer::V1(vec![GeneralName::DirectoryName(issuer_name)]),
        vec![1, 2],
        AttCertValidityPeriod {
            not_before: time(2020),
            not_after: time(2040),
        },
        vec![Attribute::new(
            ObjectIdentifier::new(&[1, 2, 3, 4]).unwrap(),
            vec![der::utf8_string("admin")],
        )],
        vec![],
        SignatureAlgorithm::Ed25519,
    );
    let certificate = AttributeCertificate::sign(info, &key, &mut rng).unwrap();
    let public = key.public_key().unwrap();
    certificate.verify_signature(&public).unwrap();

    let mut body = certificate.info_der().to_vec();
    body.extend_from_slice(&SignatureAlgorithm::Ed448.to_identifier().encode());
    body.extend_from_slice(&der::bit_string(0, certificate.signature()));
    let mismatched = AttributeCertificate::parse(&der::sequence(&body)).unwrap();
    assert!(matches!(
        mismatched.verify_signature(&public),
        Err(CryptoError::AuthenticationFailed)
    ));
}

struct Tlv {
    tag: u8,
    constructed: bool,
    content: Vec<u8>,
    children: Vec<Tlv>,
}

fn read_tlvs(mut src: &[u8]) -> Option<Vec<Tlv>> {
    let mut out = Vec::new();
    while !src.is_empty() {
        let (node, rest) = read_tlv(src)?;
        out.push(node);
        src = rest;
    }
    Some(out)
}

fn read_tlv(src: &[u8]) -> Option<(Tlv, &[u8])> {
    if src.len() < 2 {
        return None;
    }
    let tag = src[0];
    let (len, header) = if src[1] & 0x80 == 0 {
        (src[1] as usize, 2)
    } else {
        let octets = (src[1] & 0x7f) as usize;
        if octets == 0 || octets > 2 || src.len() < 2 + octets {
            return None;
        }
        let mut len = 0usize;
        for &byte in &src[2..2 + octets] {
            len = (len << 8) | byte as usize;
        }
        (len, 2 + octets)
    };
    if src.len() < header + len {
        return None;
    }
    let content = src[header..header + len].to_vec();
    let constructed = tag & 0x20 != 0;
    let children = if constructed {
        read_tlvs(&content)?
    } else {
        Vec::new()
    };
    Some((
        Tlv {
            tag,
            constructed,
            content,
            children,
        },
        &src[header + len..],
    ))
}

fn encode_tlv(node: &Tlv) -> Vec<u8> {
    let content = if node.constructed {
        let mut content = Vec::new();
        for child in &node.children {
            content.extend_from_slice(&encode_tlv(child));
        }
        content
    } else {
        node.content.clone()
    };
    let mut out = vec![node.tag];
    if content.len() < 128 {
        out.push(content.len() as u8);
    } else if content.len() < 256 {
        out.push(0x81);
        out.push(content.len() as u8);
    } else {
        out.push(0x82);
        out.push((content.len() >> 8) as u8);
        out.push(content.len() as u8);
    }
    out.extend_from_slice(&content);
    out
}

/// Insert a leading `0x00` into the first INTEGER so the TBS is no longer DER,
/// then rebuild definite lengths. Verification must still use these raw bytes.
fn widen_first_integer(input: &mut Vec<u8>) -> Option<()> {
    fn widen(nodes: &mut [Tlv], done: &mut bool) {
        for node in nodes {
            if *done {
                return;
            }
            if node.constructed {
                widen(&mut node.children, done);
            } else if node.tag == 0x02 {
                node.content.insert(0, 0x00);
                *done = true;
            }
        }
    }
    let mut nodes = read_tlvs(input)?;
    let mut done = false;
    widen(&mut nodes, &mut done);
    if !done {
        return None;
    }
    let mut out = Vec::new();
    for node in &nodes {
        out.extend_from_slice(&encode_tlv(node));
    }
    *input = out;
    Some(())
}
