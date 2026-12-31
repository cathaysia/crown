#![cfg(feature = "pki")]
//! RFC 5280 path-validation gate.
//!
//! The fixtures under `tests/data/pki/verify/` were generated with the
//! vendored OpenSSL 3.5.8 CLI (see the task log): a two-level PKI with name
//! constraints, a path-length-limited sub-CA, a policy chain with
//! `requireExplicitPolicy`, an intermediate-signed CRL that revokes one leaf,
//! and leaf variants for every negative case. OpenSSL verifies the same
//! expectations (`openssl verify`), so both implementations are pinned to the
//! same input.

use crown::pki::asn1::oid::ObjectIdentifier;
use crown::x509::cert::Certificate;
use crown::x509::crl::CertificateList;
use crown::x509::extensions::{
    AccessDescription, CrlReason, Extension, GeneralName, GeneralSubtree, InhibitAnyPolicy,
    InvalidityDate, IssuingDistributionPoint, NameConstraints, ParsedExtension, PolicyConstraints,
    PolicyMapping, PolicyMappings, SubjectInfoAccess, TlsFeature,
};
use crown::x509::verify::{
    verify_certificate, Purpose, Store, VerifyError, VerifyFlags, VerifyOptions,
};
use crown::x509::{Hash, Name};

const BASE: &str = "tests/data/pki/verify/";

fn read(path: &str) -> Vec<u8> {
    std::fs::read(format!("{BASE}{path}")).unwrap_or_else(|err| panic!("read {path}: {err}"))
}

fn read_text(path: &str) -> String {
    String::from_utf8(read(path)).unwrap_or_else(|err| panic!("utf8 {path}: {err}"))
}

fn cert(name: &str) -> Certificate {
    Certificate::from_pem(&read_text(&format!("{name}.pem")))
        .unwrap_or_else(|err| panic!("certificate {name}: {err}"))
}

fn crl(name: &str) -> CertificateList {
    CertificateList::from_pem(&read_text(&format!("{name}.crl")))
        .unwrap_or_else(|err| panic!("crl {name}: {err}"))
}

/// A verification time inside every fixture's validity window.
fn verify_time() -> i64 {
    cert("leaf_good").validity().not_before.to_unix() + 3600
}

fn root_store() -> Store {
    let mut store = Store::new();
    store.add_trusted_certificate(cert("root"));
    store
}

fn options(untrusted: Vec<Certificate>) -> VerifyOptions {
    VerifyOptions {
        time: Some(verify_time()),
        untrusted,
        ..Default::default()
    }
}

#[test]
fn chain_verifies_and_reports_anchors() {
    let store = root_store();
    let leaf = cert("leaf_good");
    let intermediate = cert("inter");
    let result = verify_certificate(&store, &leaf, &options(vec![intermediate.clone()]))
        .expect("chain verifies");
    assert_eq!(result.chain().len(), 3);
    assert_eq!(result.leaf().subject(), leaf.subject());
    assert_eq!(
        result.trust_anchor().tbs_der(),
        store.trusted_certificates()[0].tbs_der()
    );
    assert_eq!(result.chain()[1].subject(), intermediate.subject());
    assert_eq!(result.into_chain().len(), 3);

    // The chain is rebuilt from the caller's intermediates only
    // (`openssl verify` reports error 20 at depth 0 for the same input).
    let missing = verify_certificate(&store, &leaf, &options(Vec::new()));
    assert_eq!(
        missing.unwrap_err(),
        VerifyError::UnableToGetIssuerCertificateLocally
    );

    let in_chain = verify_certificate(&store, &leaf, &options(vec![intermediate, cert("root")]));
    assert!(
        in_chain.is_ok(),
        "root in untrusted still reaches the anchor"
    );

    let no_time = VerifyOptions {
        time: Some(0),
        ..options(vec![cert("inter")])
    };
    assert_eq!(
        verify_certificate(&store, &leaf, &no_time).unwrap_err(),
        VerifyError::CertificateNotYetValid
    );
}

#[test]
fn self_signed_leaf_is_rejected() {
    let store = Store::new();
    let err = verify_certificate(&store, &cert("root"), &options(Vec::new())).unwrap_err();
    assert_eq!(err, VerifyError::DepthZeroSelfSignedCertificate);
    assert_eq!(err.code(), 18);
}

#[test]
fn name_constraints_are_enforced() {
    let store = root_store();
    let intermediate = cert("inter");
    let good = verify_certificate(
        &store,
        &cert("leaf_good"),
        &options(vec![intermediate.clone()]),
    );
    assert!(good.is_ok(), "www.example.com is permitted");

    let bad_dns = verify_certificate(
        &store,
        &cert("leaf_bad_dns"),
        &options(vec![intermediate.clone()]),
    )
    .unwrap_err();
    assert_eq!(bad_dns, VerifyError::PermittedViolation);
    assert_eq!(bad_dns.code(), 47);

    let bad_email = verify_certificate(
        &store,
        &cert("leaf_bad_email"),
        &options(vec![intermediate.clone()]),
    )
    .unwrap_err();
    assert_eq!(bad_email, VerifyError::PermittedViolation);

    let excluded = verify_certificate(&store, &cert("leaf_excluded"), &options(vec![intermediate]))
        .unwrap_err();
    assert_eq!(excluded, VerifyError::ExcludedViolation);
    assert_eq!(excluded.code(), 48);
}

#[test]
fn path_length_is_enforced() {
    let store = root_store();
    let untrusted = vec![cert("inter"), cert("sub")];
    let err = verify_certificate(&store, &cert("sub_leaf"), &options(untrusted)).unwrap_err();
    assert_eq!(err, VerifyError::PathLengthExceeded);
    assert_eq!(err.code(), 25);
}

#[test]
fn purposes_are_checked() {
    let store = root_store();
    let intermediate = cert("inter");
    let server = options(vec![intermediate.clone()]).purpose(Purpose::SslServer);
    assert!(verify_certificate(&store, &cert("leaf_good"), &server).is_ok());

    let server_on_client = options(vec![intermediate.clone()]).purpose(Purpose::SslServer);
    let err = verify_certificate(&store, &cert("leaf_client"), &server_on_client).unwrap_err();
    assert_eq!(err, VerifyError::InvalidPurpose);
    assert_eq!(err.code(), 26);

    let client = options(vec![intermediate]).purpose(Purpose::SslClient);
    assert!(verify_certificate(&store, &cert("leaf_client"), &client).is_ok());
}

#[test]
fn crl_revocation_is_enforced() {
    let mut store = root_store();
    store.add_crl(crl("inter"));
    let intermediate = cert("inter");
    let flags = VerifyFlags {
        crl_check: true,
        ..Default::default()
    };
    let checking = options(vec![intermediate.clone()]).flags(flags);

    assert!(verify_certificate(&store, &cert("leaf_good"), &checking).is_ok());

    let revoked = verify_certificate(&store, &cert("leaf_revoked"), &checking).unwrap_err();
    assert_eq!(revoked, VerifyError::CertificateRevoked);
    assert_eq!(revoked.code(), 23);

    // Without CRL checking the same chain verifies.
    assert!(
        verify_certificate(&store, &cert("leaf_revoked"), &options(vec![intermediate])).is_ok()
    );

    // A chain with checking but no CRL in the store fails to find one.
    let empty_store = root_store();
    let err = verify_certificate(&empty_store, &cert("leaf_good"), &checking).unwrap_err();
    assert_eq!(err, VerifyError::UnableToGetCrl);
}

#[test]
fn policies_are_processed() {
    let mut store = Store::new();
    store.add_trusted_certificate(cert("policy_root"));
    let flags = VerifyFlags {
        policy_check: true,
        ..Default::default()
    };
    let checking = options(vec![cert("policy_inter")]).flags(flags);

    assert!(verify_certificate(&store, &cert("policy_leaf_good"), &checking).is_ok());

    let err = verify_certificate(&store, &cert("policy_leaf_none"), &checking).unwrap_err();
    assert_eq!(err, VerifyError::NoExplicitPolicy);
    assert_eq!(err.code(), 43);
}

#[test]
fn fixture_extensions_parse_as_typed_values() {
    let intermediate = cert("inter");
    let extension = intermediate
        .tbs()
        .extension(crown::pki::asn1::oid::OID_NAME_CONSTRAINTS)
        .expect("name constraints");
    match extension.parsed().expect("parse") {
        ParsedExtension::NameConstraints(constraints) => {
            let permitted = constraints.permitted.expect("permitted");
            assert!(permitted.iter().any(|subtree| matches!(
                &subtree.base,
                GeneralName::DnsName(name) if name == "example.com"
            )));
            let excluded = constraints.excluded.expect("excluded");
            assert!(excluded
                .iter()
                .any(|subtree| matches!(&subtree.base, GeneralName::DnsName(name) if name == "evil.example.com")));
        }
        other => panic!("unexpected extension: {other:?}"),
    }

    let crl = crl("inter");
    let number = crl
        .tbs()
        .extensions
        .iter()
        .find(|extension| extension.oid.matches(crown::pki::asn1::oid::OID_CRL_NUMBER))
        .expect("CRL number");
    assert!(matches!(
        number.parsed().expect("parse"),
        ParsedExtension::CrlNumber(_)
    ));
    let entry = crl
        .tbs()
        .revoked_certificates
        .first()
        .expect("one revoked entry");
    let reason = entry
        .extensions
        .iter()
        .find(|extension| {
            extension
                .oid
                .matches(crown::pki::asn1::oid::OID_REASON_CODE)
        })
        .expect("reason code");
    assert!(matches!(
        reason.parsed().expect("parse"),
        ParsedExtension::CrlReason(CrlReason::KeyCompromise)
    ));

    let policy_inter = cert("policy_inter");
    assert!(policy_inter
        .tbs()
        .extensions
        .iter()
        .any(|extension| matches!(
            extension.parsed(),
            Ok(ParsedExtension::CertificatePolicies(_))
        )));
    assert!(policy_inter
        .tbs()
        .extensions
        .iter()
        .any(|extension| matches!(
            extension.parsed(),
            Ok(ParsedExtension::PolicyConstraints(_))
        )));
}

#[test]
fn extension_round_trips() {
    // nameConstraints
    let constraints = NameConstraints {
        permitted: Some(vec![GeneralSubtree {
            base: GeneralName::DnsName("example.com".to_string()),
            minimum: 0,
            maximum: None,
        }]),
        excluded: Some(vec![GeneralSubtree {
            base: GeneralName::IpAddress(vec![10, 0, 0, 0, 255, 0, 0, 0]),
            minimum: 0,
            maximum: None,
        }]),
    };
    let encoded = constraints.encode();
    assert_eq!(NameConstraints::parse(&encoded).unwrap(), constraints);
    assert!(constraints.permits(&GeneralName::DnsName("www.example.com".to_string())));
    assert!(!constraints.permits(&GeneralName::DnsName("www.other.test".to_string())));
    assert!(!constraints.permits(&GeneralName::IpAddress(vec![10, 1, 2, 3])));

    // policyConstraints / inhibitAnyPolicy / policyMappings
    let policy_constraints = PolicyConstraints {
        require_explicit_policy: Some(0),
        inhibit_policy_mapping: Some(2),
    };
    assert_eq!(
        PolicyConstraints::parse(&policy_constraints.encode()).unwrap(),
        policy_constraints
    );
    assert_eq!(
        InhibitAnyPolicy::parse(&InhibitAnyPolicy { skip_certs: 3 }.encode()).unwrap(),
        InhibitAnyPolicy { skip_certs: 3 }
    );
    let mappings = PolicyMappings {
        mappings: vec![PolicyMapping {
            issuer_domain_policy: ObjectIdentifier::new(&[1, 3, 6, 1, 4, 1, 99999, 1]).unwrap(),
            subject_domain_policy: ObjectIdentifier::new(&[1, 3, 6, 1, 4, 1, 99999, 2]).unwrap(),
        }],
    };
    assert_eq!(PolicyMappings::parse(&mappings.encode()).unwrap(), mappings);

    // subjectInfoAccess / tlsFeature / IDP round trip through Extension.
    let sia = SubjectInfoAccess {
        descriptions: vec![AccessDescription {
            method: ObjectIdentifier::new(&[1, 3, 6, 1, 5, 5, 7, 48, 5]).unwrap(),
            location: GeneralName::Uri("https://repo.example.com".to_string()),
        }],
    };
    assert_eq!(SubjectInfoAccess::parse(&sia.encode()).unwrap(), sia);
    let tls = TlsFeature {
        features: vec![5, 17],
    };
    assert_eq!(TlsFeature::parse(&tls.encode()).unwrap(), tls);

    let idp = IssuingDistributionPoint {
        distribution_point: None,
        only_contains_user_certs: true,
        only_contains_ca_certs: false,
        only_some_reasons: Some(1 << 1),
        indirect_crl: false,
        only_contains_attribute_certs: false,
    };
    assert_eq!(IssuingDistributionPoint::parse(&idp.encode()).unwrap(), idp);
    assert!(idp.has_reason(1));
    assert!(!idp.has_reason(2));

    // CRL entry helpers.
    assert_eq!(
        CrlReason::parse(&CrlReason::KeyCompromise.encode()).unwrap(),
        CrlReason::KeyCompromise
    );
    let date = cert("leaf_good").validity().not_before;
    assert_eq!(
        InvalidityDate::parse(&InvalidityDate { date }.encode())
            .unwrap()
            .date
            .to_unix(),
        date.to_unix()
    );

    // Fingerprint sanity for the hash used in AKI fallbacks.
    assert_eq!(Hash::Sha1.output_len(), 20);
    let _ = Extension::new(
        ObjectIdentifier::new(&[2, 5, 29, 30]).unwrap(),
        true,
        constraints.encode(),
    );
}

/// A deterministic RNG for the in-memory issuance test.
struct TestRng(u64);

impl crown::rng::CryptoRng for TestRng {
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

#[test]
fn issuance_and_crl_round_trip() {
    use crown::ecdsa::CurveId;
    use crown::x509::extensions::{
        authority_key_identifier, basic_constraints, crl_number, key_usage, subject_key_identifier,
    };
    use crown::x509::{
        CertificateBuilder, CertificationRequest, KeyUsage, PrivateKey, RevokedCertificate,
        SignatureAlgorithm, SubjectPublicKeyInfo,
    };

    let mut rng = TestRng(0x5eed);
    let algorithm = SignatureAlgorithm::Ecdsa(Hash::Sha256);
    let leaf_fixture = cert("leaf_good");
    let validity = leaf_fixture.validity();
    let (not_before, not_after) = (validity.not_before, validity.not_after);

    let ec_key = |rng: &mut TestRng| -> PrivateKey {
        PrivateKey::Ec(
            crown::ecdsa::EcdsaPrivateKey::generate(CurveId::P256, rng).expect("ec keygen"),
        )
    };
    let ca_usage = || KeyUsage {
        key_cert_sign: true,
        crl_sign: true,
        ..Default::default()
    };

    // Root signs itself; its key id anchors the chain.
    let root_key = ec_key(&mut rng);
    let root_key_id = SubjectPublicKeyInfo::from_public_key(&root_key.public_key().unwrap())
        .unwrap()
        .key_identifier()
        .unwrap();
    let root = Certificate::self_signed(
        Name::from_common_name("Issued Root"),
        algorithm,
        &root_key,
        not_before,
        not_after,
        vec![
            basic_constraints(true, Some(1)),
            key_usage(ca_usage()),
            subject_key_identifier(&root_key_id),
            authority_key_identifier(&root_key_id),
        ],
        &mut rng,
    )
    .expect("self-signed root");

    // An intermediate issued from a CSR, carrying name constraints.
    let intermediate_key = ec_key(&mut rng);
    let intermediate_spki =
        SubjectPublicKeyInfo::from_public_key(&intermediate_key.public_key().unwrap()).unwrap();
    let request = CertificationRequest::build(
        Name::from_common_name("Issued Intermediate"),
        intermediate_spki,
        Vec::new(),
        algorithm,
        &intermediate_key,
        &mut rng,
    )
    .expect("csr");
    assert!(request.verify_signature().is_ok(), "proof of possession");
    let intermediate_key_id = request
        .info()
        .subject_public_key_info
        .key_identifier()
        .unwrap();
    let constraints = NameConstraints {
        permitted: Some(vec![GeneralSubtree {
            base: GeneralName::DnsName("issued.example.com".to_string()),
            minimum: 0,
            maximum: None,
        }]),
        excluded: None,
    };
    let intermediate = CertificateBuilder::from_request(&request, algorithm)
        .issuer(root.subject().clone())
        .serial(vec![2])
        .validity(not_before, not_after)
        .extension(basic_constraints(true, Some(0)))
        .extension(key_usage(ca_usage()))
        .extension(subject_key_identifier(&intermediate_key_id))
        .extension(authority_key_identifier(&root_key_id))
        .extension(Extension::new(
            ObjectIdentifier::new(&[2, 5, 29, 30]).unwrap(),
            true,
            constraints.encode(),
        ))
        .sign(&root_key, &mut rng)
        .expect("intermediate");

    // A leaf issued from another CSR.
    let leaf_key = ec_key(&mut rng);
    let leaf_spki = SubjectPublicKeyInfo::from_public_key(&leaf_key.public_key().unwrap()).unwrap();
    let leaf_request = CertificationRequest::build(
        Name::from_common_name("www.issued.example.com"),
        leaf_spki,
        Vec::new(),
        algorithm,
        &leaf_key,
        &mut rng,
    )
    .expect("leaf csr");
    let leaf = CertificateBuilder::from_request(&leaf_request, algorithm)
        .issuer(intermediate.subject().clone())
        .serial(vec![3])
        .validity(not_before, not_after)
        .extension(basic_constraints(false, None))
        .extension(crown::x509::extensions::subject_alt_name(
            &["www.issued.example.com".to_string()],
            &[],
        ))
        .extension(crown::x509::extensions::extended_key_usage(&[
            crown::pki::asn1::oid::OID_KP_SERVER_AUTH,
        ]))
        .extension(authority_key_identifier(&intermediate_key_id))
        .sign(&intermediate_key, &mut rng)
        .expect("leaf");

    // The issued chain validates.
    let mut store = Store::new();
    store.add_trusted_certificate(root.clone());
    let opts = options(vec![intermediate.clone()]).purpose(Purpose::SslServer);
    let result = verify_certificate(&store, &leaf, &opts).expect("issued chain verifies");
    assert_eq!(result.chain().len(), 3);

    // A leaf outside the permitted subtree is rejected.
    let mut bad_builder = CertificateBuilder::from_request(&leaf_request, algorithm);
    bad_builder.subject = Name::from_common_name("www.other.test");
    let bad = bad_builder
        .issuer(intermediate.subject().clone())
        .serial(vec![4])
        .validity(not_before, not_after)
        .extension(basic_constraints(false, None))
        .extension(crown::x509::extensions::subject_alt_name(
            &["www.other.test".to_string()],
            &[],
        ))
        .sign(&intermediate_key, &mut rng)
        .expect("bad leaf");
    let err = verify_certificate(&store, &bad, &options(vec![intermediate.clone()])).unwrap_err();
    assert_eq!(err, VerifyError::PermittedViolation);
    let _ = bad;

    // Revoke the leaf with a crown-built CRL and check it.
    let entry = RevokedCertificate::new(leaf.serial_number().to_vec(), not_before)
        .reason(CrlReason::KeyCompromise);
    assert!(entry.extensions.iter().any(|extension| matches!(
        extension.parsed(),
        Ok(ParsedExtension::CrlReason(CrlReason::KeyCompromise))
    )));
    let crl = CertificateList::build(
        intermediate.subject().clone(),
        not_before,
        Some(not_after),
        vec![entry],
        vec![crl_number(&[1])],
        algorithm,
        &intermediate_key,
        &mut rng,
    )
    .expect("crl");
    // The built CRL round-trips (extensions are re-encoded with tag [0]).
    let reparsed = CertificateList::parse(&crl.encode()).expect("crl round trip");
    assert_eq!(reparsed.tbs().revoked_certificates.len(), 1);
    assert!(reparsed
        .tbs()
        .extensions
        .iter()
        .any(|extension| extension.oid.matches(crown::pki::asn1::oid::OID_CRL_NUMBER)));
    let flags = VerifyFlags {
        crl_check: true,
        ..Default::default()
    };
    let checking = options(vec![intermediate]).flags(flags);
    let mut revoking_store = store.clone();
    revoking_store.add_crl(crl);
    let err = verify_certificate(&revoking_store, &leaf, &checking).unwrap_err();
    assert_eq!(err, VerifyError::CertificateRevoked);
}

#[test]
fn partial_chain_ends_at_a_trusted_intermediate() {
    // Pinned to `openssl verify`: with only the intermediate trusted,
    // `-partial_chain` accepts the chain, while the default build reports
    // "error 2 ... unable to get issuer certificate" at depth 1.
    let leaf = cert("leaf_good");
    let intermediate = cert("inter");
    let mut store = Store::new();
    store.add_trusted_certificate(intermediate.clone());

    let err = verify_certificate(&store, &leaf, &options(Vec::new())).unwrap_err();
    assert_eq!(err, VerifyError::UnableToGetIssuerCertificate);
    assert_eq!(err.code(), 2);

    let partial = VerifyOptions {
        flags: VerifyFlags {
            partial_chain: true,
            ..Default::default()
        },
        ..options(Vec::new())
    };
    let result = verify_certificate(&store, &leaf, &partial).expect("partial chain verifies");
    assert_eq!(result.chain().len(), 2);
    assert_eq!(
        result.trust_anchor().subject(),
        intermediate.subject(),
        "the trusted intermediate is the anchor"
    );
    assert!(!result.trust_anchor().is_self_signed());
}

#[test]
fn partial_chain_accepts_a_trusted_leaf() {
    // `openssl verify -partial_chain -trusted leaf.pem leaf.pem` succeeds;
    // without the flag OpenSSL reports error 20 at depth 0.
    let leaf = cert("leaf_good");
    let mut store = Store::new();
    store.add_trusted_certificate(leaf.clone());

    let err = verify_certificate(&store, &leaf, &options(Vec::new())).unwrap_err();
    assert_eq!(err, VerifyError::UnableToGetIssuerCertificateLocally);
    assert_eq!(err.code(), 20);

    let partial = VerifyOptions {
        flags: VerifyFlags {
            partial_chain: true,
            ..Default::default()
        },
        ..options(Vec::new())
    };
    let result = verify_certificate(&store, &leaf, &partial).expect("pinned leaf verifies");
    assert_eq!(result.chain().len(), 1);
    assert_eq!(result.leaf().subject(), leaf.subject());
}

// ---------------------------------------------------------------------------
// Regression & security-hardening tests
// ---------------------------------------------------------------------------

mod security_regressions {
    use super::*;
    use crown::ed25519::Ed25519PrivateKey;
    use crown::error::CryptoError;
    use crown::pki::asn1::der;
    use crown::pki::asn1::oid;
    use crown::pki::asn1::pem::PemBlock;
    use crown::pki::asn1::time::Asn1Time;
    use crown::pki::cms::{AuthenticatedDataBuilder, Cipher, EnvelopedDataBuilder};
    use crown::pki::pkcs12::Bag;
    use crown::x509::extensions::{
        basic_constraints, crl_number, delta_crl_indicator, encode_general_names,
        extended_key_usage, key_usage, name_constraints, policy_constraints, policy_mappings,
        subject_alt_name, tls_feature, PolicyInformation,
    };
    use crown::x509::name::{AttributeTypeAndValue, Rdn};
    use crown::x509::pbe::{pkcs7_pad, pkcs7_unpad};
    use crown::x509::{
        CertificateBuilder, KeyUsage, PrivateKey, RevokedCertificate, SignatureAlgorithm,
        SubjectPublicKeyInfo,
    };

    fn ed_key(seed: u8) -> PrivateKey {
        PrivateKey::Ed25519(Ed25519PrivateKey::from_bytes([seed; 32]))
    }

    fn spki_of(key: &PrivateKey) -> SubjectPublicKeyInfo {
        SubjectPublicKeyInfo::from_public_key(&key.public_key().unwrap()).unwrap()
    }

    fn t(year: i32) -> Asn1Time {
        Asn1Time::new(year, 1, 1, 0, 0, 0, true).unwrap()
    }

    fn now_2026() -> i64 {
        Asn1Time::new(2026, 6, 1, 0, 0, 0, true).unwrap().to_unix()
    }

    fn ca_ku(crl_sign: bool) -> Extension {
        key_usage(KeyUsage {
            key_cert_sign: true,
            crl_sign,
            ..Default::default()
        })
    }

    fn leaf_ku() -> Extension {
        key_usage(KeyUsage {
            digital_signature: true,
            ..Default::default()
        })
    }

    #[test]
    fn backtracking_finds_valid_cross_signed_chain() {
        let mut rng = TestRng(0xBACC_0001);
        let root_old_key = ed_key(0x11);
        let root_new_key = ed_key(0x12);
        let inter_key = ed_key(0x13);
        let leaf_key = ed_key(0x14);
        let untrusted_root_key = ed_key(0x15);

        let root_old = CertificateBuilder::new(
            Name::from_common_name("Old Expired Root"),
            spki_of(&root_old_key),
            SignatureAlgorithm::Ed25519,
        )
        .serial(vec![1])
        .validity(t(2020), t(2024)) // expired at 2026
        .issuer(Name::from_common_name("Old Expired Root"))
        .extension(basic_constraints(true, None))
        .extension(ca_ku(true))
        .sign(&root_old_key, &mut rng)
        .unwrap();

        let root_new = CertificateBuilder::new(
            Name::from_common_name("Valid New Root"),
            spki_of(&root_new_key),
            SignatureAlgorithm::Ed25519,
        )
        .serial(vec![2])
        .validity(t(2025), t(2035))
        .issuer(Name::from_common_name("Valid New Root"))
        .extension(basic_constraints(true, None))
        .extension(ca_ku(true))
        .sign(&root_new_key, &mut rng)
        .unwrap();

        // Cross-signed intermediate variants sharing subject + key:
        // 1) signed by an untrusted root (dead end)
        let inter_untrusted = CertificateBuilder::new(
            Name::from_common_name("Cross Signed Inter"),
            spki_of(&inter_key),
            SignatureAlgorithm::Ed25519,
        )
        .serial(vec![10])
        .validity(t(2025), t(2035))
        .issuer(Name::from_common_name("Untrusted Root"))
        .extension(basic_constraints(true, None))
        .extension(ca_ku(true))
        .sign(&untrusted_root_key, &mut rng)
        .unwrap();

        // 2) signed by expired root_old
        let inter_expired_root = CertificateBuilder::new(
            Name::from_common_name("Cross Signed Inter"),
            spki_of(&inter_key),
            SignatureAlgorithm::Ed25519,
        )
        .serial(vec![11])
        .validity(t(2025), t(2035))
        .issuer(root_old.subject().clone())
        .extension(basic_constraints(true, None))
        .extension(ca_ku(true))
        .sign(&root_old_key, &mut rng)
        .unwrap();

        // 3) signed by valid root_new
        let inter_valid_root = CertificateBuilder::new(
            Name::from_common_name("Cross Signed Inter"),
            spki_of(&inter_key),
            SignatureAlgorithm::Ed25519,
        )
        .serial(vec![12])
        .validity(t(2025), t(2035))
        .issuer(root_new.subject().clone())
        .extension(basic_constraints(true, None))
        .extension(ca_ku(true))
        .sign(&root_new_key, &mut rng)
        .unwrap();

        let leaf = CertificateBuilder::new(
            Name::from_common_name("leaf.cross.example"),
            spki_of(&leaf_key),
            SignatureAlgorithm::Ed25519,
        )
        .serial(vec![20])
        .validity(t(2025), t(2035))
        .issuer(Name::from_common_name("Cross Signed Inter"))
        .extension(basic_constraints(false, None))
        .extension(leaf_ku())
        .extension(subject_alt_name(&["leaf.cross.example".into()], &[]))
        .sign(&inter_key, &mut rng)
        .unwrap();

        let mut store = Store::new();
        store.add_trusted_certificate(root_old);
        store.add_trusted_certificate(root_new.clone());

        // Put failing intermediates BEFORE the valid intermediate to force backtracking.
        let opts = VerifyOptions {
            time: Some(now_2026()),
            untrusted: vec![inter_untrusted, inter_expired_root, inter_valid_root],
            ..Default::default()
        };
        let verified = verify_certificate(&store, &leaf, &opts).expect("backtracking succeeds");
        assert_eq!(verified.trust_anchor().subject(), root_new.subject());
    }

    #[test]
    fn intermediate_ca_eku_is_enforced_in_check_chain() {
        let mut rng = TestRng(0xE100_0001);
        let root_key = ed_key(0x21);
        let inter_key = ed_key(0x22);
        let leaf_key = ed_key(0x23);

        let root = CertificateBuilder::new(
            Name::from_common_name("EKU Root"),
            spki_of(&root_key),
            SignatureAlgorithm::Ed25519,
        )
        .serial(vec![1])
        .validity(t(2025), t(2035))
        .issuer(Name::from_common_name("EKU Root"))
        .extension(basic_constraints(true, None))
        .extension(ca_ku(true))
        .sign(&root_key, &mut rng)
        .unwrap();

        // Intermediate restricted to emailProtection only.
        let email_inter = CertificateBuilder::new(
            Name::from_common_name("Email-Only Inter"),
            spki_of(&inter_key),
            SignatureAlgorithm::Ed25519,
        )
        .serial(vec![2])
        .validity(t(2025), t(2035))
        .issuer(root.subject().clone())
        .extension(basic_constraints(true, None))
        .extension(ca_ku(true))
        .extension(extended_key_usage(&[oid::OID_KP_EMAIL_PROTECTION]))
        .sign(&root_key, &mut rng)
        .unwrap();

        // Leaf claims serverAuth.
        let server_leaf = CertificateBuilder::new(
            Name::from_common_name("server.eku.example"),
            spki_of(&leaf_key),
            SignatureAlgorithm::Ed25519,
        )
        .serial(vec![3])
        .validity(t(2025), t(2035))
        .issuer(email_inter.subject().clone())
        .extension(basic_constraints(false, None))
        .extension(leaf_ku())
        .extension(extended_key_usage(&[oid::OID_KP_SERVER_AUTH]))
        .sign(&inter_key, &mut rng)
        .unwrap();

        let mut store = Store::new();
        store.add_trusted_certificate(root);

        let opts = VerifyOptions::at(now_2026())
            .purpose(Purpose::SslServer)
            .untrusted(email_inter);
        assert_eq!(
            verify_certificate(&store, &server_leaf, &opts).unwrap_err(),
            VerifyError::InvalidPurpose
        );
    }

    #[test]
    fn malformed_critical_extensions_and_critical_tls_feature_fail_closed() {
        let mut rng = TestRng(0xC717_0001);
        let root_key = ed_key(0x31);
        let leaf_key = ed_key(0x32);

        let root = CertificateBuilder::new(
            Name::from_common_name("Crit Root"),
            spki_of(&root_key),
            SignatureAlgorithm::Ed25519,
        )
        .serial(vec![1])
        .validity(t(2025), t(2035))
        .issuer(Name::from_common_name("Crit Root"))
        .extension(basic_constraints(true, None))
        .extension(ca_ku(true))
        .sign(&root_key, &mut rng)
        .unwrap();

        let mut store = Store::new();
        store.add_trusted_certificate(root.clone());

        // 1. Malformed critical basicConstraints must fail, never silently treated as absent.
        let malformed_bc_leaf = CertificateBuilder::new(
            Name::from_common_name("bad-bc.example"),
            spki_of(&leaf_key),
            SignatureAlgorithm::Ed25519,
        )
        .serial(vec![2])
        .validity(t(2025), t(2035))
        .issuer(root.subject().clone())
        .extension(Extension::new(
            ObjectIdentifier::from_static(oid::OID_BASIC_CONSTRAINTS),
            true,
            vec![0x02, 0x01, 0x00], // INTEGER instead of SEQUENCE
        ))
        .sign(&root_key, &mut rng)
        .unwrap();
        assert!(matches!(
            verify_certificate(&store, &malformed_bc_leaf, &VerifyOptions::at(now_2026())),
            Err(VerifyError::Other(_))
        ));

        // 2. Malformed critical keyUsage must fail.
        let malformed_ku_leaf = CertificateBuilder::new(
            Name::from_common_name("bad-ku.example"),
            spki_of(&leaf_key),
            SignatureAlgorithm::Ed25519,
        )
        .serial(vec![3])
        .validity(t(2025), t(2035))
        .issuer(root.subject().clone())
        .extension(Extension::new(
            ObjectIdentifier::from_static(oid::OID_KEY_USAGE),
            true,
            vec![0x05, 0x00], // NULL instead of BIT STRING
        ))
        .sign(&root_key, &mut rng)
        .unwrap();
        assert!(matches!(
            verify_certificate(&store, &malformed_ku_leaf, &VerifyOptions::at(now_2026())),
            Err(VerifyError::Other(_))
        ));

        // 3. Critical OID_TLS_FEATURE must be rejected as UnhandledCriticalExtension.
        let mut crit_tls = tls_feature(&[5]);
        crit_tls.critical = true;
        let crit_tls_leaf = CertificateBuilder::new(
            Name::from_common_name("must-staple.example"),
            spki_of(&leaf_key),
            SignatureAlgorithm::Ed25519,
        )
        .serial(vec![4])
        .validity(t(2025), t(2035))
        .issuer(root.subject().clone())
        .extension(basic_constraints(false, None))
        .extension(crit_tls)
        .sign(&root_key, &mut rng)
        .unwrap();
        assert_eq!(
            verify_certificate(&store, &crit_tls_leaf, &VerifyOptions::at(now_2026())).unwrap_err(),
            VerifyError::UnhandledCriticalExtension
        );

        // Non-critical OID_TLS_FEATURE is accepted.
        let noncrit_tls_leaf = CertificateBuilder::new(
            Name::from_common_name("optional-staple.example"),
            spki_of(&leaf_key),
            SignatureAlgorithm::Ed25519,
        )
        .serial(vec![5])
        .validity(t(2025), t(2035))
        .issuer(root.subject().clone())
        .extension(basic_constraints(false, None))
        .extension(tls_feature(&[5]))
        .sign(&root_key, &mut rng)
        .unwrap();
        assert!(
            verify_certificate(&store, &noncrit_tls_leaf, &VerifyOptions::at(now_2026())).is_ok()
        );
    }

    #[test]
    fn policy_mapping_inhibit_polarity_anchor_skip_anypolicy_and_dos_cap() {
        let mut rng = TestRng(0x9011_0001);
        let root_key = ed_key(0x41);
        let inter_key = ed_key(0x42);
        let leaf_key = ed_key(0x43);

        let p1 = ObjectIdentifier::new(&[1, 3, 6, 1, 4, 1, 55555, 1]).unwrap();
        let p2 = ObjectIdentifier::new(&[1, 3, 6, 1, 4, 1, 55555, 2]).unwrap();
        let any_policy = ObjectIdentifier::new(&[2, 5, 29, 32, 0]).unwrap();

        let pol_ext = |oids: &[ObjectIdentifier]| -> Extension {
            let infos: Vec<PolicyInformation> = oids
                .iter()
                .cloned()
                .map(|policy_identifier| PolicyInformation {
                    policy_identifier,
                    qualifiers: Vec::new(),
                })
                .collect();
            crown::x509::extensions::certificate_policies(&infos)
        };

        // Trust anchor deliberately omits `certificatePolicies` — RFC 5280 §6.1.3 starts after anchor.
        let root = CertificateBuilder::new(
            Name::from_common_name("Policy Anchor No-Ext"),
            spki_of(&root_key),
            SignatureAlgorithm::Ed25519,
        )
        .serial(vec![1])
        .validity(t(2025), t(2035))
        .issuer(Name::from_common_name("Policy Anchor No-Ext"))
        .extension(basic_constraints(true, None))
        .extension(ca_ku(true))
        .sign(&root_key, &mut rng)
        .unwrap();

        let inter = CertificateBuilder::new(
            Name::from_common_name("Policy Mapper Inter"),
            spki_of(&inter_key),
            SignatureAlgorithm::Ed25519,
        )
        .serial(vec![2])
        .validity(t(2025), t(2035))
        .issuer(root.subject().clone())
        .extension(basic_constraints(true, None))
        .extension(ca_ku(true))
        .extension(pol_ext(std::slice::from_ref(&p1)))
        .extension(policy_mappings(&[PolicyMapping {
            issuer_domain_policy: p1.clone(),
            subject_domain_policy: p2.clone(),
        }]))
        .sign(&root_key, &mut rng)
        .unwrap();

        let leaf = CertificateBuilder::new(
            Name::from_common_name("policy-mapped.example"),
            spki_of(&leaf_key),
            SignatureAlgorithm::Ed25519,
        )
        .serial(vec![3])
        .validity(t(2025), t(2035))
        .issuer(inter.subject().clone())
        .extension(basic_constraints(false, None))
        .extension(pol_ext(std::slice::from_ref(&p2)))
        .sign(&inter_key, &mut rng)
        .unwrap();

        let mut store = Store::new();
        store.add_trusted_certificate(root.clone());

        // 1. Mapping ALLOWED when inhibit_map == false (and anchor lacks policies).
        let opts_allow = VerifyOptions {
            time: Some(now_2026()),
            untrusted: vec![inter.clone()],
            initial_policy_set: vec![p1.clone()],
            flags: VerifyFlags {
                policy_check: true,
                explicit_policy: true,
                inhibit_map: false,
                ..Default::default()
            },
            ..Default::default()
        };
        assert!(verify_certificate(&store, &leaf, &opts_allow).is_ok());

        // 2. Mapping INHIBITED when inhibit_map == true -> NoExplicitPolicy.
        let opts_inhibit = VerifyOptions {
            flags: VerifyFlags {
                policy_check: true,
                explicit_policy: true,
                inhibit_map: true,
                ..Default::default()
            },
            ..opts_allow.clone()
        };
        assert_eq!(
            verify_certificate(&store, &leaf, &opts_inhibit).unwrap_err(),
            VerifyError::NoExplicitPolicy
        );

        // 3. `inhibitPolicyMapping = 0` on upper CA inhibits mapping on lower CA.
        let inter0_key = ed_key(0x44);
        let inter0 = CertificateBuilder::new(
            Name::from_common_name("Inhibit-0 Upper CA"),
            spki_of(&inter0_key),
            SignatureAlgorithm::Ed25519,
        )
        .serial(vec![4])
        .validity(t(2025), t(2035))
        .issuer(root.subject().clone())
        .extension(basic_constraints(true, None))
        .extension(ca_ku(true))
        .extension(pol_ext(std::slice::from_ref(&p1)))
        .extension(policy_constraints(None, Some(0)))
        .sign(&root_key, &mut rng)
        .unwrap();
        let inter_under_0 = CertificateBuilder::new(
            Name::from_common_name("Policy Mapper Inter"),
            spki_of(&inter_key),
            SignatureAlgorithm::Ed25519,
        )
        .serial(vec![5])
        .validity(t(2025), t(2035))
        .issuer(inter0.subject().clone())
        .extension(basic_constraints(true, None))
        .extension(ca_ku(true))
        .extension(pol_ext(std::slice::from_ref(&p1)))
        .extension(policy_mappings(&[PolicyMapping {
            issuer_domain_policy: p1.clone(),
            subject_domain_policy: p2.clone(),
        }]))
        .sign(&inter0_key, &mut rng)
        .unwrap();
        let opts_ca_inhibit = VerifyOptions {
            untrusted: vec![inter0, inter_under_0],
            ..opts_allow.clone()
        };
        assert_eq!(
            verify_certificate(&store, &leaf, &opts_ca_inhibit).unwrap_err(),
            VerifyError::NoExplicitPolicy
        );

        // 4. `anyPolicy` in `PolicyMappings` is rejected with InvalidPolicyExtension.
        let bad_map_inter = CertificateBuilder::new(
            Name::from_common_name("Policy Mapper Inter"),
            spki_of(&inter_key),
            SignatureAlgorithm::Ed25519,
        )
        .serial(vec![6])
        .validity(t(2025), t(2035))
        .issuer(root.subject().clone())
        .extension(basic_constraints(true, None))
        .extension(ca_ku(true))
        .extension(pol_ext(std::slice::from_ref(&p1)))
        .extension(policy_mappings(&[PolicyMapping {
            issuer_domain_policy: any_policy,
            subject_domain_policy: p2.clone(),
        }]))
        .sign(&root_key, &mut rng)
        .unwrap();
        let opts_bad_map = VerifyOptions {
            untrusted: vec![bad_map_inter],
            ..opts_allow.clone()
        };
        assert_eq!(
            verify_certificate(&store, &leaf, &opts_bad_map).unwrap_err(),
            VerifyError::InvalidPolicyExtension
        );

        // 5. CVE-2023-0464 DoS cap: wide policy fan-out (> 1024 nodes) rejected cleanly.
        let mut many_mappings = Vec::new();
        for i in 0..1100u64 {
            many_mappings.push(PolicyMapping {
                issuer_domain_policy: p1.clone(),
                subject_domain_policy: ObjectIdentifier::new(&[1, 3, 6, 1, 4, 1, 55555, 100 + i])
                    .unwrap(),
            });
        }
        let bomb_inter = CertificateBuilder::new(
            Name::from_common_name("Policy Mapper Inter"),
            spki_of(&inter_key),
            SignatureAlgorithm::Ed25519,
        )
        .serial(vec![7])
        .validity(t(2025), t(2035))
        .issuer(root.subject().clone())
        .extension(basic_constraints(true, None))
        .extension(ca_ku(true))
        .extension(pol_ext(std::slice::from_ref(&p1)))
        .extension(policy_mappings(&many_mappings))
        .sign(&root_key, &mut rng)
        .unwrap();
        let opts_bomb = VerifyOptions {
            untrusted: vec![bomb_inter],
            ..opts_allow
        };
        assert_eq!(
            verify_certificate(&store, &leaf, &opts_bomb).unwrap_err(),
            VerifyError::InvalidPolicyExtension
        );
    }

    #[test]
    fn name_constraints_wildcard_excluded_unsupported_cidr_canonical_dn_and_cn_fallback() {
        let mut rng = TestRng(0x4E43_0001);
        let root_key = ed_key(0x51);
        let inter_key = ed_key(0x52);
        let leaf_key = ed_key(0x53);

        // Root has PrintableString "Example  Org" with double space and mixed case.
        let root_dn = Name {
            rdns: vec![Rdn {
                attributes: vec![AttributeTypeAndValue::from_printable(
                    ObjectIdentifier::from_static(oid::OID_AT_COMMON_NAME),
                    "Example  Root CA",
                )],
            }],
        };
        let permitted_dir = Name {
            rdns: vec![Rdn {
                attributes: vec![AttributeTypeAndValue::from_printable(
                    ObjectIdentifier::from_static(oid::OID_AT_ORGANIZATION),
                    "Acme   Corp",
                )],
            }],
        };

        let root = CertificateBuilder::new(
            root_dn.clone(),
            spki_of(&root_key),
            SignatureAlgorithm::Ed25519,
        )
        .serial(vec![1])
        .validity(t(2025), t(2035))
        .issuer(root_dn)
        .extension(basic_constraints(true, None))
        .extension(ca_ku(true))
        .extension(name_constraints(
            &[
                GeneralSubtree {
                    base: GeneralName::DnsName("example.com".into()),
                    minimum: 0,
                    maximum: None,
                },
                GeneralSubtree {
                    base: GeneralName::DirectoryName(permitted_dir),
                    minimum: 0,
                    maximum: None,
                },
            ],
            &[GeneralSubtree {
                base: GeneralName::DnsName("foo.example.com".into()),
                minimum: 0,
                maximum: None,
            }],
        ))
        .sign(&root_key, &mut rng)
        .unwrap();

        // Intermediate uses UTF8String with lowercase & extra whitespace for BOTH its issuer
        // (matching root via RFC 5280 §7.1 canonical_eq!) and its O attribute (matching
        // DirectoryName constraint!).
        let inter_issuer_utf8 = Name {
            rdns: vec![Rdn {
                attributes: vec![AttributeTypeAndValue::from_utf8(
                    ObjectIdentifier::from_static(oid::OID_AT_COMMON_NAME),
                    "  example root ca  ",
                )],
            }],
        };
        let inter_subject = Name {
            rdns: vec![
                Rdn {
                    attributes: vec![AttributeTypeAndValue::from_utf8(
                        ObjectIdentifier::from_static(oid::OID_AT_ORGANIZATION),
                        "  acme corp ",
                    )],
                },
                Rdn {
                    attributes: vec![AttributeTypeAndValue::from_utf8(
                        ObjectIdentifier::from_static(oid::OID_AT_COMMON_NAME),
                        "Inter CA",
                    )],
                },
            ],
        };
        let inter = CertificateBuilder::new(
            inter_subject.clone(),
            spki_of(&inter_key),
            SignatureAlgorithm::Ed25519,
        )
        .serial(vec![2])
        .validity(t(2025), t(2035))
        .issuer(inter_issuer_utf8)
        .extension(basic_constraints(true, None))
        .extension(ca_ku(true))
        .sign(&root_key, &mut rng)
        .unwrap();

        let mut store = Store::new();
        store.add_trusted_certificate(root.clone());
        let opts = VerifyOptions::at(now_2026()).untrusted(inter.clone());

        let leaf_dn = |cn: &str| Name {
            rdns: vec![
                Rdn {
                    attributes: vec![AttributeTypeAndValue::from_utf8(
                        ObjectIdentifier::from_static(oid::OID_AT_ORGANIZATION),
                        "ACME  CORP",
                    )],
                },
                Rdn {
                    attributes: vec![AttributeTypeAndValue::from_utf8(
                        ObjectIdentifier::from_static(oid::OID_AT_COMMON_NAME),
                        cn,
                    )],
                },
            ],
        };

        // 1. Canonical DirectoryName + canonical issuer/subject matching succeeds!
        let good_leaf = CertificateBuilder::new(
            leaf_dn("ok.example.com"),
            spki_of(&leaf_key),
            SignatureAlgorithm::Ed25519,
        )
        .serial(vec![3])
        .validity(t(2025), t(2035))
        .issuer(inter_subject.clone())
        .extension(basic_constraints(false, None))
        .extension(subject_alt_name(&["ok.example.com".into()], &[]))
        .sign(&inter_key, &mut rng)
        .unwrap();
        assert!(verify_certificate(&store, &good_leaf, &opts).is_ok());

        // 2. Wildcard SAN `*.example.com` MUST be rejected by excluded `foo.example.com`!
        let wild_leaf = CertificateBuilder::new(
            leaf_dn("wild"),
            spki_of(&leaf_key),
            SignatureAlgorithm::Ed25519,
        )
        .serial(vec![4])
        .validity(t(2025), t(2035))
        .issuer(inter_subject.clone())
        .extension(basic_constraints(false, None))
        .extension(subject_alt_name(&["*.example.com".into()], &[]))
        .sign(&inter_key, &mut rng)
        .unwrap();
        assert_eq!(
            verify_certificate(&store, &wild_leaf, &opts).unwrap_err(),
            VerifyError::ExcludedViolation
        );

        // 3. CN fallback without SAN checked against excluded DNS constraint.
        let cn_excluded_leaf = CertificateBuilder::new(
            leaf_dn("foo.example.com"),
            spki_of(&leaf_key),
            SignatureAlgorithm::Ed25519,
        )
        .serial(vec![5])
        .validity(t(2025), t(2035))
        .issuer(inter_subject.clone())
        .extension(basic_constraints(false, None))
        .sign(&inter_key, &mut rng)
        .unwrap();
        assert_eq!(
            verify_certificate(&store, &cn_excluded_leaf, &opts).unwrap_err(),
            VerifyError::ExcludedViolation
        );

        // 4. Unsupported constraint type (`X400Address`) fails closed with UnsupportedConstraintType.
        let x400_root = CertificateBuilder::new(
            Name::from_common_name("X400 Root"),
            spki_of(&root_key),
            SignatureAlgorithm::Ed25519,
        )
        .serial(vec![10])
        .validity(t(2025), t(2035))
        .issuer(Name::from_common_name("X400 Root"))
        .extension(basic_constraints(true, None))
        .extension(name_constraints(
            &[],
            &[GeneralSubtree {
                base: GeneralName::X400Address(vec![0x30, 0x00]),
                minimum: 0,
                maximum: None,
            }],
        ))
        .sign(&root_key, &mut rng)
        .unwrap();
        let x400_leaf = CertificateBuilder::new(
            Name::from_common_name("x400.leaf"),
            spki_of(&leaf_key),
            SignatureAlgorithm::Ed25519,
        )
        .serial(vec![11])
        .validity(t(2025), t(2035))
        .issuer(x400_root.subject().clone())
        .extension(basic_constraints(false, None))
        .extension(Extension::new(
            ObjectIdentifier::from_static(oid::OID_SUBJECT_ALT_NAME),
            false,
            encode_general_names(&[GeneralName::X400Address(vec![0x30, 0x00])]),
        ))
        .sign(&root_key, &mut rng)
        .unwrap();
        let mut x400_store = Store::new();
        x400_store.add_trusted_certificate(x400_root);
        assert_eq!(
            verify_certificate(&x400_store, &x400_leaf, &VerifyOptions::at(now_2026()))
                .unwrap_err(),
            VerifyError::UnsupportedConstraintType
        );

        // 5. Non-contiguous CIDR mask, wrong IP constraint length, and empty subtrees rejected.
        let bad_mask_nc = NameConstraints {
            permitted: Some(vec![GeneralSubtree {
                base: GeneralName::IpAddress(vec![10, 0, 0, 0, 0xff, 0x00, 0xff, 0x00]),
                minimum: 0,
                maximum: None,
            }]),
            excluded: None,
        };
        assert!(NameConstraints::parse(&bad_mask_nc.encode()).is_err());

        let bad_len_nc = NameConstraints {
            permitted: Some(vec![GeneralSubtree {
                base: GeneralName::IpAddress(vec![10, 0, 0, 0, 255, 0]),
                minimum: 0,
                maximum: None,
            }]),
            excluded: None,
        };
        assert!(NameConstraints::parse(&bad_len_nc.encode()).is_err());

        let empty_permitted_der = der::sequence(&der::implicit(0, true, &[]));
        assert!(NameConstraints::parse(&empty_permitted_der).is_err());
        let empty_excluded_der = der::sequence(&der::implicit(1, true, &[]));
        assert!(NameConstraints::parse(&empty_excluded_der).is_err());

        // 6. CVE-2022-4203 comparison budget cap (> 10_000 checks rejected cleanly).
        let many_constraints: Vec<GeneralSubtree> = (0..120)
            .map(|i| GeneralSubtree {
                base: GeneralName::DnsName(format!("sub{i}.example.com")),
                minimum: 0,
                maximum: None,
            })
            .collect();
        let many_sans: Vec<String> = (0..120)
            .map(|i| format!("host{i}.allowed.example.com"))
            .collect();
        let nc_bomb_root = CertificateBuilder::new(
            Name::from_common_name("NC Bomb Root"),
            spki_of(&root_key),
            SignatureAlgorithm::Ed25519,
        )
        .serial(vec![20])
        .validity(t(2025), t(2035))
        .issuer(Name::from_common_name("NC Bomb Root"))
        .extension(basic_constraints(true, None))
        .extension(name_constraints(&[], &many_constraints))
        .sign(&root_key, &mut rng)
        .unwrap();
        let nc_bomb_leaf = CertificateBuilder::new(
            Name::from_common_name("nc-bomb"),
            spki_of(&leaf_key),
            SignatureAlgorithm::Ed25519,
        )
        .serial(vec![21])
        .validity(t(2025), t(2035))
        .issuer(nc_bomb_root.subject().clone())
        .extension(basic_constraints(false, None))
        .extension(subject_alt_name(&many_sans, &[]))
        .sign(&root_key, &mut rng)
        .unwrap();
        let mut bomb_store = Store::new();
        bomb_store.add_trusted_certificate(nc_bomb_root);
        assert!(matches!(
            verify_certificate(&bomb_store, &nc_bomb_leaf, &VerifyOptions::at(now_2026())),
            Err(VerifyError::Other(_))
        ));
    }

    #[test]
    fn delta_crl_without_idp_remove_from_crl_and_crl_sign_key_usage() {
        let mut rng = TestRng(0xC710_0001);
        let root_key = ed_key(0x61);
        let no_crl_key = ed_key(0x62);
        let leaf_key = ed_key(0x63);

        let root = CertificateBuilder::new(
            Name::from_common_name("Delta CRL Root"),
            spki_of(&root_key),
            SignatureAlgorithm::Ed25519,
        )
        .serial(vec![1])
        .validity(t(2025), t(2035))
        .issuer(Name::from_common_name("Delta CRL Root"))
        .extension(basic_constraints(true, None))
        .extension(ca_ku(true))
        .sign(&root_key, &mut rng)
        .unwrap();

        let leaf = CertificateBuilder::new(
            Name::from_common_name("delta.example.com"),
            spki_of(&leaf_key),
            SignatureAlgorithm::Ed25519,
        )
        .serial(vec![0x42])
        .validity(t(2025), t(2035))
        .issuer(root.subject().clone())
        .extension(basic_constraints(false, None))
        .sign(&root_key, &mut rng)
        .unwrap();

        let crl_flags = VerifyFlags {
            crl_check: true,
            ..Default::default()
        };

        // 1. Base CRL #1 (no IDP!) does NOT revoke leaf; Delta CRL #2 revokes leaf -> Revoked.
        let base_clean = CertificateList::build(
            root.subject().clone(),
            t(2025),
            Some(t(2035)),
            vec![],
            vec![crl_number(&[1])],
            SignatureAlgorithm::Ed25519,
            &root_key,
            &mut rng,
        )
        .unwrap();
        let delta_revoke = CertificateList::build(
            root.subject().clone(),
            t(2025),
            Some(t(2035)),
            vec![RevokedCertificate::new(vec![0x42], t(2026)).reason(CrlReason::KeyCompromise)],
            vec![crl_number(&[2]), delta_crl_indicator(&[1])],
            SignatureAlgorithm::Ed25519,
            &root_key,
            &mut rng,
        )
        .unwrap();
        let mut store1 = Store::new();
        store1.add_trusted_certificate(root.clone());
        store1.add_crl(base_clean);
        store1.add_crl(delta_revoke);
        assert_eq!(
            verify_certificate(
                &store1,
                &leaf,
                &VerifyOptions::at(now_2026()).flags(crl_flags)
            )
            .unwrap_err(),
            VerifyError::CertificateRevoked
        );

        // 2. Base CRL #1 revokes leaf (certificateHold); Delta CRL #2 has removeFromCRL -> Accepted!
        let base_hold = CertificateList::build(
            root.subject().clone(),
            t(2025),
            Some(t(2035)),
            vec![RevokedCertificate::new(vec![0x42], t(2026)).reason(CrlReason::CertificateHold)],
            vec![crl_number(&[1])],
            SignatureAlgorithm::Ed25519,
            &root_key,
            &mut rng,
        )
        .unwrap();
        let delta_unrevoke = CertificateList::build(
            root.subject().clone(),
            t(2025),
            Some(t(2035)),
            vec![RevokedCertificate::new(vec![0x42], t(2026)).reason(CrlReason::RemoveFromCrl)],
            vec![crl_number(&[2]), delta_crl_indicator(&[1])],
            SignatureAlgorithm::Ed25519,
            &root_key,
            &mut rng,
        )
        .unwrap();
        let mut store2 = Store::new();
        store2.add_trusted_certificate(root);
        store2.add_crl(base_hold);
        store2.add_crl(delta_unrevoke);
        assert!(verify_certificate(
            &store2,
            &leaf,
            &VerifyOptions::at(now_2026()).flags(crl_flags)
        )
        .is_ok());

        // 3. CA with keyUsage.crl_sign == false cannot sign CRLs -> KeyUsageNoCrlSign.
        let ca_no_crl_sign = CertificateBuilder::new(
            Name::from_common_name("No-CRLSign Root"),
            spki_of(&no_crl_key),
            SignatureAlgorithm::Ed25519,
        )
        .serial(vec![9])
        .validity(t(2025), t(2035))
        .issuer(Name::from_common_name("No-CRLSign Root"))
        .extension(basic_constraints(true, None))
        .extension(ca_ku(false))
        .sign(&no_crl_key, &mut rng)
        .unwrap();
        let leaf_no_crl = CertificateBuilder::new(
            Name::from_common_name("nocrl.example.com"),
            spki_of(&leaf_key),
            SignatureAlgorithm::Ed25519,
        )
        .serial(vec![0x43])
        .validity(t(2025), t(2035))
        .issuer(ca_no_crl_sign.subject().clone())
        .extension(basic_constraints(false, None))
        .sign(&no_crl_key, &mut rng)
        .unwrap();
        let crl_by_non_signer = CertificateList::build(
            ca_no_crl_sign.subject().clone(),
            t(2025),
            Some(t(2035)),
            vec![],
            vec![crl_number(&[1])],
            SignatureAlgorithm::Ed25519,
            &no_crl_key,
            &mut rng,
        )
        .unwrap();
        let mut store3 = Store::new();
        store3.add_trusted_certificate(ca_no_crl_sign);
        store3.add_crl(crl_by_non_signer);
        assert_eq!(
            verify_certificate(
                &store3,
                &leaf_no_crl,
                &VerifyOptions::at(now_2026()).flags(crl_flags)
            )
            .unwrap_err(),
            VerifyError::KeyUsageNoCrlSign
        );
    }

    #[test]
    fn hostname_options_matching_hardening_and_structural_cert_checks() {
        let mut rng = TestRng(0xA057_0001);
        let root_key = ed_key(0x71);
        let leaf_key = ed_key(0x72);

        let root = CertificateBuilder::new(
            Name::from_common_name("Host Root"),
            spki_of(&root_key),
            SignatureAlgorithm::Ed25519,
        )
        .serial(vec![1])
        .validity(t(2025), t(2035))
        .issuer(Name::from_common_name("Host Root"))
        .extension(basic_constraints(true, None))
        .extension(ca_ku(true))
        .sign(&root_key, &mut rng)
        .unwrap();

        let leaf = CertificateBuilder::new(
            Name::from_common_name("host.example.com"),
            spki_of(&leaf_key),
            SignatureAlgorithm::Ed25519,
        )
        .serial(vec![2])
        .validity(t(2025), t(2035))
        .issuer(root.subject().clone())
        .extension(basic_constraints(false, None))
        .extension(subject_alt_name(
            &[
                "*.example.com".into(),
                "*".into(),
                "*.com".into(),
                "f*o.example.com".into(),
                "xn--*.example.com".into(),
            ],
            &[[192, 0, 2, 1]],
        ))
        .sign(&root_key, &mut rng)
        .unwrap();

        // Matching hardening: reject bare `*`, `*.com`, `f*o.example.com`, multiple trailing dots, `xn--*`.
        assert!(leaf.check_host("api.example.com"));
        assert!(leaf.check_host("api.example.com."));
        assert!(!leaf.check_host("api.example.com.."));
        assert!(!leaf.check_host("localhost"));
        assert!(!leaf.check_host("other.com"));

        // Separate leaf with ONLY forbidden wildcard patterns.
        let bad_wild = CertificateBuilder::new(
            Name::from_common_name("bad"),
            spki_of(&leaf_key),
            SignatureAlgorithm::Ed25519,
        )
        .serial(vec![3])
        .validity(t(2025), t(2035))
        .issuer(root.subject().clone())
        .extension(subject_alt_name(
            &[
                "*".into(),
                "*.com".into(),
                "f*o.example.com".into(),
                "xn--*.example.com".into(),
            ],
            &[],
        ))
        .sign(&root_key, &mut rng)
        .unwrap();
        assert!(!bad_wild.check_host("anything"));
        assert!(!bad_wild.check_host("anything.com"));
        assert!(!bad_wild.check_host("foo.example.com"));
        assert!(!bad_wild.check_host("xn--abc.example.com"));

        // Prefix partial wildcard (`www*.example.com`): allowed by legacy OpenSSL-compat
        // `check_host`, rejected by strict `check_host_strict` and `VerifyOptions::dns_name`.
        let partial_wild = CertificateBuilder::new(
            Name::from_common_name("partial"),
            spki_of(&leaf_key),
            SignatureAlgorithm::Ed25519,
        )
        .serial(vec![30])
        .validity(t(2025), t(2035))
        .issuer(root.subject().clone())
        .extension(subject_alt_name(&["www*.example.com".into()], &[]))
        .sign(&root_key, &mut rng)
        .unwrap();
        assert!(partial_wild.check_host("www1.example.com"));
        assert!(!partial_wild.check_host_strict("www1.example.com"));

        // VerifyOptions::dns_name checks DNS & IP and reports HostnameMismatch (62).
        let mut store = Store::new();
        store.add_trusted_certificate(root.clone());
        assert!(verify_certificate(
            &store,
            &leaf,
            &VerifyOptions::at(now_2026()).dns_name("api.example.com")
        )
        .is_ok());
        assert!(verify_certificate(
            &store,
            &leaf,
            &VerifyOptions::at(now_2026()).dns_name("192.0.2.1")
        )
        .is_ok());
        let mismatch = verify_certificate(
            &store,
            &leaf,
            &VerifyOptions::at(now_2026()).dns_name("wrong.other.test"),
        )
        .unwrap_err();
        assert_eq!(mismatch, VerifyError::HostnameMismatch);
        assert_eq!(mismatch.code(), 62);

        // Inverted validity (`notBefore > notAfter`) rejected even when time is None.
        let inverted = CertificateBuilder::new(
            Name::from_common_name("inverted.example.com"),
            spki_of(&leaf_key),
            SignatureAlgorithm::Ed25519,
        )
        .serial(vec![4])
        .validity(t(2035), t(2025))
        .issuer(root.subject().clone())
        .sign(&root_key, &mut rng)
        .unwrap();
        assert_eq!(
            verify_certificate(&store, &inverted, &VerifyOptions::default()).unwrap_err(),
            VerifyError::CertificateExpired
        );

        // Duplicate extension OID rejected by TbsCertificate::parse.
        let dup_ext = CertificateBuilder::new(
            Name::from_common_name("dup.example.com"),
            spki_of(&leaf_key),
            SignatureAlgorithm::Ed25519,
        )
        .serial(vec![5])
        .validity(t(2025), t(2035))
        .issuer(root.subject().clone())
        .extension(basic_constraints(false, None))
        .extension(basic_constraints(false, None))
        .sign(&root_key, &mut rng)
        .unwrap();
        assert_eq!(
            Certificate::parse(&dup_ext.encode()).unwrap_err(),
            CryptoError::PkiError(crown::error::PkiError::MalformedExtension)
        );

        // Extensions on v1 certificate rejected by TbsCertificate::parse.
        let mut v1_builder = CertificateBuilder::new(
            Name::from_common_name("v1ext.example.com"),
            spki_of(&leaf_key),
            SignatureAlgorithm::Ed25519,
        )
        .serial(vec![6])
        .validity(t(2025), t(2035))
        .issuer(root.subject().clone())
        .extension(basic_constraints(false, None));
        v1_builder.version = 0;
        let v1_with_ext = v1_builder.sign(&root_key, &mut rng).unwrap();
        assert_eq!(
            Certificate::parse(&v1_with_ext.encode()).unwrap_err(),
            CryptoError::PkiError(crown::error::PkiError::MalformedCertificate)
        );
    }

    #[test]
    fn secret_hygiene_redaction_and_padding_guards() {
        // PemBlock Debug redacts payload bytes and into_zeroizing_data preserves data.
        let secret_bytes = b"SUPER-SECRET-KEY-MATERIAL".to_vec();
        let block = PemBlock {
            label: "PRIVATE KEY".into(),
            data: secret_bytes.clone(),
        };
        let dbg = format!("{block:?}");
        assert!(dbg.contains("PRIVATE KEY"));
        assert!(!dbg.contains("SUPER-SECRET"));
        assert!(!dbg.contains("83, 85, 80"));
        assert_eq!(&*block.into_zeroizing_data(), secret_bytes.as_slice());

        // pkcs7_pad with block_size == 0 must not panic; pkcs7_unpad constant-time rejects bad padding.
        assert_eq!(pkcs7_pad(b"abc", 0), b"abc");
        for mut bad_buf in [
            vec![1, 2, 3, 4, 5, 6, 7, 9], // pad > block_size
            vec![1, 2, 3, 4, 5, 6, 7, 0], // pad == 0
            vec![1, 2, 3, 4, 5, 6, 0, 2], // corrupted interior pad byte
        ] {
            assert_eq!(
                pkcs7_unpad(&mut bad_buf, 8),
                Err(CryptoError::PkiError(crown::error::PkiError::Other(
                    "pkcs: invalid padding"
                )))
            );
            assert!(bad_buf.iter().all(|&b| b == 0));
        }

        // Bag::Secret redacts Debug and uses constant-time equality.
        let bag1 = Bag::Secret {
            oid: ObjectIdentifier::new(&[1, 2, 3, 4]).unwrap(),
            value: b"secret-token-value".to_vec(),
        };
        let bag2 = Bag::Secret {
            oid: ObjectIdentifier::new(&[1, 2, 3, 4]).unwrap(),
            value: b"secret-token-value".to_vec(),
        };
        let bag3 = Bag::Secret {
            oid: ObjectIdentifier::new(&[1, 2, 3, 4]).unwrap(),
            value: b"other-token-values".to_vec(),
        };
        assert_eq!(bag1, bag2);
        assert_ne!(bag1, bag3);
        let bag_dbg = format!("{bag1:?}");
        assert!(!bag_dbg.contains("secret-token"));
        assert!(!bag_dbg.contains("115, 101, 99"));

        // EnvelopedDataBuilder and AuthenticatedDataBuilder redact Debug secrets.
        let env_builder = EnvelopedDataBuilder::new(b"top-secret-body".to_vec())
            .add_password_recipient(b"my-passphrase", Cipher::Aes256Cbc, 1000)
            .add_kek_recipient(&[0xAB; 32], b"kid", Cipher::Aes256Cbc);
        let env_dbg = format!("{env_builder:?}");
        assert!(!env_dbg.contains("top-secret"));
        assert!(!env_dbg.contains("my-passphrase"));
        assert!(!env_dbg.contains("171, 171"));

        let auth_builder = AuthenticatedDataBuilder::new(b"top-secret-auth".to_vec())
            .add_password_recipient(b"auth-passphrase", 1000)
            .add_kek_recipient(&[0xCD; 32], b"kid");
        let auth_dbg = format!("{auth_builder:?}");
        assert!(!auth_dbg.contains("top-secret"));
        assert!(!auth_dbg.contains("auth-passphrase"));
        assert!(!auth_dbg.contains("205, 205"));
    }

    #[test]
    fn forged_leaf_copying_trust_anchor_subject_and_spki_is_rejected() {
        let mut rng = TestRng(0xF06E_0001);
        let root_key = ed_key(0xA1);
        let attacker_key = ed_key(0xA2);

        let root = CertificateBuilder::new(
            Name::from_common_name("Trusted Root CA"),
            spki_of(&root_key),
            SignatureAlgorithm::Ed25519,
        )
        .serial(vec![1])
        .validity(t(2025), t(2035))
        .issuer(Name::from_common_name("Trusted Root CA"))
        .extension(basic_constraints(true, None))
        .extension(ca_ku(true))
        .sign(&root_key, &mut rng)
        .unwrap();

        // Forged leaf copies the trust anchor's exact Subject and SPKI, but is
        // signed with an unrelated attacker key and carries a forged SAN.
        let forged_leaf = CertificateBuilder::new(
            root.subject().clone(),
            root.tbs().subject_public_key_info.clone(),
            SignatureAlgorithm::Ed25519,
        )
        .serial(vec![99])
        .validity(t(2025), t(2035))
        .issuer(root.subject().clone())
        .extension(basic_constraints(false, None))
        .extension(subject_alt_name(&["victim.example.com".to_string()], &[]))
        .sign(&attacker_key, &mut rng)
        .unwrap();

        let mut store = Store::new();
        store.add_trusted_certificate(root);
        let opts = VerifyOptions {
            time: Some(now_2026()),
            ..Default::default()
        };
        assert_eq!(
            verify_certificate(&store, &forged_leaf, &opts).unwrap_err(),
            VerifyError::CertificateSignatureFailure
        );
    }

    #[test]
    fn excluded_dns_trailing_dot_cannot_bypass() {
        let mut rng = TestRng(0xD07D_0001);
        let root_key = ed_key(0x81);
        let leaf_key = ed_key(0x82);
        let root = CertificateBuilder::new(
            Name::from_common_name("Excluded Dot Root"),
            spki_of(&root_key),
            SignatureAlgorithm::Ed25519,
        )
        .serial(vec![1])
        .validity(t(2025), t(2035))
        .issuer(Name::from_common_name("Excluded Dot Root"))
        .extension(basic_constraints(true, None))
        .extension(ca_ku(true))
        .extension(name_constraints(
            &[],
            &[GeneralSubtree {
                base: GeneralName::DnsName("evil.com".into()),
                minimum: 0,
                maximum: None,
            }],
        ))
        .sign(&root_key, &mut rng)
        .unwrap();
        let leaf = CertificateBuilder::new(
            Name::from_common_name("leaf"),
            spki_of(&leaf_key),
            SignatureAlgorithm::Ed25519,
        )
        .serial(vec![2])
        .validity(t(2025), t(2035))
        .issuer(root.subject().clone())
        .extension(basic_constraints(false, None))
        .extension(Extension::new(
            ObjectIdentifier::from_static(oid::OID_SUBJECT_ALT_NAME),
            false,
            encode_general_names(&[GeneralName::DnsName("evil.com.".into())]),
        ))
        .sign(&root_key, &mut rng)
        .unwrap();
        let mut store = Store::new();
        store.add_trusted_certificate(root);
        assert_eq!(
            verify_certificate(&store, &leaf, &VerifyOptions::at(now_2026())).unwrap_err(),
            VerifyError::ExcludedViolation
        );
    }
}
