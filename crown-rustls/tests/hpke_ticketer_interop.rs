use std::sync::Arc;
#[cfg(feature = "std")]
use std::sync::OnceLock;

#[cfg(feature = "std")]
mod common;

use crown::ecdsa::{CurveId, EcdsaPrivateKey};
use crown::ed25519::Ed25519PrivateKey;
use crown::error::{CryptoError, CryptoResult};
use crown::hpke::{self as raw_hpke, AeadId, HpkeSuite as RawHpkeSuite, KdfId, KemId};
use crown::pki::asn1::der;
use crown::pki::asn1::oid::{self, ObjectIdentifier};
use crown::pki::asn1::time::Asn1Time;
use crown::pki::ocsp::{
    CertId, CertStatus, CrlReason, OcspResponder, OcspResponse, OcspResponseStatus, ResponseBytes,
    SingleResponse,
};
use crown::rng::CryptoRng;
use crown::x509::extensions::{
    authority_key_identifier, encode_general_names, subject_key_identifier, BasicConstraints,
    ExtendedKeyUsage, Extension, GeneralName, KeyUsage,
};
use crown::x509::{
    AlgorithmIdentifier, Certificate, CertificateBuilder, Hash, Name, PrivateKey, PrivateKeyInfo,
    SignatureAlgorithm, Store, SubjectPublicKeyInfo,
};
#[cfg(feature = "std")]
use crown_rustls::{cipher_suite, kx_group, Ticketer};
use crown_rustls::{default_provider, hpke as crown_hpke, CrownServerCertVerifier};
use rustls::client::danger::ServerCertVerifier;
use rustls::crypto::hpke::{EncapsulatedSecret, HpkePrivateKey, HpkePublicKey};
use rustls::crypto::ring as rustls_ring;
use rustls::crypto::CryptoProvider;
use rustls::internal::msgs::enums::HpkeKem;
#[cfg(feature = "std")]
use rustls::server::NoServerSessionStorage;
use rustls::time_provider::TimeProvider;
use rustls::unbuffered::{ConnectionState, UnbufferedStatus};
use rustls::{
    version, CertificateError, ClientConfig, Error, ProtocolVersion, RootCertStore, ServerConfig,
};
#[cfg(feature = "std")]
use rustls::{
    CipherSuite, ClientConnection, ConnectionCommon, HandshakeKind, NamedGroup, ServerConnection,
    SideData,
};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};

struct TestRng(u64);

impl TestRng {
    const fn seeded(seed: u64) -> Self {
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

/// Fixed timestamp inside `[2025-01-01, 2035-01-01]`: `2026-06-15T00:00:00Z`.
const VALID_NOW_UNIX: u64 = 1_781_481_600;

#[derive(Debug)]
struct FixedTimeProvider(u64);

impl TimeProvider for FixedTimeProvider {
    fn current_time(&self) -> Option<UnixTime> {
        Some(UnixTime::since_unix_epoch(core::time::Duration::from_secs(
            self.0,
        )))
    }
}

fn fixed_time(secs: u64) -> Arc<dyn TimeProvider> {
    Arc::new(FixedTimeProvider(secs))
}

fn time_before() -> Asn1Time {
    Asn1Time::new(2025, 1, 1, 0, 0, 0, true).unwrap()
}

fn time_after() -> Asn1Time {
    Asn1Time::new(2035, 1, 1, 0, 0, 0, true).unwrap()
}

fn ext_basic_constraints(ca: bool, path_len: Option<u32>) -> Extension {
    Extension::new(
        ObjectIdentifier::new(oid::OID_BASIC_CONSTRAINTS).unwrap(),
        true,
        BasicConstraints { ca, path_len }.encode(),
    )
}

fn ext_key_usage(ku: KeyUsage) -> Extension {
    Extension::new(
        ObjectIdentifier::new(oid::OID_KEY_USAGE).unwrap(),
        true,
        ku.encode(),
    )
}

fn ext_eku(oids: &[&[u64]]) -> Extension {
    Extension::new(
        ObjectIdentifier::new(oid::OID_EXTENDED_KEY_USAGE).unwrap(),
        false,
        ExtendedKeyUsage {
            purposes: oids
                .iter()
                .map(|arcs| ObjectIdentifier::new(arcs).unwrap())
                .collect(),
        }
        .encode(),
    )
}

fn ext_san(names: &[GeneralName]) -> Extension {
    Extension::new(
        ObjectIdentifier::new(oid::OID_SUBJECT_ALT_NAME).unwrap(),
        false,
        encode_general_names(names),
    )
}

#[derive(Clone)]
struct GeneratedKey {
    private: PrivateKey,
    pkcs8_der: Vec<u8>,
    sig_alg: SignatureAlgorithm,
}

impl GeneratedKey {
    fn pkcs8(&self) -> PrivateKeyDer<'static> {
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.pkcs8_der.clone()))
    }

    fn spki(&self) -> SubjectPublicKeyInfo {
        SubjectPublicKeyInfo::from_public_key(&self.private.public_key().unwrap()).unwrap()
    }
}

fn gen_ed25519(rng: &mut TestRng) -> GeneratedKey {
    let sk = Ed25519PrivateKey::generate(rng).unwrap();
    let seed = sk.to_bytes();
    let pkcs8 = PrivateKeyInfo {
        algorithm: AlgorithmIdentifier::new(ObjectIdentifier::new(oid::OID_ED25519).unwrap(), None),
        private_key: der::octet_string(&*seed),
        attributes: None,
        public_key: None,
    }
    .encode();
    GeneratedKey {
        private: PrivateKey::Ed25519(sk),
        pkcs8_der: pkcs8,
        sig_alg: SignatureAlgorithm::Ed25519,
    }
}

fn gen_ecdsa(curve: CurveId, rng: &mut TestRng) -> GeneratedKey {
    let sk = EcdsaPrivateKey::generate(curve, rng).unwrap();
    let (curve_oid, sig_alg) = match curve {
        CurveId::P256 => (oid::OID_SECP256R1, SignatureAlgorithm::Ecdsa(Hash::Sha256)),
        CurveId::P384 => (oid::OID_SECP384R1, SignatureAlgorithm::Ecdsa(Hash::Sha384)),
        CurveId::P521 => (oid::OID_SECP521R1, SignatureAlgorithm::Ecdsa(Hash::Sha512)),
        other => unreachable!("unsupported test curve: {other:?}"),
    };
    let pub_bytes = sk.public_key().to_sec1_bytes();
    let scalar_bytes = sk.to_bytes();
    let mut sec1_content = der::integer(&[1]);
    sec1_content.extend_from_slice(&der::octet_string(&scalar_bytes));
    sec1_content.extend_from_slice(&der::explicit(
        0,
        &der::oid(&ObjectIdentifier::new(curve_oid).unwrap()),
    ));
    sec1_content.extend_from_slice(&der::explicit(1, &der::bit_string(0, &pub_bytes)));
    let sec1 = der::sequence(&sec1_content);
    let pkcs8 = PrivateKeyInfo {
        algorithm: AlgorithmIdentifier::new(
            ObjectIdentifier::new(oid::OID_EC_PUBLIC_KEY).unwrap(),
            Some(der::oid(&ObjectIdentifier::new(curve_oid).unwrap())),
        ),
        private_key: sec1,
        attributes: None,
        public_key: None,
    }
    .encode();
    GeneratedKey {
        private: PrivateKey::Ec(sk),
        pkcs8_der: pkcs8,
        sig_alg,
    }
}

#[cfg(feature = "std")]
fn shared_rsa2048() -> &'static GeneratedKey {
    static RSA2048: OnceLock<GeneratedKey> = OnceLock::new();
    RSA2048.get_or_init(|| {
        let (rsa, pkcs1) = common::rsa2048_test_key();
        let pkcs8 = PrivateKeyInfo {
            algorithm: AlgorithmIdentifier::with_null(
                ObjectIdentifier::new(oid::OID_RSA_ENCRYPTION).unwrap(),
            ),
            private_key: pkcs1,
            attributes: None,
            public_key: None,
        }
        .encode();
        GeneratedKey {
            private: PrivateKey::Rsa(rsa),
            pkcs8_der: pkcs8,
            sig_alg: SignatureAlgorithm::RsaPkcs1v15(Hash::Sha256),
        }
    })
}

struct TestChain {
    ca: Certificate,
    intermediate: Certificate,
    inter_key: GeneratedKey,
    leaf: Certificate,
    leaf_key: GeneratedKey,
}

impl TestChain {
    fn build(leaf_key: GeneratedKey, dns_name: &str, rng: &mut TestRng) -> Self {
        let ca_key = gen_ed25519(rng);
        let inter_key = gen_ecdsa(CurveId::P256, rng);

        let ca_spki = ca_key.spki();
        let ca_ski = ca_spki.key_identifier().unwrap();
        let ca_name = Name::from_common_name("Crown Interop Root CA");
        let ca = CertificateBuilder::new(ca_name.clone(), ca_spki, ca_key.sig_alg)
            .serial(vec![0x01])
            .validity(time_before(), time_after())
            .issuer(ca_name.clone())
            .extension(ext_basic_constraints(true, Some(1)))
            .extension(ext_key_usage(KeyUsage {
                key_cert_sign: true,
                crl_sign: true,
                ..Default::default()
            }))
            .extension(subject_key_identifier(&ca_ski))
            .sign(&ca_key.private, rng)
            .unwrap();

        let inter_spki = inter_key.spki();
        let inter_ski = inter_spki.key_identifier().unwrap();
        let inter_name = Name::from_common_name("Crown Interop Intermediate CA");
        let intermediate = CertificateBuilder::new(inter_name.clone(), inter_spki, ca_key.sig_alg)
            .serial(vec![0x02])
            .validity(time_before(), time_after())
            .issuer(ca_name)
            .extension(ext_basic_constraints(true, Some(0)))
            .extension(ext_key_usage(KeyUsage {
                key_cert_sign: true,
                crl_sign: true,
                ..Default::default()
            }))
            .extension(subject_key_identifier(&inter_ski))
            .extension(authority_key_identifier(&ca_ski))
            .sign(&ca_key.private, rng)
            .unwrap();

        let leaf_name = Name::from_common_name(dns_name);
        let leaf = CertificateBuilder::new(leaf_name, leaf_key.spki(), inter_key.sig_alg)
            .serial(vec![0x10])
            .validity(time_before(), time_after())
            .issuer(inter_name)
            .extension(ext_basic_constraints(false, None))
            .extension(ext_key_usage(KeyUsage {
                digital_signature: true,
                key_encipherment: true,
                ..Default::default()
            }))
            .extension(authority_key_identifier(&inter_ski))
            .extension(ext_eku(&[oid::OID_KP_SERVER_AUTH]))
            .extension(ext_san(&[GeneralName::DnsName(dns_name.into())]))
            .sign(&inter_key.private, rng)
            .unwrap();

        Self {
            ca,
            intermediate,
            inter_key,
            leaf,
            leaf_key,
        }
    }

    fn store(&self) -> Store {
        let mut store = Store::new();
        store.add_trusted_certificate(self.ca.clone());
        store
    }

    fn root_cert_store(&self) -> RootCertStore {
        let mut roots = RootCertStore::empty();
        roots.add(CertificateDer::from(self.ca.encode())).unwrap();
        roots
    }

    fn server_cert_chain(&self) -> Vec<CertificateDer<'static>> {
        vec![
            CertificateDer::from(self.leaf.encode()),
            CertificateDer::from(self.intermediate.encode()),
        ]
    }
}

#[derive(Debug)]
struct UnbufferedExchange {
    client_got: Vec<u8>,
    server_got: Vec<u8>,
    protocol_version: Option<ProtocolVersion>,
}

fn drive_unbuffered_handshake(
    client_config: Arc<ClientConfig>,
    server_config: Arc<ServerConfig>,
    dns_name: &str,
) -> Result<UnbufferedExchange, Error> {
    let mut client = rustls::client::UnbufferedClientConnection::new(
        client_config,
        ServerName::try_from(dns_name.to_owned()).unwrap(),
    )?;
    let mut server = rustls::server::UnbufferedServerConnection::new(server_config)?;

    let mut c2s = Vec::new();
    let mut s2c = Vec::new();
    let mut client_sent = false;
    let mut server_sent = false;
    let mut client_got = Vec::new();
    let mut server_got = Vec::new();
    let mut tmp = vec![0u8; 32 * 1024];

    for _ in 0..64 {
        if !client_got.is_empty() && !server_got.is_empty() {
            break;
        }

        let UnbufferedStatus { discard, state } = client.process_tls_records(&mut s2c);
        match state? {
            ConnectionState::EncodeTlsData(mut enc) => {
                let n = enc.encode(&mut tmp).unwrap();
                c2s.extend_from_slice(&tmp[..n]);
            }
            ConnectionState::TransmitTlsData(xmit) => xmit.done(),
            ConnectionState::BlockedHandshake => {}
            ConnectionState::ReadTraffic(mut rd) => {
                while let Some(rec) = rd.next_record() {
                    client_got.extend_from_slice(rec?.payload);
                }
            }
            ConnectionState::WriteTraffic(mut wr) => {
                if !client_sent {
                    let n = wr.encrypt(b"client-hello-data", &mut tmp).unwrap();
                    c2s.extend_from_slice(&tmp[..n]);
                    client_sent = true;
                }
            }
            ConnectionState::Closed | ConnectionState::PeerClosed => break,
            _ => {}
        }
        s2c.drain(..discard);

        let UnbufferedStatus { discard, state } = server.process_tls_records(&mut c2s);
        match state? {
            ConnectionState::EncodeTlsData(mut enc) => {
                let n = enc.encode(&mut tmp).unwrap();
                s2c.extend_from_slice(&tmp[..n]);
            }
            ConnectionState::TransmitTlsData(xmit) => xmit.done(),
            ConnectionState::BlockedHandshake => {}
            ConnectionState::ReadTraffic(mut rd) => {
                while let Some(rec) = rd.next_record() {
                    server_got.extend_from_slice(rec?.payload);
                }
            }
            ConnectionState::WriteTraffic(mut wr) => {
                if !server_sent && !server_got.is_empty() {
                    let n = wr.encrypt(b"server-reply-data", &mut tmp).unwrap();
                    s2c.extend_from_slice(&tmp[..n]);
                    server_sent = true;
                }
            }
            ConnectionState::Closed | ConnectionState::PeerClosed => break,
            _ => {}
        }
        c2s.drain(..discard);
    }

    Ok(UnbufferedExchange {
        client_got,
        server_got,
        protocol_version: client.protocol_version(),
    })
}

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
fn hpke_all_supported_suites_seal_open_and_stateful() {
    assert_eq!(crown_hpke::ALL_SUPPORTED_SUITES.len(), 12);
    let mut seen_suites = Vec::with_capacity(crown_hpke::ALL_SUPPORTED_SUITES.len());

    for suite in crown_hpke::ALL_SUPPORTED_SUITES {
        let meta = suite.suite();
        assert!(
            !seen_suites.contains(&meta),
            "duplicate suite in ALL_SUPPORTED_SUITES: {meta:?}"
        );
        seen_suites.push(meta);

        let raw_suite = RawHpkeSuite::new(
            KemId::from_u16(u16::from(meta.kem)).expect("supported kem id"),
            KdfId::from_u16(u16::from(meta.sym.kdf_id)).expect("supported kdf id"),
            AeadId::from_u16(u16::from(meta.sym.aead_id)).expect("supported aead id"),
        );

        let (pk, sk) = suite.generate_key_pair().unwrap();
        let info = b"tls-ech-info";
        let aad = b"ech-aad";
        let pt = b"inner client hello payload";

        // Single-shot seal & open + cross-check with crown::hpke using suite wire IDs
        let (enc, ct) = suite.seal(info, aad, pt, &pk).unwrap();
        assert_eq!(suite.open(&enc, info, aad, &ct, &sk).unwrap(), pt);
        assert_eq!(
            raw_hpke::open(raw_suite, &enc.0, sk.secret_bytes(), info, aad, &ct).unwrap(),
            pt
        );

        // Wrong info, wrong AAD, tampered ciphertext, wrong private key all fail with AuthenticationFailed
        assert_hpke_error(
            suite.open(&enc, b"wrong-info", aad, &ct, &sk).unwrap_err(),
            |e| *e == CryptoError::AuthenticationFailed,
        );
        assert_hpke_error(
            suite.open(&enc, info, b"wrong-aad", &ct, &sk).unwrap_err(),
            |e| *e == CryptoError::AuthenticationFailed,
        );

        let mut bad_ct = ct.clone();
        bad_ct[0] ^= 0x01;
        assert_hpke_error(
            suite.open(&enc, info, aad, &bad_ct, &sk).unwrap_err(),
            |e| *e == CryptoError::AuthenticationFailed,
        );

        let (_pk2, sk2) = suite.generate_key_pair().unwrap();
        assert_hpke_error(suite.open(&enc, info, aad, &ct, &sk2).unwrap_err(), |e| {
            *e == CryptoError::AuthenticationFailed
        });

        // Stateful multi-message sealer & opener (seq 0, 1, 2): verify nonce progression,
        // out-of-order rejection, replay rejection, and seq preservation on failure.
        let (enc2, mut sealer) = suite.setup_sealer(info, &pk).unwrap();
        let mut opener = suite.setup_opener(&enc2, info, &sk).unwrap();

        let ct0 = sealer.seal(b"aad-0", b"frame-0").unwrap();
        let ct1 = sealer.seal(b"aad-1", b"frame-1").unwrap();
        let ct2 = sealer.seal(b"aad-2", b"frame-2").unwrap();

        // At seq 0: wrong AAD and out-of-order ct1 fail without advancing seq.
        assert_hpke_error(opener.open(b"bad-aad", &ct0).unwrap_err(), |e| {
            *e == CryptoError::AuthenticationFailed
        });
        assert_hpke_error(opener.open(b"aad-1", &ct1).unwrap_err(), |e| {
            *e == CryptoError::AuthenticationFailed
        });
        assert_eq!(opener.open(b"aad-0", &ct0).unwrap(), b"frame-0");

        // At seq 1: replaying ct0 fails (proving seq advanced) without advancing past seq 1.
        assert_hpke_error(opener.open(b"aad-0", &ct0).unwrap_err(), |e| {
            *e == CryptoError::AuthenticationFailed
        });
        assert_eq!(opener.open(b"aad-1", &ct1).unwrap(), b"frame-1");
        assert_eq!(opener.open(b"aad-2", &ct2).unwrap(), b"frame-2");

        // Invalid key material and EncapsulatedSecret fail with exact validation errors.
        let (expected_pk_err, expected_sk_kind, bad_enc, expected_bad_enc_err) =
            if suite.suite().kem == HpkeKem::DHKEM_X25519_HKDF_SHA256 {
                (
                    CryptoError::InvalidKey("hpke: invalid X25519 public key length"),
                    "32",
                    EncapsulatedSecret(vec![0u8; 32]),
                    CryptoError::InvalidKey("hpke: low-order X25519 public key"),
                )
            } else {
                let mut off_curve = enc2.0.clone();
                *off_curve.last_mut().unwrap() ^= 0x01;
                (
                    CryptoError::InvalidKey("hpke: invalid uncompressed EC public key encoding"),
                    "curve scalar size",
                    EncapsulatedSecret(off_curve),
                    CryptoError::InvalidKey("hpke: EC public key is not on curve"),
                )
            };
        assert_hpke_error(
            suite
                .setup_sealer(info, &HpkePublicKey(vec![0u8; 4]))
                .unwrap_err(),
            |e| *e == expected_pk_err,
        );
        assert_hpke_error(
            suite
                .setup_opener(&EncapsulatedSecret(vec![0u8; 4]), info, &sk)
                .unwrap_err(),
            |e| *e == expected_pk_err,
        );
        assert_hpke_error(suite.setup_opener(&bad_enc, info, &sk).unwrap_err(), |e| {
            *e == expected_bad_enc_err
        });
        assert_hpke_error(
            suite
                .setup_opener(&enc2, info, &HpkePrivateKey::from(vec![0u8; 4]))
                .unwrap_err(),
            |e| {
                *e == CryptoError::InvalidKeySize {
                    expected: expected_sk_kind,
                    actual: 4,
                }
            },
        );
    }
}

struct OcspResponderCertSpec {
    with_ocsp_eku: bool,
    not_before: Asn1Time,
    not_after: Asn1Time,
}

fn issue_ocsp_responder_cert(
    issuer: &Certificate,
    issuer_key: &GeneratedKey,
    responder_key: &GeneratedKey,
    spec: OcspResponderCertSpec,
    rng: &mut TestRng,
) -> Certificate {
    let issuer_ski = issuer_key.spki().key_identifier().unwrap();
    let mut builder = CertificateBuilder::new(
        Name::from_common_name("Crown Delegated OCSP Responder"),
        responder_key.spki(),
        issuer_key.sig_alg,
    )
    .serial(vec![0x55])
    .validity(spec.not_before, spec.not_after)
    .issuer(issuer.subject().clone())
    .extension(ext_basic_constraints(false, None))
    .extension(ext_key_usage(KeyUsage {
        digital_signature: true,
        ..Default::default()
    }))
    .extension(authority_key_identifier(&issuer_ski));
    if spec.with_ocsp_eku {
        builder = builder.extension(ext_eku(&[oid::OID_KP_OCSP_SIGNING]));
    }
    builder.sign(&issuer_key.private, rng).unwrap()
}

struct OcspBuildSpec<'a> {
    cert: &'a Certificate,
    issuer: &'a Certificate,
    hash: Hash,
    status: CertStatus,
    this_update: Asn1Time,
    next_update: Option<Asn1Time>,
    produced_at: Asn1Time,
    responder_cert: &'a Certificate,
    responder_key: &'a GeneratedKey,
    by_key: bool,
}

fn build_ocsp_response(spec: OcspBuildSpec<'_>, rng: &mut TestRng) -> Vec<u8> {
    let cert_id = CertId::for_certificate(spec.cert, spec.issuer, spec.hash).unwrap();
    let single = SingleResponse::new(cert_id, spec.status, spec.this_update);
    let responder = OcspResponder::for_certificate(
        spec.responder_cert,
        spec.responder_key.private.clone(),
        spec.responder_key.sig_alg,
        spec.by_key,
    )
    .unwrap();
    let basic = responder
        .respond(vec![single], spec.produced_at, spec.next_update, None, rng)
        .unwrap();
    OcspResponse::successful(&basic).encode()
}

#[test]
fn ocsp_stapling_direct_verifier_matrix() {
    let mut rng = TestRng::seeded(0x0c59_0001);
    let leaf_key = gen_ecdsa(CurveId::P256, &mut rng);
    let chain = TestChain::build(leaf_key, "ocsp.example.com", &mut rng);
    let verifier = CrownServerCertVerifier::new(chain.store());

    let leaf_der = CertificateDer::from(chain.leaf.encode());
    let inter_der = [CertificateDer::from(chain.intermediate.encode())];
    let server_name = ServerName::try_from("ocsp.example.com").unwrap();
    let now = UnixTime::since_unix_epoch(core::time::Duration::from_secs(VALID_NOW_UNIX));

    let produced = Asn1Time::from_unix(VALID_NOW_UNIX as i64 - 600, false);
    let this_ok = Asn1Time::from_unix(VALID_NOW_UNIX as i64 - 3600, false);
    let next_ok = Asn1Time::from_unix(VALID_NOW_UNIX as i64 + 3600, false);

    // Empty OCSP response behaves identically to before.
    verifier
        .verify_server_cert(&leaf_der, &inter_der, &server_name, &[], now)
        .unwrap();

    // Good direct issuer-signed OCSP responses (ByName+SHA-256 and ByKey+SHA-1).
    let good_direct_sha256 = build_ocsp_response(
        OcspBuildSpec {
            cert: &chain.leaf,
            issuer: &chain.intermediate,
            hash: Hash::Sha256,
            status: CertStatus::Good,
            this_update: this_ok,
            next_update: Some(next_ok),
            produced_at: produced,
            responder_cert: &chain.intermediate,
            responder_key: &chain.inter_key,
            by_key: false,
        },
        &mut rng,
    );
    verifier
        .verify_server_cert(
            &leaf_der,
            &inter_der,
            &server_name,
            &good_direct_sha256,
            now,
        )
        .unwrap();

    let good_direct_sha1_bykey = build_ocsp_response(
        OcspBuildSpec {
            cert: &chain.leaf,
            issuer: &chain.intermediate,
            hash: Hash::Sha1,
            status: CertStatus::Good,
            this_update: this_ok,
            next_update: None,
            produced_at: produced,
            responder_cert: &chain.intermediate,
            responder_key: &chain.inter_key,
            by_key: true,
        },
        &mut rng,
    );
    verifier
        .verify_server_cert(
            &leaf_der,
            &inter_der,
            &server_name,
            &good_direct_sha1_bykey,
            now,
        )
        .unwrap();

    // Good delegated responder with id-kp-OCSPSigning.
    let del_key = gen_ed25519(&mut rng);
    let del_cert = issue_ocsp_responder_cert(
        &chain.intermediate,
        &chain.inter_key,
        &del_key,
        OcspResponderCertSpec {
            with_ocsp_eku: true,
            not_before: time_before(),
            not_after: time_after(),
        },
        &mut rng,
    );
    let good_delegated = build_ocsp_response(
        OcspBuildSpec {
            cert: &chain.leaf,
            issuer: &chain.intermediate,
            hash: Hash::Sha256,
            status: CertStatus::Good,
            this_update: this_ok,
            next_update: Some(next_ok),
            produced_at: produced,
            responder_cert: &del_cert,
            responder_key: &del_key,
            by_key: false,
        },
        &mut rng,
    );
    verifier
        .verify_server_cert(&leaf_der, &inter_der, &server_name, &good_delegated, now)
        .unwrap();

    // Delegated responder WITHOUT id-kp-OCSPSigning EKU is rejected.
    let bad_eku_key = gen_ed25519(&mut rng);
    let bad_eku_cert = issue_ocsp_responder_cert(
        &chain.intermediate,
        &chain.inter_key,
        &bad_eku_key,
        OcspResponderCertSpec {
            with_ocsp_eku: false,
            not_before: time_before(),
            not_after: time_after(),
        },
        &mut rng,
    );
    let bad_eku_ocsp = build_ocsp_response(
        OcspBuildSpec {
            cert: &chain.leaf,
            issuer: &chain.intermediate,
            hash: Hash::Sha256,
            status: CertStatus::Good,
            this_update: this_ok,
            next_update: Some(next_ok),
            produced_at: produced,
            responder_cert: &bad_eku_cert,
            responder_key: &bad_eku_key,
            by_key: false,
        },
        &mut rng,
    );
    assert_eq!(
        verifier
            .verify_server_cert(&leaf_der, &inter_der, &server_name, &bad_eku_ocsp, now)
            .unwrap_err(),
        Error::InvalidCertificate(CertificateError::InvalidPurpose)
    );

    // Expired delegated responder cert -> Expired.
    let exp_del_key = gen_ed25519(&mut rng);
    let exp_del_cert = issue_ocsp_responder_cert(
        &chain.intermediate,
        &chain.inter_key,
        &exp_del_key,
        OcspResponderCertSpec {
            with_ocsp_eku: true,
            not_before: time_before(),
            not_after: Asn1Time::from_unix(VALID_NOW_UNIX as i64 - 10, false),
        },
        &mut rng,
    );
    let exp_del_ocsp = build_ocsp_response(
        OcspBuildSpec {
            cert: &chain.leaf,
            issuer: &chain.intermediate,
            hash: Hash::Sha256,
            status: CertStatus::Good,
            this_update: this_ok,
            next_update: Some(next_ok),
            produced_at: produced,
            responder_cert: &exp_del_cert,
            responder_key: &exp_del_key,
            by_key: false,
        },
        &mut rng,
    );
    assert_eq!(
        verifier
            .verify_server_cert(&leaf_der, &inter_der, &server_name, &exp_del_ocsp, now)
            .unwrap_err(),
        Error::InvalidCertificate(CertificateError::Expired)
    );

    // Not-yet-valid delegated responder cert -> NotValidYet.
    let future_del_key = gen_ed25519(&mut rng);
    let future_del_cert = issue_ocsp_responder_cert(
        &chain.intermediate,
        &chain.inter_key,
        &future_del_key,
        OcspResponderCertSpec {
            with_ocsp_eku: true,
            not_before: Asn1Time::from_unix(VALID_NOW_UNIX as i64 + 60, false),
            not_after: time_after(),
        },
        &mut rng,
    );
    let future_del_ocsp = build_ocsp_response(
        OcspBuildSpec {
            cert: &chain.leaf,
            issuer: &chain.intermediate,
            hash: Hash::Sha256,
            status: CertStatus::Good,
            this_update: this_ok,
            next_update: Some(next_ok),
            produced_at: produced,
            responder_cert: &future_del_cert,
            responder_key: &future_del_key,
            by_key: false,
        },
        &mut rng,
    );
    assert_eq!(
        verifier
            .verify_server_cert(&leaf_der, &inter_der, &server_name, &future_del_ocsp, now)
            .unwrap_err(),
        Error::InvalidCertificate(CertificateError::NotValidYet)
    );

    // Delegated responder signed by an unrelated CA -> BadSignature.
    let rogue_chain = TestChain::build(gen_ed25519(&mut rng), "rogue.example.com", &mut rng);
    let rogue_del_key = gen_ed25519(&mut rng);
    let rogue_del_cert = issue_ocsp_responder_cert(
        &rogue_chain.intermediate,
        &rogue_chain.inter_key,
        &rogue_del_key,
        OcspResponderCertSpec {
            with_ocsp_eku: true,
            not_before: time_before(),
            not_after: time_after(),
        },
        &mut rng,
    );
    let rogue_del_ocsp = build_ocsp_response(
        OcspBuildSpec {
            cert: &chain.leaf,
            issuer: &chain.intermediate,
            hash: Hash::Sha256,
            status: CertStatus::Good,
            this_update: this_ok,
            next_update: Some(next_ok),
            produced_at: produced,
            responder_cert: &rogue_del_cert,
            responder_key: &rogue_del_key,
            by_key: false,
        },
        &mut rng,
    );
    assert_eq!(
        verifier
            .verify_server_cert(&leaf_der, &inter_der, &server_name, &rogue_del_ocsp, now)
            .unwrap_err(),
        Error::InvalidCertificate(CertificateError::BadSignature)
    );

    // Revoked response -> CertificateError::Revoked.
    let revoked_ocsp = build_ocsp_response(
        OcspBuildSpec {
            cert: &chain.leaf,
            issuer: &chain.intermediate,
            hash: Hash::Sha256,
            status: CertStatus::Revoked {
                revocation_time: this_ok,
                revocation_reason: Some(CrlReason::KeyCompromise),
            },
            this_update: this_ok,
            next_update: Some(next_ok),
            produced_at: produced,
            responder_cert: &chain.intermediate,
            responder_key: &chain.inter_key,
            by_key: false,
        },
        &mut rng,
    );
    assert_eq!(
        verifier
            .verify_server_cert(&leaf_der, &inter_der, &server_name, &revoked_ocsp, now)
            .unwrap_err(),
        Error::InvalidCertificate(CertificateError::Revoked)
    );

    // Expired (nextUpdate < now) -> CertificateError::Expired.
    let expired_next = Asn1Time::from_unix(VALID_NOW_UNIX as i64 - 1, false);
    let expired_ocsp = build_ocsp_response(
        OcspBuildSpec {
            cert: &chain.leaf,
            issuer: &chain.intermediate,
            hash: Hash::Sha256,
            status: CertStatus::Good,
            this_update: this_ok,
            next_update: Some(expired_next),
            produced_at: produced,
            responder_cert: &chain.intermediate,
            responder_key: &chain.inter_key,
            by_key: false,
        },
        &mut rng,
    );
    assert_eq!(
        verifier
            .verify_server_cert(&leaf_der, &inter_der, &server_name, &expired_ocsp, now)
            .unwrap_err(),
        Error::InvalidCertificate(CertificateError::Expired)
    );

    // Not yet valid (thisUpdate > now) -> CertificateError::NotValidYet.
    let future_this = Asn1Time::from_unix(VALID_NOW_UNIX as i64 + 60, false);
    let future_next = Asn1Time::from_unix(VALID_NOW_UNIX as i64 + 7200, false);
    let future_ocsp = build_ocsp_response(
        OcspBuildSpec {
            cert: &chain.leaf,
            issuer: &chain.intermediate,
            hash: Hash::Sha256,
            status: CertStatus::Good,
            this_update: future_this,
            next_update: Some(future_next),
            produced_at: produced,
            responder_cert: &chain.intermediate,
            responder_key: &chain.inter_key,
            by_key: false,
        },
        &mut rng,
    );
    assert_eq!(
        verifier
            .verify_server_cert(&leaf_der, &inter_der, &server_name, &future_ocsp, now)
            .unwrap_err(),
        Error::InvalidCertificate(CertificateError::NotValidYet)
    );

    // Forged signature (signed with wrong key while claiming issuer responder_id) -> BadSignature.
    let wrong_key = gen_ecdsa(CurveId::P256, &mut rng);
    let forged_ocsp = build_ocsp_response(
        OcspBuildSpec {
            cert: &chain.leaf,
            issuer: &chain.intermediate,
            hash: Hash::Sha256,
            status: CertStatus::Good,
            this_update: this_ok,
            next_update: Some(next_ok),
            produced_at: produced,
            responder_cert: &chain.intermediate,
            responder_key: &wrong_key,
            by_key: false,
        },
        &mut rng,
    );
    assert_eq!(
        verifier
            .verify_server_cert(&leaf_der, &inter_der, &server_name, &forged_ocsp, now)
            .unwrap_err(),
        Error::InvalidCertificate(CertificateError::BadSignature)
    );

    // Wrong serial / mismatched CertId -> CertificateError::Other(_).
    let mut wrong_cert_id =
        CertId::for_certificate(&chain.leaf, &chain.intermediate, Hash::Sha256).unwrap();
    wrong_cert_id.serial_number = vec![0x99];
    let responder = OcspResponder::for_certificate(
        &chain.intermediate,
        chain.inter_key.private.clone(),
        chain.inter_key.sig_alg,
        false,
    )
    .unwrap();
    let mismatch_basic = responder
        .respond(
            vec![SingleResponse::new(
                wrong_cert_id,
                CertStatus::Good,
                this_ok,
            )],
            produced,
            Some(next_ok),
            None,
            &mut rng,
        )
        .unwrap();
    let mismatch_ocsp = OcspResponse::successful(&mismatch_basic).encode();
    match verifier
        .verify_server_cert(&leaf_der, &inter_der, &server_name, &mismatch_ocsp, now)
        .unwrap_err()
    {
        Error::InvalidCertificate(CertificateError::Other(other)) => {
            #[cfg(feature = "std")]
            assert_eq!(
                other.0.to_string(),
                "ocsp response does not match server certificate"
            );
            #[cfg(not(feature = "std"))]
            let _ = other;
        }
        other => panic!("expected CertificateError::Other, got {other:?}"),
    }

    // Multi-entry SingleResponse smuggling: [Good(leaf), Revoked(leaf)] MUST reject as Revoked.
    let leaf_cid = CertId::for_certificate(&chain.leaf, &chain.intermediate, Hash::Sha256).unwrap();
    let multi_smuggled = OcspResponse::successful(
        &responder
            .respond(
                vec![
                    SingleResponse::new(leaf_cid.clone(), CertStatus::Good, this_ok),
                    SingleResponse::new(
                        leaf_cid.clone(),
                        CertStatus::Revoked {
                            revocation_time: this_ok,
                            revocation_reason: None,
                        },
                        this_ok,
                    ),
                ],
                produced,
                Some(next_ok),
                None,
                &mut rng,
            )
            .unwrap(),
    )
    .encode();
    assert_eq!(
        verifier
            .verify_server_cert(&leaf_der, &inter_der, &server_name, &multi_smuggled, now)
            .unwrap_err(),
        Error::InvalidCertificate(CertificateError::Revoked)
    );

    // Delegated responder carrying non-OCSP EKU (id-kp-serverAuth) -> InvalidPurpose.
    let wrong_eku_key = gen_ed25519(&mut rng);
    let issuer_ski = chain.inter_key.spki().key_identifier().unwrap();
    let wrong_eku_cert = CertificateBuilder::new(
        Name::from_common_name("Wrong EKU OCSP Responder"),
        wrong_eku_key.spki(),
        chain.inter_key.sig_alg,
    )
    .serial(vec![0x56])
    .validity(time_before(), time_after())
    .issuer(chain.intermediate.subject().clone())
    .extension(ext_basic_constraints(false, None))
    .extension(ext_key_usage(KeyUsage {
        digital_signature: true,
        ..Default::default()
    }))
    .extension(authority_key_identifier(&issuer_ski))
    .extension(ext_eku(&[oid::OID_KP_SERVER_AUTH]))
    .sign(&chain.inter_key.private, &mut rng)
    .unwrap();
    let wrong_eku_ocsp = build_ocsp_response(
        OcspBuildSpec {
            cert: &chain.leaf,
            issuer: &chain.intermediate,
            hash: Hash::Sha256,
            status: CertStatus::Good,
            this_update: this_ok,
            next_update: Some(next_ok),
            produced_at: produced,
            responder_cert: &wrong_eku_cert,
            responder_key: &wrong_eku_key,
            by_key: false,
        },
        &mut rng,
    );
    assert_eq!(
        verifier
            .verify_server_cert(&leaf_der, &inter_der, &server_name, &wrong_eku_ocsp, now)
            .unwrap_err(),
        Error::InvalidCertificate(CertificateError::InvalidPurpose)
    );

    // Delegated responder valid at `now` but NOT valid at `produced_at` (exercises map_ocsp_verify_error).
    let narrow_key = gen_ed25519(&mut rng);
    let narrow_cert = issue_ocsp_responder_cert(
        &chain.intermediate,
        &chain.inter_key,
        &narrow_key,
        OcspResponderCertSpec {
            with_ocsp_eku: true,
            not_before: Asn1Time::from_unix(VALID_NOW_UNIX as i64 - 100, false),
            not_after: Asn1Time::from_unix(VALID_NOW_UNIX as i64 + 100, false),
        },
        &mut rng,
    );
    let produced_too_early = build_ocsp_response(
        OcspBuildSpec {
            cert: &chain.leaf,
            issuer: &chain.intermediate,
            hash: Hash::Sha256,
            status: CertStatus::Good,
            this_update: this_ok,
            next_update: Some(next_ok),
            produced_at: Asn1Time::from_unix(VALID_NOW_UNIX as i64 - 600, false),
            responder_cert: &narrow_cert,
            responder_key: &narrow_key,
            by_key: false,
        },
        &mut rng,
    );
    assert_eq!(
        verifier
            .verify_server_cert(
                &leaf_der,
                &inter_der,
                &server_name,
                &produced_too_early,
                now
            )
            .unwrap_err(),
        Error::InvalidCertificate(CertificateError::NotValidYet)
    );
    let produced_too_late = build_ocsp_response(
        OcspBuildSpec {
            cert: &chain.leaf,
            issuer: &chain.intermediate,
            hash: Hash::Sha256,
            status: CertStatus::Good,
            this_update: this_ok,
            next_update: Some(next_ok),
            produced_at: Asn1Time::from_unix(VALID_NOW_UNIX as i64 + 600, false),
            responder_cert: &narrow_cert,
            responder_key: &narrow_key,
            by_key: false,
        },
        &mut rng,
    );
    assert_eq!(
        verifier
            .verify_server_cert(&leaf_der, &inter_der, &server_name, &produced_too_late, now)
            .unwrap_err(),
        Error::InvalidCertificate(CertificateError::Expired)
    );

    // Successful with missing responseBytes, corrupted BasicOCSPResponse, and missing embedded responder.
    let missing_bytes = OcspResponse {
        status: OcspResponseStatus::Successful,
        response_bytes: None,
    }
    .encode();
    assert_eq!(
        verifier
            .verify_server_cert(&leaf_der, &inter_der, &server_name, &missing_bytes, now)
            .unwrap_err(),
        Error::InvalidCertificate(CertificateError::BadEncoding)
    );
    let corrupt_basic = OcspResponse {
        status: OcspResponseStatus::Successful,
        response_bytes: Some(ResponseBytes {
            response_type: ObjectIdentifier::new(crown::pki::ocsp::OID_ID_PKIX_OCSP_BASIC).unwrap(),
            response: vec![0x30, 0x82, 0x00],
        }),
    }
    .encode();
    assert_eq!(
        verifier
            .verify_server_cert(&leaf_der, &inter_der, &server_name, &corrupt_basic, now)
            .unwrap_err(),
        Error::InvalidCertificate(CertificateError::BadEncoding)
    );
    let unembedded_responder = OcspResponder::new(
        crown::pki::ocsp::ResponderId::for_certificate(&del_cert, false).unwrap(),
        vec![],
        del_key.private.clone(),
        del_key.sig_alg,
    );
    let unembedded_ocsp = OcspResponse::successful(
        &unembedded_responder
            .respond(
                vec![SingleResponse::new(leaf_cid, CertStatus::Good, this_ok)],
                produced,
                Some(next_ok),
                None,
                &mut rng,
            )
            .unwrap(),
    )
    .encode();
    assert_eq!(
        verifier
            .verify_server_cert(&leaf_der, &inter_der, &server_name, &unembedded_ocsp, now)
            .unwrap_err(),
        Error::InvalidCertificate(CertificateError::BadSignature)
    );

    // Exact timestamp boundaries: thisUpdate == now and nextUpdate == now succeed.
    let exact_now = Asn1Time::from_unix(VALID_NOW_UNIX as i64, false);
    let exact_boundary_ok = build_ocsp_response(
        OcspBuildSpec {
            cert: &chain.leaf,
            issuer: &chain.intermediate,
            hash: Hash::Sha256,
            status: CertStatus::Good,
            this_update: exact_now,
            next_update: Some(exact_now),
            produced_at: produced,
            responder_cert: &chain.intermediate,
            responder_key: &chain.inter_key,
            by_key: false,
        },
        &mut rng,
    );
    verifier
        .verify_server_cert(&leaf_der, &inter_der, &server_name, &exact_boundary_ok, now)
        .unwrap();

    // CertStatus::Unknown -> CertificateError::UnknownRevocationStatus.
    let unknown_ocsp = build_ocsp_response(
        OcspBuildSpec {
            cert: &chain.leaf,
            issuer: &chain.intermediate,
            hash: Hash::Sha256,
            status: CertStatus::Unknown,
            this_update: this_ok,
            next_update: Some(next_ok),
            produced_at: produced,
            responder_cert: &chain.intermediate,
            responder_key: &chain.inter_key,
            by_key: false,
        },
        &mut rng,
    );
    assert_eq!(
        verifier
            .verify_server_cert(&leaf_der, &inter_der, &server_name, &unknown_ocsp, now)
            .unwrap_err(),
        Error::InvalidCertificate(CertificateError::UnknownRevocationStatus)
    );

    // Non-successful OCSPResponseStatus -> CertificateError::InvalidOcspResponse.
    let try_later = OcspResponse {
        status: OcspResponseStatus::TryLater,
        response_bytes: None,
    }
    .encode();
    assert_eq!(
        verifier
            .verify_server_cert(&leaf_der, &inter_der, &server_name, &try_later, now)
            .unwrap_err(),
        Error::InvalidCertificate(CertificateError::InvalidOcspResponse)
    );

    // Non-basic responseType OID -> CertificateError::InvalidOcspResponse.
    let non_basic = OcspResponse {
        status: OcspResponseStatus::Successful,
        response_bytes: Some(ResponseBytes {
            response_type: ObjectIdentifier::new(&[1, 3, 6, 1, 5, 5, 7, 48, 1, 99]).unwrap(),
            response: vec![0x05, 0x00],
        }),
    }
    .encode();
    assert_eq!(
        verifier
            .verify_server_cert(&leaf_der, &inter_der, &server_name, &non_basic, now)
            .unwrap_err(),
        Error::InvalidCertificate(CertificateError::InvalidOcspResponse)
    );

    // Malformed DER -> CertificateError::BadEncoding.
    for malformed in [&[0x30u8, 0x82, 0x00][..], &[0xff, 0x00, 0x01, 0x02]] {
        assert_eq!(
            verifier
                .verify_server_cert(&leaf_der, &inter_der, &server_name, malformed, now)
                .unwrap_err(),
            Error::InvalidCertificate(CertificateError::BadEncoding)
        );
    }
}

#[test]
fn ocsp_stapling_end_to_end_tls13_handshake() {
    let mut rng = TestRng::seeded(0x0c59_0002);
    let leaf_key = gen_ed25519(&mut rng);
    let chain = TestChain::build(leaf_key, "stapled.example.com", &mut rng);
    let provider = Arc::new(default_provider());
    let verifier = Arc::new(CrownServerCertVerifier::new(chain.store()));

    let produced = Asn1Time::from_unix(VALID_NOW_UNIX as i64 - 300, false);
    let this_ok = Asn1Time::from_unix(VALID_NOW_UNIX as i64 - 1800, false);
    let next_ok = Asn1Time::from_unix(VALID_NOW_UNIX as i64 + 7200, false);

    let client_config = Arc::new(
        ClientConfig::builder_with_details(provider.clone(), fixed_time(VALID_NOW_UNIX))
            .with_protocol_versions(&[&version::TLS13])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth(),
    );

    // Good direct issuer-signed stapled OCSP succeeds end-to-end.
    let good_ocsp = build_ocsp_response(
        OcspBuildSpec {
            cert: &chain.leaf,
            issuer: &chain.intermediate,
            hash: Hash::Sha256,
            status: CertStatus::Good,
            this_update: this_ok,
            next_update: Some(next_ok),
            produced_at: produced,
            responder_cert: &chain.intermediate,
            responder_key: &chain.inter_key,
            by_key: false,
        },
        &mut rng,
    );
    let server_good = Arc::new(
        ServerConfig::builder_with_details(provider.clone(), fixed_time(VALID_NOW_UNIX))
            .with_protocol_versions(&[&version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert_with_ocsp(
                chain.server_cert_chain(),
                chain.leaf_key.pkcs8(),
                good_ocsp,
            )
            .unwrap(),
    );
    let ex = drive_unbuffered_handshake(client_config.clone(), server_good, "stapled.example.com")
        .unwrap();
    assert_eq!(ex.server_got, b"client-hello-data");
    assert_eq!(ex.client_got, b"server-reply-data");
    assert_eq!(ex.protocol_version, Some(ProtocolVersion::TLSv1_3));

    // Good delegated responder stapled OCSP also succeeds end-to-end.
    let del_key = gen_ecdsa(CurveId::P256, &mut rng);
    let del_cert = issue_ocsp_responder_cert(
        &chain.intermediate,
        &chain.inter_key,
        &del_key,
        OcspResponderCertSpec {
            with_ocsp_eku: true,
            not_before: time_before(),
            not_after: time_after(),
        },
        &mut rng,
    );
    let good_delegated = build_ocsp_response(
        OcspBuildSpec {
            cert: &chain.leaf,
            issuer: &chain.intermediate,
            hash: Hash::Sha256,
            status: CertStatus::Good,
            this_update: this_ok,
            next_update: Some(next_ok),
            produced_at: produced,
            responder_cert: &del_cert,
            responder_key: &del_key,
            by_key: true,
        },
        &mut rng,
    );
    let server_del = Arc::new(
        ServerConfig::builder_with_details(provider.clone(), fixed_time(VALID_NOW_UNIX))
            .with_protocol_versions(&[&version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert_with_ocsp(
                chain.server_cert_chain(),
                chain.leaf_key.pkcs8(),
                good_delegated,
            )
            .unwrap(),
    );
    let ex = drive_unbuffered_handshake(client_config.clone(), server_del, "stapled.example.com")
        .unwrap();
    assert_eq!(ex.server_got, b"client-hello-data");
    assert_eq!(ex.client_got, b"server-reply-data");

    // Revoked stapled OCSP aborts the TLS 1.3 handshake with CertificateError::Revoked.
    let revoked_ocsp = build_ocsp_response(
        OcspBuildSpec {
            cert: &chain.leaf,
            issuer: &chain.intermediate,
            hash: Hash::Sha256,
            status: CertStatus::Revoked {
                revocation_time: this_ok,
                revocation_reason: Some(CrlReason::CessationOfOperation),
            },
            this_update: this_ok,
            next_update: Some(next_ok),
            produced_at: produced,
            responder_cert: &chain.intermediate,
            responder_key: &chain.inter_key,
            by_key: false,
        },
        &mut rng,
    );
    let server_revoked = Arc::new(
        ServerConfig::builder_with_details(provider, fixed_time(VALID_NOW_UNIX))
            .with_protocol_versions(&[&version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert_with_ocsp(
                chain.server_cert_chain(),
                chain.leaf_key.pkcs8(),
                revoked_ocsp,
            )
            .unwrap(),
    );
    let err = drive_unbuffered_handshake(client_config, server_revoked, "stapled.example.com")
        .unwrap_err();
    assert_eq!(err, Error::InvalidCertificate(CertificateError::Revoked));
}

#[allow(deprecated)]
fn ring_default_provider() -> CryptoProvider {
    rustls_ring::default_provider()
}

#[test]
fn unbuffered_tls13_interop_crown_and_ring() {
    let mut rng = TestRng::seeded(0x7269_6e67);
    let leaf_key = gen_ecdsa(CurveId::P256, &mut rng);
    let chain = TestChain::build(leaf_key, "interop-unbuf.example.com", &mut rng);

    let crown_provider = Arc::new(default_provider());
    let ring_provider = Arc::new(ring_default_provider());

    // Direction A: crown-rustls client <-> rustls(ring) server
    let ring_server = Arc::new(
        ServerConfig::builder_with_details(ring_provider.clone(), fixed_time(VALID_NOW_UNIX))
            .with_protocol_versions(&[&version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(chain.server_cert_chain(), chain.leaf_key.pkcs8())
            .unwrap(),
    );
    let crown_client = Arc::new(
        ClientConfig::builder_with_details(crown_provider.clone(), fixed_time(VALID_NOW_UNIX))
            .with_protocol_versions(&[&version::TLS13])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(CrownServerCertVerifier::new(chain.store())))
            .with_no_client_auth(),
    );
    let ex =
        drive_unbuffered_handshake(crown_client, ring_server, "interop-unbuf.example.com").unwrap();
    assert_eq!(ex.server_got, b"client-hello-data");
    assert_eq!(ex.client_got, b"server-reply-data");
    assert_eq!(ex.protocol_version, Some(ProtocolVersion::TLSv1_3));

    // Direction B: rustls(ring) client <-> crown-rustls server
    let crown_server = Arc::new(
        ServerConfig::builder_with_details(crown_provider, fixed_time(VALID_NOW_UNIX))
            .with_protocol_versions(&[&version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(chain.server_cert_chain(), chain.leaf_key.pkcs8())
            .unwrap(),
    );
    let ring_client = Arc::new(
        ClientConfig::builder_with_details(ring_provider, fixed_time(VALID_NOW_UNIX))
            .with_protocol_versions(&[&version::TLS13])
            .unwrap()
            .with_root_certificates(chain.root_cert_store())
            .with_no_client_auth(),
    );
    let ex =
        drive_unbuffered_handshake(ring_client, crown_server, "interop-unbuf.example.com").unwrap();
    assert_eq!(ex.server_got, b"client-hello-data");
    assert_eq!(ex.client_got, b"server-reply-data");
    assert_eq!(ex.protocol_version, Some(ProtocolVersion::TLSv1_3));
}

#[cfg(feature = "std")]
mod std_tests {
    use std::io::{Read, Write};

    use super::*;

    fn transfer_one_way<A: SideData, B: SideData>(
        from: &mut ConnectionCommon<A>,
        to: &mut ConnectionCommon<B>,
    ) -> Result<usize, Error> {
        let mut buf = Vec::new();
        from.write_tls(&mut buf).unwrap();
        let written = buf.len();
        if !buf.is_empty() {
            let mut slice = buf.as_slice();
            while !slice.is_empty() {
                let n = to.read_tls(&mut slice).unwrap();
                if n == 0 {
                    break;
                }
            }
            to.process_new_packets()?;
        }
        Ok(written)
    }

    fn complete_handshake_and_exchange(
        client: &mut ClientConnection,
        server: &mut ServerConnection,
        c2s_msg: &[u8],
        s2c_msg: &[u8],
    ) {
        // Drive handshake to completion.
        while client.is_handshaking() || server.is_handshaking() {
            let a = transfer_one_way(client, server).unwrap();
            let b = transfer_one_way(server, client).unwrap();
            assert!(a > 0 || b > 0, "handshake stalled");
        }
        // Flush any post-handshake messages (e.g., TLS 1.3 NewSessionTicket).
        for _ in 0..4 {
            let a = transfer_one_way(server, client).unwrap();
            let b = transfer_one_way(client, server).unwrap();
            if a == 0 && b == 0 {
                break;
            }
        }

        // Client -> Server application data.
        client.writer().write_all(c2s_msg).unwrap();
        transfer_one_way(client, server).unwrap();
        let mut s_buf = vec![0u8; c2s_msg.len()];
        server.reader().read_exact(&mut s_buf).unwrap();
        assert_eq!(s_buf, c2s_msg);

        // Server -> Client application data (also delivers any post-handshake tickets).
        server.writer().write_all(s2c_msg).unwrap();
        transfer_one_way(server, client).unwrap();
        let mut c_buf = vec![0u8; s2c_msg.len()];
        client.reader().read_exact(&mut c_buf).unwrap();
        assert_eq!(c_buf, s2c_msg);
    }

    fn build_client_config(
        provider: Arc<CryptoProvider>,
        versions: &[&'static rustls::SupportedProtocolVersion],
        chain: &TestChain,
        use_crown_verifier: bool,
    ) -> Arc<ClientConfig> {
        let builder = ClientConfig::builder_with_details(provider, fixed_time(VALID_NOW_UNIX))
            .with_protocol_versions(versions)
            .unwrap();
        if use_crown_verifier {
            Arc::new(
                builder
                    .dangerous()
                    .with_custom_certificate_verifier(Arc::new(CrownServerCertVerifier::new(
                        chain.store(),
                    )))
                    .with_no_client_auth(),
            )
        } else {
            Arc::new(
                builder
                    .with_root_certificates(chain.root_cert_store())
                    .with_no_client_auth(),
            )
        }
    }

    fn build_server_config(
        provider: Arc<CryptoProvider>,
        versions: &[&'static rustls::SupportedProtocolVersion],
        chain: &TestChain,
    ) -> Arc<ServerConfig> {
        Arc::new(
            ServerConfig::builder_with_details(provider, fixed_time(VALID_NOW_UNIX))
                .with_protocol_versions(versions)
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(chain.server_cert_chain(), chain.leaf_key.pkcs8())
                .unwrap(),
        )
    }

    struct InteropCase<'a> {
        crown_provider: CryptoProvider,
        ring_provider: CryptoProvider,
        versions: &'a [&'static rustls::SupportedProtocolVersion],
        chain: &'a TestChain,
        dns_name: &'a str,
        expected_version: ProtocolVersion,
        expected_suite: Option<CipherSuite>,
        expected_group: Option<NamedGroup>,
    }

    fn run_bidirectional_interop(case: InteropCase<'_>) {
        let crown_provider = Arc::new(case.crown_provider);
        let ring_provider = Arc::new(case.ring_provider);

        // Direction 1: crown-rustls client <-> rustls(ring) server
        let c_cfg = build_client_config(crown_provider.clone(), case.versions, case.chain, true);
        let s_cfg = build_server_config(ring_provider.clone(), case.versions, case.chain);
        let mut client = ClientConnection::new(
            c_cfg,
            ServerName::try_from(case.dns_name.to_owned()).unwrap(),
        )
        .unwrap();
        let mut server = ServerConnection::new(s_cfg).unwrap();
        complete_handshake_and_exchange(
            &mut client,
            &mut server,
            b"crown-client-to-ring-server",
            b"ring-server-to-crown-client",
        );
        assert_eq!(client.protocol_version(), Some(case.expected_version));
        assert_eq!(server.protocol_version(), Some(case.expected_version));
        if let Some(suite) = case.expected_suite {
            assert_eq!(client.negotiated_cipher_suite().unwrap().suite(), suite);
            assert_eq!(server.negotiated_cipher_suite().unwrap().suite(), suite);
        }
        if let Some(group) = case.expected_group {
            assert_eq!(
                client.negotiated_key_exchange_group().unwrap().name(),
                group
            );
            assert_eq!(
                server.negotiated_key_exchange_group().unwrap().name(),
                group
            );
        }

        // Direction 2: rustls(ring) client <-> crown-rustls server
        let c_cfg = build_client_config(ring_provider, case.versions, case.chain, false);
        let s_cfg = build_server_config(crown_provider, case.versions, case.chain);
        let mut client = ClientConnection::new(
            c_cfg,
            ServerName::try_from(case.dns_name.to_owned()).unwrap(),
        )
        .unwrap();
        let mut server = ServerConnection::new(s_cfg).unwrap();
        complete_handshake_and_exchange(
            &mut client,
            &mut server,
            b"ring-client-to-crown-server",
            b"crown-server-to-ring-client",
        );
        assert_eq!(client.protocol_version(), Some(case.expected_version));
        assert_eq!(server.protocol_version(), Some(case.expected_version));
        if let Some(suite) = case.expected_suite {
            assert_eq!(client.negotiated_cipher_suite().unwrap().suite(), suite);
            assert_eq!(server.negotiated_cipher_suite().unwrap().suite(), suite);
        }
        if let Some(group) = case.expected_group {
            assert_eq!(
                client.negotiated_key_exchange_group().unwrap().name(),
                group
            );
            assert_eq!(
                server.negotiated_key_exchange_group().unwrap().name(),
                group
            );
        }
    }

    #[test]
    fn ring_interop_tls13_all_cipher_suites_both_directions() {
        let mut rng = TestRng::seeded(0x1301_0001);
        let chain = TestChain::build(gen_ed25519(&mut rng), "tls13.interop.example", &mut rng);

        let suites = [
            (
                cipher_suite::TLS13_AES_256_GCM_SHA384,
                rustls_ring::cipher_suite::TLS13_AES_256_GCM_SHA384,
                CipherSuite::TLS13_AES_256_GCM_SHA384,
            ),
            (
                cipher_suite::TLS13_AES_128_GCM_SHA256,
                rustls_ring::cipher_suite::TLS13_AES_128_GCM_SHA256,
                CipherSuite::TLS13_AES_128_GCM_SHA256,
            ),
            (
                cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
                rustls_ring::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
                CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
            ),
        ];

        for (crown_cs, ring_cs, expected_cs) in suites {
            run_bidirectional_interop(InteropCase {
                crown_provider: CryptoProvider {
                    cipher_suites: vec![crown_cs],
                    ..default_provider()
                },
                ring_provider: CryptoProvider {
                    cipher_suites: vec![ring_cs],
                    ..ring_default_provider()
                },
                versions: &[&version::TLS13],
                chain: &chain,
                dns_name: "tls13.interop.example",
                expected_version: ProtocolVersion::TLSv1_3,
                expected_suite: Some(expected_cs),
                expected_group: None,
            });
        }
    }

    #[cfg(feature = "tls12")]
    #[test]
    fn ring_interop_tls12_all_cipher_suites_both_directions() {
        let mut rng = TestRng::seeded(0x1201_0001);
        let ecdsa_chain = TestChain::build(
            gen_ecdsa(CurveId::P256, &mut rng),
            "tls12-ecdsa.interop.example",
            &mut rng,
        );
        let rsa_chain = TestChain::build(
            shared_rsa2048().clone(),
            "tls12-rsa.interop.example",
            &mut rng,
        );

        let ecdsa_suites = [
            (
                cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
                rustls_ring::cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
                CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
            ),
            (
                cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
                rustls_ring::cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
                CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
            ),
            (
                cipher_suite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
                rustls_ring::cipher_suite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
                CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
            ),
        ];

        for (crown_cs, ring_cs, expected_cs) in ecdsa_suites {
            run_bidirectional_interop(InteropCase {
                crown_provider: CryptoProvider {
                    cipher_suites: vec![crown_cs],
                    ..default_provider()
                },
                ring_provider: CryptoProvider {
                    cipher_suites: vec![ring_cs],
                    ..ring_default_provider()
                },
                versions: &[&version::TLS12],
                chain: &ecdsa_chain,
                dns_name: "tls12-ecdsa.interop.example",
                expected_version: ProtocolVersion::TLSv1_2,
                expected_suite: Some(expected_cs),
                expected_group: None,
            });
        }

        let rsa_suites = [
            (
                cipher_suite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
                rustls_ring::cipher_suite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
                CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
            ),
            (
                cipher_suite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
                rustls_ring::cipher_suite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
                CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
            ),
            (
                cipher_suite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
                rustls_ring::cipher_suite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
                CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
            ),
        ];

        for (crown_cs, ring_cs, expected_cs) in rsa_suites {
            run_bidirectional_interop(InteropCase {
                crown_provider: CryptoProvider {
                    cipher_suites: vec![crown_cs],
                    ..default_provider()
                },
                ring_provider: CryptoProvider {
                    cipher_suites: vec![ring_cs],
                    ..ring_default_provider()
                },
                versions: &[&version::TLS12],
                chain: &rsa_chain,
                dns_name: "tls12-rsa.interop.example",
                expected_version: ProtocolVersion::TLSv1_2,
                expected_suite: Some(expected_cs),
                expected_group: None,
            });
        }
    }

    #[test]
    fn ring_interop_classical_kx_groups_both_directions() {
        let mut rng = TestRng::seeded(0x4b58_0001);
        let chain = TestChain::build(gen_ed25519(&mut rng), "kx.interop.example", &mut rng);

        let groups = [
            (
                kx_group::X25519,
                rustls_ring::kx_group::X25519,
                NamedGroup::X25519,
            ),
            (
                kx_group::SECP256R1,
                rustls_ring::kx_group::SECP256R1,
                NamedGroup::secp256r1,
            ),
            (
                kx_group::SECP384R1,
                rustls_ring::kx_group::SECP384R1,
                NamedGroup::secp384r1,
            ),
        ];

        for (crown_kx, ring_kx, expected_group) in groups {
            run_bidirectional_interop(InteropCase {
                crown_provider: CryptoProvider {
                    kx_groups: vec![crown_kx],
                    ..default_provider()
                },
                ring_provider: CryptoProvider {
                    kx_groups: vec![ring_kx],
                    ..ring_default_provider()
                },
                versions: &[&version::TLS13],
                chain: &chain,
                dns_name: "kx.interop.example",
                expected_version: ProtocolVersion::TLSv1_3,
                expected_suite: None,
                expected_group: Some(expected_group),
            });
        }
    }

    #[test]
    fn ring_interop_key_types_both_directions() {
        let mut rng = TestRng::seeded(0x4b45_5953);
        let cases = [
            ("ed25519.interop.example", gen_ed25519(&mut rng)),
            ("p256.interop.example", gen_ecdsa(CurveId::P256, &mut rng)),
            ("p384.interop.example", gen_ecdsa(CurveId::P384, &mut rng)),
            ("rsa2048.interop.example", shared_rsa2048().clone()),
        ];

        for (dns_name, key) in cases {
            let chain = TestChain::build(key, dns_name, &mut rng);
            run_bidirectional_interop(InteropCase {
                crown_provider: default_provider(),
                ring_provider: ring_default_provider(),
                versions: &[&version::TLS13],
                chain: &chain,
                dns_name,
                expected_version: ProtocolVersion::TLSv1_3,
                expected_suite: None,
                expected_group: None,
            });
        }
    }

    #[test]
    fn ticketer_tls13_session_resumption() {
        let mut rng = TestRng::seeded(0x71c0_0013);
        let chain = TestChain::build(gen_ed25519(&mut rng), "resume13.example.com", &mut rng);
        let provider = Arc::new(default_provider());

        let make_server_cfg = || {
            let mut cfg =
                ServerConfig::builder_with_details(provider.clone(), fixed_time(VALID_NOW_UNIX))
                    .with_protocol_versions(&[&version::TLS13])
                    .unwrap()
                    .with_no_client_auth()
                    .with_single_cert(chain.server_cert_chain(), chain.leaf_key.pkcs8())
                    .unwrap();
            cfg.ticketer = Ticketer::new().unwrap();
            cfg.session_storage = Arc::new(NoServerSessionStorage {});
            Arc::new(cfg)
        };
        let server_config = make_server_cfg();
        let client_config = build_client_config(provider.clone(), &[&version::TLS13], &chain, true);

        // Connection 1: full handshake + server issues ticket via crown_rustls::Ticketer.
        let mut c1 = ClientConnection::new(
            client_config.clone(),
            ServerName::try_from("resume13.example.com").unwrap(),
        )
        .unwrap();
        let mut s1 = ServerConnection::new(server_config.clone()).unwrap();
        complete_handshake_and_exchange(&mut c1, &mut s1, b"conn1-req", b"conn1-resp");
        assert_eq!(c1.protocol_version(), Some(ProtocolVersion::TLSv1_3));
        assert_eq!(c1.handshake_kind(), Some(HandshakeKind::Full));
        assert_eq!(s1.handshake_kind(), Some(HandshakeKind::Full));

        // Connection 2: resumed via crown_rustls::Ticketer.
        let mut c2 = ClientConnection::new(
            client_config.clone(),
            ServerName::try_from("resume13.example.com").unwrap(),
        )
        .unwrap();
        let mut s2 = ServerConnection::new(server_config).unwrap();
        complete_handshake_and_exchange(&mut c2, &mut s2, b"conn2-req", b"conn2-resp");
        assert_eq!(c2.protocol_version(), Some(ProtocolVersion::TLSv1_3));
        assert_eq!(c2.handshake_kind(), Some(HandshakeKind::Resumed));
        assert_eq!(s2.handshake_kind(), Some(HandshakeKind::Resumed));

        #[derive(Debug)]
        struct CountingTicketer {
            inner: Arc<dyn rustls::server::ProducesTickets>,
            decrypt_calls: Arc<std::sync::atomic::AtomicUsize>,
        }

        impl rustls::server::ProducesTickets for CountingTicketer {
            fn enabled(&self) -> bool {
                self.inner.enabled()
            }
            fn lifetime(&self) -> u32 {
                self.inner.lifetime()
            }
            fn encrypt(&self, plain: &[u8]) -> Option<Vec<u8>> {
                self.inner.encrypt(plain)
            }
            fn decrypt(&self, cipher: &[u8]) -> Option<Vec<u8>> {
                self.decrypt_calls
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                self.inner.decrypt(cipher)
            }
        }

        // Warm up rotated_server with a fresh client so its ticketer issues a real ticket
        // (raising maximum_ciphertext_len past zero) before c3 presents the old ticket.
        let decrypt_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let rotated_server = {
            let mut cfg =
                ServerConfig::builder_with_details(provider.clone(), fixed_time(VALID_NOW_UNIX))
                    .with_protocol_versions(&[&version::TLS13])
                    .unwrap()
                    .with_no_client_auth()
                    .with_single_cert(chain.server_cert_chain(), chain.leaf_key.pkcs8())
                    .unwrap();
            cfg.ticketer = Arc::new(CountingTicketer {
                inner: Ticketer::new().unwrap(),
                decrypt_calls: decrypt_calls.clone(),
            });
            cfg.session_storage = Arc::new(NoServerSessionStorage {});
            Arc::new(cfg)
        };
        let warmup_client_cfg =
            build_client_config(provider.clone(), &[&version::TLS13], &chain, true);
        let mut cw = ClientConnection::new(
            warmup_client_cfg,
            ServerName::try_from("resume13.example.com").unwrap(),
        )
        .unwrap();
        let mut sw = ServerConnection::new(rotated_server.clone()).unwrap();
        complete_handshake_and_exchange(&mut cw, &mut sw, b"warm-req", b"warm-resp");
        assert_eq!(decrypt_calls.load(std::sync::atomic::Ordering::SeqCst), 0);

        // Connection 3: c3 presents server_config's ticket to warmed rotated_server;
        // decrypt() is invoked past maximum_ciphertext_len, rejects the foreign key, and falls back to Full.
        let mut c3 = ClientConnection::new(
            client_config.clone(),
            ServerName::try_from("resume13.example.com").unwrap(),
        )
        .unwrap();
        let mut s3 = ServerConnection::new(rotated_server.clone()).unwrap();
        complete_handshake_and_exchange(&mut c3, &mut s3, b"conn3-req", b"conn3-resp");
        assert_eq!(decrypt_calls.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(c3.protocol_version(), Some(ProtocolVersion::TLSv1_3));
        assert_eq!(c3.handshake_kind(), Some(HandshakeKind::Full));
        assert_eq!(s3.handshake_kind(), Some(HandshakeKind::Full));

        // Connection 4: client_config now holds rotated_server's ticket and resumes cleanly.
        let mut c4 = ClientConnection::new(
            client_config,
            ServerName::try_from("resume13.example.com").unwrap(),
        )
        .unwrap();
        let mut s4 = ServerConnection::new(rotated_server).unwrap();
        complete_handshake_and_exchange(&mut c4, &mut s4, b"conn4-req", b"conn4-resp");
        assert_eq!(decrypt_calls.load(std::sync::atomic::Ordering::SeqCst), 2);
        assert_eq!(c4.handshake_kind(), Some(HandshakeKind::Resumed));
        assert_eq!(s4.handshake_kind(), Some(HandshakeKind::Resumed));
    }

    #[cfg(feature = "tls12")]
    #[test]
    fn ticketer_tls12_session_resumption() {
        let mut rng = TestRng::seeded(0x71c0_0012);
        let chain = TestChain::build(
            gen_ecdsa(CurveId::P256, &mut rng),
            "resume12.example.com",
            &mut rng,
        );
        let provider = Arc::new(default_provider());

        let make_server_cfg = || {
            let mut cfg =
                ServerConfig::builder_with_details(provider.clone(), fixed_time(VALID_NOW_UNIX))
                    .with_protocol_versions(&[&version::TLS12])
                    .unwrap()
                    .with_no_client_auth()
                    .with_single_cert(chain.server_cert_chain(), chain.leaf_key.pkcs8())
                    .unwrap();
            cfg.ticketer = Ticketer::new().unwrap();
            cfg.session_storage = Arc::new(NoServerSessionStorage {});
            Arc::new(cfg)
        };
        let server_config = make_server_cfg();
        let client_config = build_client_config(provider.clone(), &[&version::TLS12], &chain, true);

        // Connection 1: full TLS 1.2 handshake with NewSessionTicket from crown_rustls::Ticketer.
        let mut c1 = ClientConnection::new(
            client_config.clone(),
            ServerName::try_from("resume12.example.com").unwrap(),
        )
        .unwrap();
        let mut s1 = ServerConnection::new(server_config.clone()).unwrap();
        complete_handshake_and_exchange(&mut c1, &mut s1, b"tls12-c1", b"tls12-s1");
        assert_eq!(c1.protocol_version(), Some(ProtocolVersion::TLSv1_2));
        assert_eq!(c1.handshake_kind(), Some(HandshakeKind::Full));
        assert_eq!(s1.handshake_kind(), Some(HandshakeKind::Full));

        // Connection 2: resumed via TLS 1.2 session ticket decrypted by crown_rustls::Ticketer.
        let mut c2 = ClientConnection::new(
            client_config.clone(),
            ServerName::try_from("resume12.example.com").unwrap(),
        )
        .unwrap();
        let mut s2 = ServerConnection::new(server_config).unwrap();
        complete_handshake_and_exchange(&mut c2, &mut s2, b"tls12-c2", b"tls12-s2");
        assert_eq!(c2.protocol_version(), Some(ProtocolVersion::TLSv1_2));
        assert_eq!(c2.handshake_kind(), Some(HandshakeKind::Resumed));
        assert_eq!(s2.handshake_kind(), Some(HandshakeKind::Resumed));

        #[derive(Debug)]
        struct CountingTicketer12 {
            inner: Arc<dyn rustls::server::ProducesTickets>,
            decrypt_calls: Arc<std::sync::atomic::AtomicUsize>,
        }

        impl rustls::server::ProducesTickets for CountingTicketer12 {
            fn enabled(&self) -> bool {
                self.inner.enabled()
            }
            fn lifetime(&self) -> u32 {
                self.inner.lifetime()
            }
            fn encrypt(&self, plain: &[u8]) -> Option<Vec<u8>> {
                self.inner.encrypt(plain)
            }
            fn decrypt(&self, cipher: &[u8]) -> Option<Vec<u8>> {
                self.decrypt_calls
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                self.inner.decrypt(cipher)
            }
        }

        // Warm up rotated_server so maximum_ciphertext_len > 0 before c3 presents the old ticket.
        let decrypt_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let rotated_server = {
            let mut cfg =
                ServerConfig::builder_with_details(provider.clone(), fixed_time(VALID_NOW_UNIX))
                    .with_protocol_versions(&[&version::TLS12])
                    .unwrap()
                    .with_no_client_auth()
                    .with_single_cert(chain.server_cert_chain(), chain.leaf_key.pkcs8())
                    .unwrap();
            cfg.ticketer = Arc::new(CountingTicketer12 {
                inner: Ticketer::new().unwrap(),
                decrypt_calls: decrypt_calls.clone(),
            });
            cfg.session_storage = Arc::new(NoServerSessionStorage {});
            Arc::new(cfg)
        };
        let warmup_client_cfg =
            build_client_config(provider.clone(), &[&version::TLS12], &chain, true);
        let mut cw = ClientConnection::new(
            warmup_client_cfg,
            ServerName::try_from("resume12.example.com").unwrap(),
        )
        .unwrap();
        let mut sw = ServerConnection::new(rotated_server.clone()).unwrap();
        complete_handshake_and_exchange(&mut cw, &mut sw, b"tls12-w1", b"tls12-w2");
        assert_eq!(decrypt_calls.load(std::sync::atomic::Ordering::SeqCst), 0);

        // Connection 3: warmed rotated_server decrypts foreign ticket, rejects key, falls back to Full.
        let mut c3 = ClientConnection::new(
            client_config.clone(),
            ServerName::try_from("resume12.example.com").unwrap(),
        )
        .unwrap();
        let mut s3 = ServerConnection::new(rotated_server.clone()).unwrap();
        complete_handshake_and_exchange(&mut c3, &mut s3, b"tls12-c3", b"tls12-s3");
        assert_eq!(decrypt_calls.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(c3.protocol_version(), Some(ProtocolVersion::TLSv1_2));
        assert_eq!(c3.handshake_kind(), Some(HandshakeKind::Full));
        assert_eq!(s3.handshake_kind(), Some(HandshakeKind::Full));

        // Connection 4: client_config now holds rotated_server's ticket and resumes cleanly.
        let mut c4 = ClientConnection::new(
            client_config,
            ServerName::try_from("resume12.example.com").unwrap(),
        )
        .unwrap();
        let mut s4 = ServerConnection::new(rotated_server).unwrap();
        complete_handshake_and_exchange(&mut c4, &mut s4, b"tls12-c4", b"tls12-s4");
        assert_eq!(decrypt_calls.load(std::sync::atomic::Ordering::SeqCst), 2);
        assert_eq!(c4.handshake_kind(), Some(HandshakeKind::Resumed));
        assert_eq!(s4.handshake_kind(), Some(HandshakeKind::Resumed));
    }

    #[test]
    fn ring_interop_tls13_key_update_and_exporter_both_directions() {
        let mut rng = TestRng::seeded(0x1309_0001);
        let chain = TestChain::build(gen_ed25519(&mut rng), "keyupdate.interop.example", &mut rng);

        let suites = [
            (
                cipher_suite::TLS13_AES_256_GCM_SHA384,
                rustls_ring::cipher_suite::TLS13_AES_256_GCM_SHA384,
            ),
            (
                cipher_suite::TLS13_AES_128_GCM_SHA256,
                rustls_ring::cipher_suite::TLS13_AES_128_GCM_SHA256,
            ),
            (
                cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
                rustls_ring::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
            ),
        ];

        fn verify_key_update_and_exporter(
            client: &mut ClientConnection,
            server: &mut ServerConnection,
        ) {
            complete_handshake_and_exchange(client, server, b"before-ku-c2s", b"before-ku-s2c");
            assert_eq!(client.protocol_version(), Some(ProtocolVersion::TLSv1_3));

            // 1. Client initiates TLS 1.3 KeyUpdate (RFC 8446 §4.6.3) and sends app data.
            client.refresh_traffic_keys().unwrap();
            client.writer().write_all(b"after-client-ku-c2s").unwrap();
            transfer_one_way(client, server).unwrap();
            // Server replies with its reciprocal KeyUpdate + application data.
            server.writer().write_all(b"after-client-ku-s2c").unwrap();
            transfer_one_way(server, client).unwrap();

            let mut s_buf = [0u8; 19];
            server.reader().read_exact(&mut s_buf).unwrap();
            assert_eq!(&s_buf, b"after-client-ku-c2s");
            let mut c_buf = [0u8; 19];
            client.reader().read_exact(&mut c_buf).unwrap();
            assert_eq!(&c_buf, b"after-client-ku-s2c");

            // 2. Server initiates a second KeyUpdate and exchanges app data both ways.
            server.refresh_traffic_keys().unwrap();
            server.writer().write_all(b"after-server-ku-s2c").unwrap();
            transfer_one_way(server, client).unwrap();
            client.writer().write_all(b"after-server-ku-c2s").unwrap();
            transfer_one_way(client, server).unwrap();

            let mut c_buf2 = [0u8; 19];
            client.reader().read_exact(&mut c_buf2).unwrap();
            assert_eq!(&c_buf2, b"after-server-ku-s2c");
            let mut s_buf2 = [0u8; 19];
            server.reader().read_exact(&mut s_buf2).unwrap();
            assert_eq!(&s_buf2, b"after-server-ku-c2s");

            // 3. RFC 8446 §7.5 / RFC 5705 keying material exporter matches across crown & ring.
            let mut c_exp_none = [0u8; 32];
            let mut s_exp_none = [0u8; 32];
            client
                .export_keying_material(&mut c_exp_none, b"EXPORTER-crown-ring-test", None)
                .unwrap();
            server
                .export_keying_material(&mut s_exp_none, b"EXPORTER-crown-ring-test", None)
                .unwrap();
            assert_eq!(c_exp_none, s_exp_none);
            assert_ne!(c_exp_none, [0u8; 32]);

            let mut c_exp_ctx = [0u8; 48];
            let mut s_exp_ctx = [0u8; 48];
            client
                .export_keying_material(
                    &mut c_exp_ctx,
                    b"EXPORTER-crown-ring-test",
                    Some(b"channel-binding-context"),
                )
                .unwrap();
            server
                .export_keying_material(
                    &mut s_exp_ctx,
                    b"EXPORTER-crown-ring-test",
                    Some(b"channel-binding-context"),
                )
                .unwrap();
            assert_eq!(c_exp_ctx, s_exp_ctx);
            assert_ne!(&c_exp_ctx[..32], &c_exp_none[..]);
        }

        for (crown_cs, ring_cs) in suites {
            let crown_provider = Arc::new(CryptoProvider {
                cipher_suites: vec![crown_cs],
                ..default_provider()
            });
            let ring_provider = Arc::new(CryptoProvider {
                cipher_suites: vec![ring_cs],
                ..ring_default_provider()
            });

            // Direction 1: crown client <-> ring server
            let c_cfg =
                build_client_config(crown_provider.clone(), &[&version::TLS13], &chain, true);
            let s_cfg = build_server_config(ring_provider.clone(), &[&version::TLS13], &chain);
            let mut client = ClientConnection::new(
                c_cfg,
                ServerName::try_from("keyupdate.interop.example").unwrap(),
            )
            .unwrap();
            let mut server = ServerConnection::new(s_cfg).unwrap();
            verify_key_update_and_exporter(&mut client, &mut server);

            // Direction 2: ring client <-> crown server
            let c_cfg = build_client_config(ring_provider, &[&version::TLS13], &chain, false);
            let s_cfg = build_server_config(crown_provider, &[&version::TLS13], &chain);
            let mut client = ClientConnection::new(
                c_cfg,
                ServerName::try_from("keyupdate.interop.example").unwrap(),
            )
            .unwrap();
            let mut server = ServerConnection::new(s_cfg).unwrap();
            verify_key_update_and_exporter(&mut client, &mut server);
        }
    }
}
