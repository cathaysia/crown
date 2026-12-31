use std::sync::Arc;
#[cfg(feature = "std")]
use std::sync::OnceLock;

#[cfg(feature = "std")]
mod common;

use crown::ecdsa::{CurveId, EcdsaPrivateKey};
use crown::ed25519::Ed25519PrivateKey;
use crown::error::CryptoResult;
#[cfg(feature = "std")]
use crown::ml_dsa::{MlDsaPrivateKey, MlDsaVariant};
use crown::pki::asn1::der;
use crown::pki::asn1::oid::{self, ObjectIdentifier};
use crown::pki::asn1::time::Asn1Time;
use crown::rng::CryptoRng;
use crown::rsa::RsaPrivateKey;
use crown::x509::extensions::{
    authority_key_identifier, encode_general_names, subject_key_identifier, BasicConstraints,
    ExtendedKeyUsage, Extension, GeneralName, KeyUsage,
};
use crown::x509::{
    AlgorithmIdentifier, Certificate, CertificateBuilder, CertificateList, Hash, Name, PrivateKey,
    PrivateKeyInfo, RevokedCertificate, SignatureAlgorithm, Store, SubjectPublicKeyInfo,
};
#[cfg(feature = "std")]
use crown_rustls::kx_group;
use crown_rustls::{default_provider, CrownClientCertVerifier, CrownServerCertVerifier};
use rustls::client::danger::ServerCertVerifier;
#[cfg(feature = "std")]
use rustls::crypto::CryptoProvider;
use rustls::server::danger::ClientCertVerifier;
use rustls::time_provider::TimeProvider;
use rustls::unbuffered::{ConnectionState, UnbufferedStatus};
#[cfg(feature = "std")]
use rustls::PeerIncompatible;
use rustls::{
    version, CertRevocationListError, CertificateError, ClientConfig, Error, NamedGroup,
    ProtocolVersion, ServerConfig,
};
use rustls_pki_types::{
    CertificateDer, IpAddr, Ipv4Addr, Ipv6Addr, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName,
    UnixTime,
};
#[cfg(feature = "std")]
use rustls_pki_types::{PrivatePkcs1KeyDer, PrivateSec1KeyDer};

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

/// Fixed timestamp inside the valid window `[2025-01-01, 2035-01-01]`:
/// `2026-06-15T00:00:00Z`.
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

struct GeneratedKey {
    private: PrivateKey,
    pkcs8_der: Vec<u8>,
    #[cfg(feature = "std")]
    alt_der: Option<AltKeyDer>,
    sig_alg: SignatureAlgorithm,
}

#[cfg(feature = "std")]
enum AltKeyDer {
    Sec1(Vec<u8>),
    Pkcs1(Vec<u8>),
}

impl GeneratedKey {
    fn pkcs8(&self) -> PrivateKeyDer<'static> {
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.pkcs8_der.clone()))
    }

    #[cfg(feature = "std")]
    fn alt(&self) -> Option<PrivateKeyDer<'static>> {
        match self.alt_der.as_ref()? {
            AltKeyDer::Sec1(der) => Some(PrivateKeyDer::Sec1(PrivateSec1KeyDer::from(der.clone()))),
            AltKeyDer::Pkcs1(der) => {
                Some(PrivateKeyDer::Pkcs1(PrivatePkcs1KeyDer::from(der.clone())))
            }
        }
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
        #[cfg(feature = "std")]
        alt_der: None,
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
        private_key: sec1.clone(),
        attributes: None,
        public_key: None,
    }
    .encode();
    GeneratedKey {
        private: PrivateKey::Ec(sk),
        pkcs8_der: pkcs8,
        #[cfg(feature = "std")]
        alt_der: Some(AltKeyDer::Sec1(sec1)),
        sig_alg,
    }
}

#[cfg(feature = "std")]
fn gen_ml_dsa_65(rng: &mut TestRng) -> GeneratedKey {
    let sk = MlDsaPrivateKey::generate(MlDsaVariant::MlDsa65, rng).unwrap();
    let pkcs8 = PrivateKeyInfo {
        algorithm: AlgorithmIdentifier::new(
            ObjectIdentifier::new(oid::OID_ML_DSA_65).unwrap(),
            None,
        ),
        private_key: sk.to_bytes().to_vec(),
        attributes: None,
        public_key: None,
    }
    .encode();
    GeneratedKey {
        private: PrivateKey::MlDsa(sk),
        pkcs8_der: pkcs8,
        alt_der: None,
        sig_alg: SignatureAlgorithm::MlDsa(MlDsaVariant::MlDsa65),
    }
}

/// Load the deterministic 2048-bit RSA keypair and return its `RsaPrivateKey`,
/// PKCS#1 DER, and PKCS#8 DER. Cached once per test binary for speed.
#[cfg(feature = "std")]
fn shared_rsa2048() -> &'static GeneratedKey {
    static RSA2048: OnceLock<GeneratedKey> = OnceLock::new();
    RSA2048.get_or_init(|| {
        let (rsa, pkcs1) = common::rsa2048_test_key();
        let pkcs8 = PrivateKeyInfo {
            algorithm: AlgorithmIdentifier::with_null(
                ObjectIdentifier::new(oid::OID_RSA_ENCRYPTION).unwrap(),
            ),
            private_key: pkcs1.clone(),
            attributes: None,
            public_key: None,
        }
        .encode();
        GeneratedKey {
            private: PrivateKey::Rsa(rsa),
            pkcs8_der: pkcs8,
            alt_der: Some(AltKeyDer::Pkcs1(pkcs1)),
            sig_alg: SignatureAlgorithm::RsaPkcs1v15(Hash::Sha256),
        }
    })
}

struct TestChain {
    ca: Certificate,
    ca_key: GeneratedKey,
    intermediate: Certificate,
    inter_key: GeneratedKey,
    leaf: Certificate,
    leaf_key: GeneratedKey,
}

impl TestChain {
    fn build(leaf_key: GeneratedKey, sans: &[GeneralName], rng: &mut TestRng) -> Self {
        let ca_key = gen_ed25519(rng);
        let inter_key = gen_ecdsa(CurveId::P256, rng);
        Self::build_with_keys(
            ca_key,
            inter_key,
            leaf_key,
            sans,
            &[oid::OID_KP_SERVER_AUTH],
            rng,
        )
    }

    fn build_with_keys(
        ca_key: GeneratedKey,
        inter_key: GeneratedKey,
        leaf_key: GeneratedKey,
        sans: &[GeneralName],
        eku_oids: &[&[u64]],
        rng: &mut TestRng,
    ) -> Self {
        let ca_spki = ca_key.spki();
        let ca_ski = ca_spki.key_identifier().unwrap();
        let ca_name = Name::from_common_name("Crown Test Root CA");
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
        let inter_name = Name::from_common_name("Crown Test Intermediate CA");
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

        let leaf_name = Name::from_common_name("server.example.com");
        let mut leaf_builder =
            CertificateBuilder::new(leaf_name, leaf_key.spki(), inter_key.sig_alg)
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
                .extension(ext_eku(eku_oids));
        if !sans.is_empty() {
            leaf_builder = leaf_builder.extension(ext_san(sans));
        }
        let leaf = leaf_builder.sign(&inter_key.private, rng).unwrap();

        Self {
            ca,
            ca_key,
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

    fn server_cert_chain(&self) -> Vec<CertificateDer<'static>> {
        vec![
            CertificateDer::from(self.leaf.encode()),
            CertificateDer::from(self.intermediate.encode()),
        ]
    }
}

struct LeafSpec<'a> {
    serial: Vec<u8>,
    cn: &'a str,
    not_before: Asn1Time,
    not_after: Asn1Time,
    sans: &'a [GeneralName],
    eku_oids: &'a [&'static [u64]],
}

fn issue_custom_leaf(
    issuer_cert: &Certificate,
    issuer_key: &GeneratedKey,
    leaf_key: &GeneratedKey,
    spec: LeafSpec<'_>,
    rng: &mut TestRng,
) -> Certificate {
    let issuer_ski = issuer_key.spki().key_identifier().unwrap();
    let mut builder = CertificateBuilder::new(
        Name::from_common_name(spec.cn),
        leaf_key.spki(),
        issuer_key.sig_alg,
    )
    .serial(spec.serial)
    .validity(spec.not_before, spec.not_after)
    .issuer(issuer_cert.subject().clone())
    .extension(ext_basic_constraints(false, None))
    .extension(ext_key_usage(KeyUsage {
        digital_signature: true,
        key_encipherment: true,
        ..Default::default()
    }))
    .extension(authority_key_identifier(&issuer_ski))
    .extension(ext_eku(spec.eku_oids));
    if !spec.sans.is_empty() {
        builder = builder.extension(ext_san(spec.sans));
    }
    builder.sign(&issuer_key.private, rng).unwrap()
}

// no_std-compatible tests (run across all four feature profiles).

#[test]
fn unbuffered_tls13_handshake_works_without_std() {
    let mut rng = TestRng::seeded(0x0001_0001);
    let leaf_key = gen_ed25519(&mut rng);
    let chain = TestChain::build(
        leaf_key,
        &[GeneralName::DnsName("unbuffered.example.com".into())],
        &mut rng,
    );
    let provider = Arc::new(default_provider());
    let verifier = Arc::new(CrownServerCertVerifier::new(chain.store()));

    let server_config = Arc::new(
        ServerConfig::builder_with_details(provider.clone(), fixed_time(VALID_NOW_UNIX))
            .with_protocol_versions(&[&version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(chain.server_cert_chain(), chain.leaf_key.pkcs8())
            .unwrap(),
    );

    let client_config = Arc::new(
        ClientConfig::builder_with_details(provider, fixed_time(VALID_NOW_UNIX))
            .with_protocol_versions(&[&version::TLS13])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth(),
    );

    let mut client = rustls::client::UnbufferedClientConnection::new(
        client_config,
        ServerName::try_from("unbuffered.example.com").unwrap(),
    )
    .unwrap();
    let mut server = rustls::server::UnbufferedServerConnection::new(server_config).unwrap();

    let mut c2s: Vec<u8> = Vec::new();
    let mut s2c: Vec<u8> = Vec::new();
    let mut client_sent = false;
    let mut server_sent = false;
    let mut client_got: Vec<u8> = Vec::new();
    let mut server_got: Vec<u8> = Vec::new();
    let mut tmp = vec![0u8; 32 * 1024];

    for _ in 0..64 {
        if !client_got.is_empty() && !server_got.is_empty() {
            break;
        }

        // Advance client
        let UnbufferedStatus { discard, state } = client.process_tls_records(&mut s2c);
        match state.unwrap() {
            ConnectionState::EncodeTlsData(mut enc) => {
                let n = enc.encode(&mut tmp).unwrap();
                c2s.extend_from_slice(&tmp[..n]);
            }
            ConnectionState::TransmitTlsData(xmit) => xmit.done(),
            ConnectionState::BlockedHandshake => {}
            ConnectionState::ReadTraffic(mut rd) => {
                while let Some(rec) = rd.next_record() {
                    client_got.extend_from_slice(rec.unwrap().payload);
                }
            }
            ConnectionState::WriteTraffic(mut wr) => {
                if !client_sent {
                    let n = wr.encrypt(b"ping-from-no-std-client", &mut tmp).unwrap();
                    c2s.extend_from_slice(&tmp[..n]);
                    client_sent = true;
                }
            }
            ConnectionState::Closed | ConnectionState::PeerClosed => break,
            _ => {}
        }
        s2c.drain(..discard);

        // Advance server
        let UnbufferedStatus { discard, state } = server.process_tls_records(&mut c2s);
        match state.unwrap() {
            ConnectionState::EncodeTlsData(mut enc) => {
                let n = enc.encode(&mut tmp).unwrap();
                s2c.extend_from_slice(&tmp[..n]);
            }
            ConnectionState::TransmitTlsData(xmit) => xmit.done(),
            ConnectionState::BlockedHandshake => {}
            ConnectionState::ReadTraffic(mut rd) => {
                while let Some(rec) = rd.next_record() {
                    server_got.extend_from_slice(rec.unwrap().payload);
                }
            }
            ConnectionState::WriteTraffic(mut wr) => {
                if !server_sent && !server_got.is_empty() {
                    let n = wr.encrypt(b"pong-from-no-std-server", &mut tmp).unwrap();
                    s2c.extend_from_slice(&tmp[..n]);
                    server_sent = true;
                }
            }
            ConnectionState::Closed | ConnectionState::PeerClosed => break,
            _ => {}
        }
        c2s.drain(..discard);
    }

    assert_eq!(server_got, b"ping-from-no-std-client");
    assert_eq!(client_got, b"pong-from-no-std-server");
    assert_eq!(client.protocol_version(), Some(ProtocolVersion::TLSv1_3));
    assert_eq!(
        client.negotiated_key_exchange_group().map(|g| g.name()),
        Some(NamedGroup::X25519MLKEM768)
    );
}

#[test]
fn server_verifier_negative_and_identity_matrix() {
    let mut rng = TestRng::seeded(0x0002_0001);
    let now = UnixTime::since_unix_epoch(core::time::Duration::from_secs(VALID_NOW_UNIX));

    let localhost_v6 = Ipv6Addr::from([0u16, 0, 0, 0, 0, 0, 0, 1]);
    let leaf_key = gen_ecdsa(CurveId::P256, &mut rng);
    let chain = TestChain::build(
        leaf_key,
        &[
            GeneralName::DnsName("app.example.com".into()),
            GeneralName::DnsName("*.wild.example.com".into()),
            GeneralName::IpAddress(vec![127, 0, 0, 1]),
            GeneralName::IpAddress(localhost_v6.as_ref().to_vec()),
        ],
        &mut rng,
    );
    let verifier = CrownServerCertVerifier::new(chain.store());
    let leaf_der = CertificateDer::from(chain.leaf.encode());
    let inter_der = [CertificateDer::from(chain.intermediate.encode())];

    // Valid exact DNS, case-insensitive DNS, single-label wildcard, IPv4, IPv6
    for name in [
        ServerName::try_from("app.example.com").unwrap(),
        ServerName::try_from("APP.EXAMPLE.COM").unwrap(),
        ServerName::try_from("foo.wild.example.com").unwrap(),
        ServerName::try_from("BAR.WILD.EXAMPLE.COM").unwrap(),
        ServerName::IpAddress(IpAddr::V4(Ipv4Addr::from([127, 0, 0, 1]))),
        ServerName::IpAddress(IpAddr::V6(localhost_v6)),
    ] {
        verifier
            .verify_server_cert(&leaf_der, &inter_der, &name, &[], now)
            .unwrap_or_else(|e| panic!("expected {name:?} to verify, got {e:?}"));
    }

    // Wrong DNS, apex vs wildcard, multi-level wildcard, wrong IPv4, wrong IPv6, IPv4-mapped IPv6
    let other_v6 = Ipv6Addr::from([0x2001u16, 0x0db8, 0, 0, 0, 0, 0, 1]);
    let v4_mapped_v6 = Ipv6Addr::from([0u16, 0, 0, 0, 0, 0xffff, 0x7f00, 0x0001]);
    for bad_name in [
        ServerName::try_from("other.example.com").unwrap(),
        ServerName::try_from("wild.example.com").unwrap(),
        ServerName::try_from("a.b.wild.example.com").unwrap(),
        ServerName::IpAddress(IpAddr::V4(Ipv4Addr::from([127, 0, 0, 2]))),
        ServerName::IpAddress(IpAddr::V6(other_v6)),
        ServerName::IpAddress(IpAddr::V6(v4_mapped_v6)),
    ] {
        let err = verifier
            .verify_server_cert(&leaf_der, &inter_der, &bad_name, &[], now)
            .unwrap_err();
        assert_eq!(
            err,
            Error::InvalidCertificate(CertificateError::NotValidForName),
            "expected NotValidForName for {bad_name:?}"
        );
    }

    // Partial-label wildcard `f*.example.com` must NOT match `foo.example.com`
    let partial_key = gen_ed25519(&mut rng);
    let partial_cert = issue_custom_leaf(
        &chain.intermediate,
        &chain.inter_key,
        &partial_key,
        LeafSpec {
            serial: vec![0x20],
            cn: "foo.example.com",
            not_before: time_before(),
            not_after: time_after(),
            sans: &[GeneralName::DnsName("f*.example.com".into())],
            eku_oids: &[oid::OID_KP_SERVER_AUTH],
        },
        &mut rng,
    );
    assert_eq!(
        verifier
            .verify_server_cert(
                &CertificateDer::from(partial_cert.encode()),
                &inter_der,
                &ServerName::try_from("foo.example.com").unwrap(),
                &[],
                now,
            )
            .unwrap_err(),
        Error::InvalidCertificate(CertificateError::NotValidForName)
    );

    // CN-only certificate with NO SAN extension must NOT match (no CN fallback!)
    let cn_only_key = gen_ed25519(&mut rng);
    let cn_only_cert = issue_custom_leaf(
        &chain.intermediate,
        &chain.inter_key,
        &cn_only_key,
        LeafSpec {
            serial: vec![0x21],
            cn: "cn-only.example.com",
            not_before: time_before(),
            not_after: time_after(),
            sans: &[],
            eku_oids: &[oid::OID_KP_SERVER_AUTH],
        },
        &mut rng,
    );
    assert_eq!(
        verifier
            .verify_server_cert(
                &CertificateDer::from(cn_only_cert.encode()),
                &inter_der,
                &ServerName::try_from("cn-only.example.com").unwrap(),
                &[],
                now,
            )
            .unwrap_err(),
        Error::InvalidCertificate(CertificateError::NotValidForName)
    );

    // Untrusted CA
    let untrusted_verifier = CrownServerCertVerifier::new(Store::new());
    assert_eq!(
        untrusted_verifier
            .verify_server_cert(
                &leaf_der,
                &inter_der,
                &ServerName::try_from("app.example.com").unwrap(),
                &[],
                now,
            )
            .unwrap_err(),
        Error::InvalidCertificate(CertificateError::UnknownIssuer)
    );

    // Expired certificate
    let expired_key = gen_ed25519(&mut rng);
    let expired_cert = issue_custom_leaf(
        &chain.intermediate,
        &chain.inter_key,
        &expired_key,
        LeafSpec {
            serial: vec![0x22],
            cn: "expired.example.com",
            not_before: Asn1Time::new(2025, 1, 1, 0, 0, 0, true).unwrap(),
            not_after: Asn1Time::new(2025, 6, 1, 0, 0, 0, true).unwrap(),
            sans: &[GeneralName::DnsName("expired.example.com".into())],
            eku_oids: &[oid::OID_KP_SERVER_AUTH],
        },
        &mut rng,
    );
    assert_eq!(
        verifier
            .verify_server_cert(
                &CertificateDer::from(expired_cert.encode()),
                &inter_der,
                &ServerName::try_from("expired.example.com").unwrap(),
                &[],
                now,
            )
            .unwrap_err(),
        Error::InvalidCertificate(CertificateError::Expired)
    );

    // Not-yet-valid certificate
    let future_key = gen_ed25519(&mut rng);
    let future_cert = issue_custom_leaf(
        &chain.intermediate,
        &chain.inter_key,
        &future_key,
        LeafSpec {
            serial: vec![0x23],
            cn: "future.example.com",
            not_before: Asn1Time::new(2030, 1, 1, 0, 0, 0, true).unwrap(),
            not_after: Asn1Time::new(2034, 1, 1, 0, 0, 0, true).unwrap(),
            sans: &[GeneralName::DnsName("future.example.com".into())],
            eku_oids: &[oid::OID_KP_SERVER_AUTH],
        },
        &mut rng,
    );
    assert_eq!(
        verifier
            .verify_server_cert(
                &CertificateDer::from(future_cert.encode()),
                &inter_der,
                &ServerName::try_from("future.example.com").unwrap(),
                &[],
                now,
            )
            .unwrap_err(),
        Error::InvalidCertificate(CertificateError::NotValidYet)
    );

    // Wrong EKU (clientAuth instead of serverAuth)
    let wrong_eku_key = gen_ed25519(&mut rng);
    let wrong_eku_cert = issue_custom_leaf(
        &chain.intermediate,
        &chain.inter_key,
        &wrong_eku_key,
        LeafSpec {
            serial: vec![0x24],
            cn: "wrong-eku.example.com",
            not_before: time_before(),
            not_after: time_after(),
            sans: &[GeneralName::DnsName("wrong-eku.example.com".into())],
            eku_oids: &[oid::OID_KP_CLIENT_AUTH],
        },
        &mut rng,
    );
    assert_eq!(
        verifier
            .verify_server_cert(
                &CertificateDer::from(wrong_eku_cert.encode()),
                &inter_der,
                &ServerName::try_from("wrong-eku.example.com").unwrap(),
                &[],
                now,
            )
            .unwrap_err(),
        Error::InvalidCertificate(CertificateError::InvalidPurpose)
    );

    // Revoked certificate via CRL (while a non-revoked cert under the same CRL succeeds)
    let crl = CertificateList::build(
        chain.intermediate.subject().clone(),
        time_before(),
        Some(time_after()),
        vec![RevokedCertificate::new(
            chain.leaf.serial_number().to_vec(),
            Asn1Time::new(2026, 1, 1, 0, 0, 0, true).unwrap(),
        )],
        vec![],
        chain.inter_key.sig_alg,
        &chain.inter_key.private,
        &mut rng,
    )
    .unwrap();
    let mut crl_store = chain.store();
    crl_store.add_crl(crl);
    let crl_verifier = CrownServerCertVerifier::new(crl_store);

    assert_eq!(
        crl_verifier
            .verify_server_cert(
                &leaf_der,
                &inter_der,
                &ServerName::try_from("app.example.com").unwrap(),
                &[],
                now,
            )
            .unwrap_err(),
        Error::InvalidCertificate(CertificateError::Revoked)
    );

    let good_sibling_key = gen_ed25519(&mut rng);
    let good_sibling = issue_custom_leaf(
        &chain.intermediate,
        &chain.inter_key,
        &good_sibling_key,
        LeafSpec {
            serial: vec![0x25],
            cn: "good.example.com",
            not_before: time_before(),
            not_after: time_after(),
            sans: &[GeneralName::DnsName("good.example.com".into())],
            eku_oids: &[oid::OID_KP_SERVER_AUTH],
        },
        &mut rng,
    );
    crl_verifier
        .verify_server_cert(
            &CertificateDer::from(good_sibling.encode()),
            &inter_der,
            &ServerName::try_from("good.example.com").unwrap(),
            &[],
            now,
        )
        .unwrap();

    // Expired CRL -> ExpiredRevocationList
    let expired_crl = CertificateList::build(
        chain.intermediate.subject().clone(),
        Asn1Time::new(2025, 1, 1, 0, 0, 0, true).unwrap(),
        Some(Asn1Time::new(2026, 1, 1, 0, 0, 0, true).unwrap()),
        vec![],
        vec![],
        chain.inter_key.sig_alg,
        &chain.inter_key.private,
        &mut rng,
    )
    .unwrap();
    let mut expired_crl_store = chain.store();
    expired_crl_store.add_crl(expired_crl);
    let expired_crl_verifier = CrownServerCertVerifier::new(expired_crl_store);
    assert_eq!(
        expired_crl_verifier
            .verify_server_cert(
                &leaf_der,
                &inter_der,
                &ServerName::try_from("app.example.com").unwrap(),
                &[],
                now,
            )
            .unwrap_err(),
        Error::InvalidCertificate(CertificateError::ExpiredRevocationList)
    );

    // Forged CRL signature (signed by wrong key) -> InvalidCertRevocationList(BadSignature)
    let rogue_key = gen_ecdsa(CurveId::P256, &mut rng);
    let forged_crl = CertificateList::build(
        chain.intermediate.subject().clone(),
        time_before(),
        Some(time_after()),
        vec![],
        vec![],
        rogue_key.sig_alg,
        &rogue_key.private,
        &mut rng,
    )
    .unwrap();
    let mut forged_crl_store = chain.store();
    forged_crl_store.add_crl(forged_crl);
    let forged_crl_verifier = CrownServerCertVerifier::new(forged_crl_store);
    assert_eq!(
        forged_crl_verifier
            .verify_server_cert(
                &leaf_der,
                &inter_der,
                &ServerName::try_from("app.example.com").unwrap(),
                &[],
                now,
            )
            .unwrap_err(),
        Error::InvalidCertRevocationList(CertRevocationListError::BadSignature)
    );

    // Missing intermediate -> UnknownIssuer
    assert_eq!(
        verifier
            .verify_server_cert(
                &leaf_der,
                &[],
                &ServerName::try_from("app.example.com").unwrap(),
                &[],
                now,
            )
            .unwrap_err(),
        Error::InvalidCertificate(CertificateError::UnknownIssuer)
    );

    // Tampered leaf certificate signature must fail with BadSignature, not UnknownIssuer.
    let mut tampered_leaf_der = chain.leaf.encode();
    *tampered_leaf_der.last_mut().unwrap() ^= 0x01;
    assert_eq!(
        verifier
            .verify_server_cert(
                &CertificateDer::from(tampered_leaf_der),
                &inter_der,
                &ServerName::try_from("app.example.com").unwrap(),
                &[],
                now,
            )
            .unwrap_err(),
        Error::InvalidCertificate(CertificateError::BadSignature)
    );

    // Non-CA intermediate (BasicConstraints ca=false) -> InvalidPurpose
    let non_ca_inter_key = gen_ecdsa(CurveId::P256, &mut rng);
    let non_ca_inter = CertificateBuilder::new(
        Name::from_common_name("Non-CA Intermediate"),
        non_ca_inter_key.spki(),
        chain.ca_key.sig_alg,
    )
    .serial(vec![0x50])
    .validity(time_before(), time_after())
    .issuer(chain.ca.subject().clone())
    .extension(ext_basic_constraints(false, None))
    .sign(&chain.ca_key.private, &mut rng)
    .unwrap();
    let leaf_under_non_ca_key = gen_ed25519(&mut rng);
    let leaf_under_non_ca = issue_custom_leaf(
        &non_ca_inter,
        &non_ca_inter_key,
        &leaf_under_non_ca_key,
        LeafSpec {
            serial: vec![0x51],
            cn: "nonca.example.com",
            not_before: time_before(),
            not_after: time_after(),
            sans: &[GeneralName::DnsName("nonca.example.com".into())],
            eku_oids: &[oid::OID_KP_SERVER_AUTH],
        },
        &mut rng,
    );
    assert_eq!(
        verifier
            .verify_server_cert(
                &CertificateDer::from(leaf_under_non_ca.encode()),
                &[CertificateDer::from(non_ca_inter.encode())],
                &ServerName::try_from("nonca.example.com").unwrap(),
                &[],
                now,
            )
            .unwrap_err(),
        Error::InvalidCertificate(CertificateError::InvalidPurpose)
    );

    // Weak 1024-bit RSA leaf key violates chain key policy -> BadSignature
    let weak_rsa = RsaPrivateKey::generate(1024, 65537, &mut rng).unwrap();
    let weak_leaf_key = GeneratedKey {
        private: PrivateKey::Rsa(weak_rsa),
        pkcs8_der: Vec::new(),
        #[cfg(feature = "std")]
        alt_der: None,
        sig_alg: SignatureAlgorithm::RsaPkcs1v15(Hash::Sha256),
    };
    let weak_leaf = issue_custom_leaf(
        &chain.intermediate,
        &chain.inter_key,
        &weak_leaf_key,
        LeafSpec {
            serial: vec![0x52],
            cn: "weak-rsa.example.com",
            not_before: time_before(),
            not_after: time_after(),
            sans: &[GeneralName::DnsName("weak-rsa.example.com".into())],
            eku_oids: &[oid::OID_KP_SERVER_AUTH],
        },
        &mut rng,
    );
    assert_eq!(
        verifier
            .verify_server_cert(
                &CertificateDer::from(weak_leaf.encode()),
                &inter_der,
                &ServerName::try_from("weak-rsa.example.com").unwrap(),
                &[],
                now,
            )
            .unwrap_err(),
        Error::InvalidCertificate(CertificateError::BadSignature)
    );

    // Oversized RSA modulus (> 16384 bits) is rejected right at `RsaPublicKey::from_components`,
    // and a 16384-bit modulus (2048 bytes, accepted by `crown::rsa` but above TLS MAX_RSA_BITS = 8192)
    // on an untrusted intermediate or leaf MUST be rejected BEFORE `verify_certificate`
    // runs any modular exponentiation.
    {
        let mut beyond_cap = vec![0x81u8; 2_049];
        beyond_cap[0] = 0x80;
        beyond_cap[2_048] |= 0x01;
        assert!(
            crown::rsa::RsaPublicKey::from_components(&beyond_cap, &[0x01, 0x00, 0x01]).is_err()
        );

        let mut huge_modulus = vec![0x81u8; 2_048];
        huge_modulus[0] = 0x80;
        huge_modulus[2_047] |= 0x01;
        let huge_rsa_pub =
            crown::rsa::RsaPublicKey::from_components(&huge_modulus, &[0x01, 0x00, 0x01]).unwrap();
        let huge_spki =
            SubjectPublicKeyInfo::from_public_key(&crown::x509::PublicKey::Rsa(huge_rsa_pub))
                .unwrap();

        let huge_inter = CertificateBuilder::new(
            Name::from_common_name("Huge RSA Inter"),
            huge_spki.clone(),
            chain.ca_key.sig_alg,
        )
        .serial(vec![0x61])
        .validity(time_before(), time_after())
        .issuer(chain.ca.subject().clone())
        .extension(ext_basic_constraints(true, None))
        .extension(ext_key_usage(KeyUsage {
            key_cert_sign: true,
            crl_sign: true,
            ..Default::default()
        }))
        .sign(&chain.ca_key.private, &mut rng)
        .unwrap();

        // 1. Leaf with 16,384-bit RSA SPKI: rejected immediately by pre-verify policy even
        //    with an empty root store (proving key policy fires BEFORE chain building/verify).
        let huge_leaf = CertificateBuilder::new(
            Name::from_common_name("huge-rsa.example.com"),
            huge_spki,
            chain.inter_key.sig_alg,
        )
        .serial(vec![0x62])
        .validity(time_before(), time_after())
        .issuer(chain.intermediate.subject().clone())
        .extension(ext_basic_constraints(false, None))
        .extension(ext_san(&[GeneralName::DnsName(
            "huge-rsa.example.com".into(),
        )]))
        .extension(ext_eku(&[oid::OID_KP_SERVER_AUTH]))
        .sign(&chain.inter_key.private, &mut rng)
        .unwrap();

        // 2. Leaf whose issuer is `huge_inter` with an RSA-SHA256 signature: if
        //    `verify_certificate` ran before key policy, verifying its signature against
        //    `huge_inter`'s 16,384-bit modulus would attempt an expensive modexp.
        let leaf_under_huge_inter = CertificateBuilder::new(
            Name::from_common_name("under-huge.example.com"),
            gen_ed25519(&mut rng).spki(),
            SignatureAlgorithm::RsaPkcs1v15(Hash::Sha256),
        )
        .serial(vec![0x63])
        .validity(time_before(), time_after())
        .issuer(huge_inter.subject().clone())
        .extension(ext_basic_constraints(false, None))
        .extension(ext_san(&[GeneralName::DnsName(
            "under-huge.example.com".into(),
        )]))
        .extension(ext_eku(&[oid::OID_KP_SERVER_AUTH, oid::OID_KP_CLIENT_AUTH]))
        .sign(&weak_leaf_key.private, &mut rng)
        .unwrap();

        let empty_verifier = CrownServerCertVerifier::new(Store::new());
        assert_eq!(
            empty_verifier
                .verify_server_cert(
                    &CertificateDer::from(huge_leaf.encode()),
                    &[],
                    &ServerName::try_from("huge-rsa.example.com").unwrap(),
                    &[],
                    now,
                )
                .unwrap_err(),
            Error::InvalidCertificate(CertificateError::BadSignature)
        );
        // Testing against EMPTY root stores distinguishes pre-verify policy
        // (`BadSignature`) from chain building (`UnknownIssuer`) and proves
        // oversized untrusted intermediates are rejected BEFORE verify_certificate.
        let empty_client_verifier = CrownClientCertVerifier::new(Store::new());
        assert_eq!(
            empty_verifier
                .verify_server_cert(
                    &CertificateDer::from(leaf_under_huge_inter.encode()),
                    &[CertificateDer::from(huge_inter.encode())],
                    &ServerName::try_from("under-huge.example.com").unwrap(),
                    &[],
                    now,
                )
                .unwrap_err(),
            Error::InvalidCertificate(CertificateError::BadSignature)
        );
        assert_eq!(
            empty_client_verifier
                .verify_client_cert(
                    &CertificateDer::from(leaf_under_huge_inter.encode()),
                    &[CertificateDer::from(huge_inter.encode())],
                    now,
                )
                .unwrap_err(),
            Error::InvalidCertificate(CertificateError::BadSignature)
        );
        assert_eq!(
            verifier
                .verify_server_cert(
                    &CertificateDer::from(leaf_under_huge_inter.encode()),
                    &[CertificateDer::from(huge_inter.encode())],
                    &ServerName::try_from("under-huge.example.com").unwrap(),
                    &[],
                    now,
                )
                .unwrap_err(),
            Error::InvalidCertificate(CertificateError::BadSignature)
        );
        let client_verifier = CrownClientCertVerifier::new(chain.store());
        assert_eq!(
            client_verifier
                .verify_client_cert(
                    &CertificateDer::from(leaf_under_huge_inter.encode()),
                    &[CertificateDer::from(huge_inter.encode())],
                    now,
                )
                .unwrap_err(),
            Error::InvalidCertificate(CertificateError::BadSignature)
        );
    }

    // Weak signature algorithms (SHA-1) in non-anchor certificates MUST be rejected,
    // while a self-signed SHA-1 trust anchor with SHA-256 intermediate + leaf is accepted.
    {
        let sha1_ca_key = gen_ecdsa(CurveId::P256, &mut rng);
        let sha1_inter_key = gen_ecdsa(CurveId::P256, &mut rng);
        let sha1_leaf_key = gen_ecdsa(CurveId::P256, &mut rng);

        // Self-signed trust anchor using SHA-1.
        let sha1_root = CertificateBuilder::new(
            Name::from_common_name("Legacy SHA-1 Root CA"),
            sha1_ca_key.spki(),
            SignatureAlgorithm::Ecdsa(Hash::Sha1),
        )
        .serial(vec![0x71])
        .validity(time_before(), time_after())
        .issuer(Name::from_common_name("Legacy SHA-1 Root CA"))
        .extension(ext_basic_constraints(true, None))
        .extension(ext_key_usage(KeyUsage {
            key_cert_sign: true,
            crl_sign: true,
            ..Default::default()
        }))
        .sign(&sha1_ca_key.private, &mut rng)
        .unwrap();

        let sha256_inter = CertificateBuilder::new(
            Name::from_common_name("SHA-256 Inter"),
            sha1_inter_key.spki(),
            SignatureAlgorithm::Ecdsa(Hash::Sha256),
        )
        .serial(vec![0x72])
        .validity(time_before(), time_after())
        .issuer(sha1_root.subject().clone())
        .extension(ext_basic_constraints(true, None))
        .extension(ext_key_usage(KeyUsage {
            key_cert_sign: true,
            crl_sign: true,
            ..Default::default()
        }))
        .sign(&sha1_ca_key.private, &mut rng)
        .unwrap();

        let sha1_inter = CertificateBuilder::new(
            Name::from_common_name("SHA-1 Inter"),
            sha1_inter_key.spki(),
            SignatureAlgorithm::Ecdsa(Hash::Sha1),
        )
        .serial(vec![0x73])
        .validity(time_before(), time_after())
        .issuer(sha1_root.subject().clone())
        .extension(ext_basic_constraints(true, None))
        .extension(ext_key_usage(KeyUsage {
            key_cert_sign: true,
            crl_sign: true,
            ..Default::default()
        }))
        .sign(&sha1_ca_key.private, &mut rng)
        .unwrap();

        let sha256_leaf = CertificateBuilder::new(
            Name::from_common_name("sha-policy.example.com"),
            sha1_leaf_key.spki(),
            SignatureAlgorithm::Ecdsa(Hash::Sha256),
        )
        .serial(vec![0x74])
        .validity(time_before(), time_after())
        .issuer(sha256_inter.subject().clone())
        .extension(ext_basic_constraints(false, None))
        .extension(ext_key_usage(KeyUsage {
            digital_signature: true,
            ..Default::default()
        }))
        .extension(ext_san(&[GeneralName::DnsName(
            "sha-policy.example.com".into(),
        )]))
        .extension(ext_eku(&[oid::OID_KP_SERVER_AUTH, oid::OID_KP_CLIENT_AUTH]))
        .sign(&sha1_inter_key.private, &mut rng)
        .unwrap();

        let sha1_leaf = CertificateBuilder::new(
            Name::from_common_name("sha-policy.example.com"),
            sha1_leaf_key.spki(),
            SignatureAlgorithm::Ecdsa(Hash::Sha1),
        )
        .serial(vec![0x75])
        .validity(time_before(), time_after())
        .issuer(sha256_inter.subject().clone())
        .extension(ext_basic_constraints(false, None))
        .extension(ext_key_usage(KeyUsage {
            digital_signature: true,
            ..Default::default()
        }))
        .extension(ext_san(&[GeneralName::DnsName(
            "sha-policy.example.com".into(),
        )]))
        .extension(ext_eku(&[oid::OID_KP_SERVER_AUTH, oid::OID_KP_CLIENT_AUTH]))
        .sign(&sha1_inter_key.private, &mut rng)
        .unwrap();

        let sha256_leaf_under_sha1_inter = CertificateBuilder::new(
            Name::from_common_name("sha-policy.example.com"),
            sha1_leaf_key.spki(),
            SignatureAlgorithm::Ecdsa(Hash::Sha256),
        )
        .serial(vec![0x76])
        .validity(time_before(), time_after())
        .issuer(sha1_inter.subject().clone())
        .extension(ext_basic_constraints(false, None))
        .extension(ext_key_usage(KeyUsage {
            digital_signature: true,
            ..Default::default()
        }))
        .extension(ext_san(&[GeneralName::DnsName(
            "sha-policy.example.com".into(),
        )]))
        .extension(ext_eku(&[oid::OID_KP_SERVER_AUTH, oid::OID_KP_CLIENT_AUTH]))
        .sign(&sha1_inter_key.private, &mut rng)
        .unwrap();

        let mut sha1_store = Store::new();
        sha1_store.add_trusted_certificate(sha1_root);
        let srv_verifier = CrownServerCertVerifier::new(sha1_store.clone());
        let cli_verifier = CrownClientCertVerifier::new(sha1_store);
        let name = ServerName::try_from("sha-policy.example.com").unwrap();

        // Self-signed SHA-1 root + SHA-256 inter + SHA-256 leaf -> ACCEPTED
        // by both server and client verifiers.
        srv_verifier
            .verify_server_cert(
                &CertificateDer::from(sha256_leaf.encode()),
                &[CertificateDer::from(sha256_inter.encode())],
                &name,
                &[],
                now,
            )
            .expect("SHA-1 self-signed root anchor with SHA-256 chain should succeed");
        cli_verifier
            .verify_client_cert(
                &CertificateDer::from(sha256_leaf.encode()),
                &[CertificateDer::from(sha256_inter.encode())],
                now,
            )
            .expect("SHA-1 self-signed root anchor with SHA-256 client chain should succeed");

        // SHA-1 leaf -> REJECTED by both server and client verifiers.
        assert_eq!(
            srv_verifier
                .verify_server_cert(
                    &CertificateDer::from(sha1_leaf.encode()),
                    &[CertificateDer::from(sha256_inter.encode())],
                    &name,
                    &[],
                    now,
                )
                .unwrap_err(),
            Error::InvalidCertificate(CertificateError::BadSignature)
        );
        assert_eq!(
            cli_verifier
                .verify_client_cert(
                    &CertificateDer::from(sha1_leaf.encode()),
                    &[CertificateDer::from(sha256_inter.encode())],
                    now,
                )
                .unwrap_err(),
            Error::InvalidCertificate(CertificateError::BadSignature)
        );

        // SHA-1 intermediate -> REJECTED by both server and client verifiers.
        assert_eq!(
            srv_verifier
                .verify_server_cert(
                    &CertificateDer::from(sha256_leaf_under_sha1_inter.encode()),
                    &[CertificateDer::from(sha1_inter.encode())],
                    &name,
                    &[],
                    now,
                )
                .unwrap_err(),
            Error::InvalidCertificate(CertificateError::BadSignature)
        );
        assert_eq!(
            cli_verifier
                .verify_client_cert(
                    &CertificateDer::from(sha256_leaf_under_sha1_inter.encode()),
                    &[CertificateDer::from(sha1_inter.encode())],
                    now,
                )
                .unwrap_err(),
            Error::InvalidCertificate(CertificateError::BadSignature)
        );
    }

    // Exact validity boundaries around [2025-01-01T00:00:00Z, 2035-01-01T00:00:00Z]
    const NOT_BEFORE_SECS: u64 = 1_735_689_600;
    const NOT_AFTER_SECS: u64 = 2_051_222_400;
    let name_ok = ServerName::try_from("app.example.com").unwrap();
    assert_eq!(
        verifier
            .verify_server_cert(
                &leaf_der,
                &inter_der,
                &name_ok,
                &[],
                UnixTime::since_unix_epoch(core::time::Duration::from_secs(NOT_BEFORE_SECS - 1)),
            )
            .unwrap_err(),
        Error::InvalidCertificate(CertificateError::NotValidYet)
    );
    verifier
        .verify_server_cert(
            &leaf_der,
            &inter_der,
            &name_ok,
            &[],
            UnixTime::since_unix_epoch(core::time::Duration::from_secs(NOT_BEFORE_SECS)),
        )
        .unwrap();
    verifier
        .verify_server_cert(
            &leaf_der,
            &inter_der,
            &name_ok,
            &[],
            UnixTime::since_unix_epoch(core::time::Duration::from_secs(NOT_AFTER_SECS)),
        )
        .unwrap();
    assert_eq!(
        verifier
            .verify_server_cert(
                &leaf_der,
                &inter_der,
                &name_ok,
                &[],
                UnixTime::since_unix_epoch(core::time::Duration::from_secs(NOT_AFTER_SECS + 1)),
            )
            .unwrap_err(),
        Error::InvalidCertificate(CertificateError::Expired)
    );

    // Empty and malformed DER rejected as BadEncoding
    assert_eq!(
        verifier
            .verify_server_cert(
                &CertificateDer::from(Vec::new()),
                &[],
                &ServerName::try_from("app.example.com").unwrap(),
                &[],
                now,
            )
            .unwrap_err(),
        Error::InvalidCertificate(CertificateError::BadEncoding)
    );
    assert_eq!(
        verifier
            .verify_server_cert(
                &CertificateDer::from(vec![0xde, 0xad, 0xbe, 0xef]),
                &[],
                &ServerName::try_from("app.example.com").unwrap(),
                &[],
                now,
            )
            .unwrap_err(),
        Error::InvalidCertificate(CertificateError::BadEncoding)
    );
    assert_eq!(
        verifier
            .verify_server_cert(
                &leaf_der,
                &[CertificateDer::from(vec![0xff, 0x00])],
                &ServerName::try_from("app.example.com").unwrap(),
                &[],
                now,
            )
            .unwrap_err(),
        Error::InvalidCertificate(CertificateError::BadEncoding)
    );
}

#[test]
fn client_verifier_root_hints_and_eku_check() {
    let mut rng = TestRng::seeded(0x0003_0001);
    let ca_key = gen_ed25519(&mut rng);
    let inter_key = gen_ecdsa(CurveId::P256, &mut rng);
    let leaf_key = gen_ed25519(&mut rng);
    let chain = TestChain::build_with_keys(
        ca_key,
        inter_key,
        leaf_key,
        &[],
        &[oid::OID_KP_CLIENT_AUTH],
        &mut rng,
    );
    let verifier = CrownClientCertVerifier::new(chain.store());
    assert!(verifier.offer_client_auth());
    assert!(verifier.client_auth_mandatory());
    assert_eq!(verifier.root_hint_subjects().len(), 1);
    assert_eq!(
        verifier.root_hint_subjects()[0].as_ref(),
        chain.ca.subject().encode().as_slice()
    );

    let now = UnixTime::since_unix_epoch(core::time::Duration::from_secs(VALID_NOW_UNIX));
    verifier
        .verify_client_cert(
            &CertificateDer::from(chain.leaf.encode()),
            &[CertificateDer::from(chain.intermediate.encode())],
            now,
        )
        .unwrap();

    // Server-only EKU must be rejected for client auth
    let server_only_key = gen_ed25519(&mut rng);
    let server_only_cert = issue_custom_leaf(
        &chain.intermediate,
        &chain.inter_key,
        &server_only_key,
        LeafSpec {
            serial: vec![0x30],
            cn: "server-only",
            not_before: time_before(),
            not_after: time_after(),
            sans: &[],
            eku_oids: &[oid::OID_KP_SERVER_AUTH],
        },
        &mut rng,
    );
    assert_eq!(
        verifier
            .verify_client_cert(
                &CertificateDer::from(server_only_cert.encode()),
                &[CertificateDer::from(chain.intermediate.encode())],
                now,
            )
            .unwrap_err(),
        Error::InvalidCertificate(CertificateError::InvalidPurpose)
    );
}

// Full std buffered TLS 1.3 & TLS 1.2 end-to-end handshake tests.

#[cfg(feature = "std")]
mod std_handshakes {
    use std::io::{Read, Write};

    use crown_rustls::cipher_suite;
    use rustls::{
        CipherSuite, ClientConnection, HandshakeKind, RootCertStore, ServerConnection,
        SupportedCipherSuite, SupportedProtocolVersion,
    };

    use super::*;

    fn transfer(src: &mut impl WriteTls, dst: &mut impl ReadTls) -> Result<usize, Error> {
        let mut wire = Vec::new();
        src.write_tls_into(&mut wire);
        if wire.is_empty() {
            return Ok(0);
        }
        let mut cursor = wire.as_slice();
        while !cursor.is_empty() {
            let n = dst.read_tls_from(&mut cursor);
            dst.process_new()?;
            if n == 0 {
                break;
            }
        }
        Ok(wire.len())
    }

    trait WriteTls {
        fn write_tls_into(&mut self, buf: &mut Vec<u8>);
    }

    trait ReadTls {
        fn read_tls_from(&mut self, buf: &mut &[u8]) -> usize;
        fn process_new(&mut self) -> Result<(), Error>;
    }

    impl WriteTls for ClientConnection {
        fn write_tls_into(&mut self, buf: &mut Vec<u8>) {
            while self.wants_write() {
                self.write_tls(buf).unwrap();
            }
        }
    }

    impl ReadTls for ClientConnection {
        fn read_tls_from(&mut self, buf: &mut &[u8]) -> usize {
            self.read_tls(buf).unwrap()
        }

        fn process_new(&mut self) -> Result<(), Error> {
            self.process_new_packets().map(|_| ())
        }
    }

    impl WriteTls for ServerConnection {
        fn write_tls_into(&mut self, buf: &mut Vec<u8>) {
            while self.wants_write() {
                self.write_tls(buf).unwrap();
            }
        }
    }

    impl ReadTls for ServerConnection {
        fn read_tls_from(&mut self, buf: &mut &[u8]) -> usize {
            self.read_tls(buf).unwrap()
        }

        fn process_new(&mut self) -> Result<(), Error> {
            self.process_new_packets().map(|_| ())
        }
    }

    fn complete_handshake(
        client: &mut ClientConnection,
        server: &mut ServerConnection,
    ) -> Result<(), Error> {
        for _ in 0..32 {
            let c_bytes = transfer(client, server)?;
            let s_bytes = transfer(server, client)?;
            if !client.is_handshaking() && !server.is_handshaking() && c_bytes == 0 && s_bytes == 0
            {
                return Ok(());
            }
        }
        panic!("handshake did not converge");
    }

    fn assert_bidirectional_app_data(client: &mut ClientConnection, server: &mut ServerConnection) {
        let client_msg = b"hello from crown-rustls client -> server (encrypted)";
        let server_msg = b"hello from crown-rustls server -> client (encrypted)";

        client.writer().write_all(client_msg).unwrap();
        transfer(client, server).unwrap();
        let mut received_on_server = vec![0u8; client_msg.len()];
        server.reader().read_exact(&mut received_on_server).unwrap();
        assert_eq!(received_on_server.as_slice(), client_msg);

        server.writer().write_all(server_msg).unwrap();
        transfer(server, client).unwrap();
        let mut received_on_client = vec![0u8; server_msg.len()];
        client.reader().read_exact(&mut received_on_client).unwrap();
        assert_eq!(received_on_client.as_slice(), server_msg);
    }

    fn run_handshake(
        client_provider: CryptoProvider,
        server_provider: CryptoProvider,
        versions: &[&'static SupportedProtocolVersion],
        chain: &TestChain,
        server_key: PrivateKeyDer<'static>,
        server_name: ServerName<'static>,
    ) -> Result<(ClientConnection, ServerConnection), Error> {
        let verifier = Arc::new(CrownServerCertVerifier::new(chain.store()));
        let server_cfg = Arc::new(
            ServerConfig::builder_with_details(
                Arc::new(server_provider),
                fixed_time(VALID_NOW_UNIX),
            )
            .with_protocol_versions(versions)
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(chain.server_cert_chain(), server_key)
            .unwrap(),
        );
        let client_cfg = Arc::new(
            ClientConfig::builder_with_details(
                Arc::new(client_provider),
                fixed_time(VALID_NOW_UNIX),
            )
            .with_protocol_versions(versions)
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth(),
        );

        let mut client = ClientConnection::new(client_cfg, server_name).unwrap();
        let mut server = ServerConnection::new(server_cfg).unwrap();
        complete_handshake(&mut client, &mut server)?;
        assert_bidirectional_app_data(&mut client, &mut server);
        Ok((client, server))
    }

    #[test]
    fn tls13_all_cipher_suites_and_default_x25519mlkem768() {
        let mut rng = TestRng::seeded(0x0004_0001);
        let leaf_key = gen_ed25519(&mut rng);
        let chain = TestChain::build(
            leaf_key,
            &[GeneralName::DnsName("suites.example.com".into())],
            &mut rng,
        );
        let suites: &[(SupportedCipherSuite, CipherSuite)] = &[
            (
                cipher_suite::TLS13_AES_256_GCM_SHA384,
                CipherSuite::TLS13_AES_256_GCM_SHA384,
            ),
            (
                cipher_suite::TLS13_AES_128_GCM_SHA256,
                CipherSuite::TLS13_AES_128_GCM_SHA256,
            ),
            (
                cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
                CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
            ),
        ];

        for &(suite, expected_id) in suites {
            let mut provider = default_provider();
            provider.cipher_suites = vec![suite];

            let (client, server) = run_handshake(
                provider.clone(),
                provider,
                &[&version::TLS13],
                &chain,
                chain.leaf_key.pkcs8(),
                ServerName::try_from("suites.example.com").unwrap(),
            )
            .unwrap();

            assert_eq!(client.protocol_version(), Some(ProtocolVersion::TLSv1_3));
            assert_eq!(server.protocol_version(), Some(ProtocolVersion::TLSv1_3));
            assert_eq!(
                client.negotiated_cipher_suite().map(|s| s.suite()),
                Some(expected_id)
            );
            assert_eq!(
                client.negotiated_key_exchange_group().map(|g| g.name()),
                Some(NamedGroup::X25519MLKEM768)
            );
        }
    }

    #[test]
    fn tls13_all_kx_groups_and_classical_fallback() {
        let mut rng = TestRng::seeded(0x0005_0001);
        let leaf_key = gen_ecdsa(CurveId::P256, &mut rng);
        let chain = TestChain::build(
            leaf_key,
            &[GeneralName::DnsName("kx.example.com".into())],
            &mut rng,
        );

        let groups = [
            (kx_group::X25519MLKEM768, NamedGroup::X25519MLKEM768),
            (kx_group::SECP256R1MLKEM768, NamedGroup::secp256r1MLKEM768),
            (kx_group::SECP384R1MLKEM1024, NamedGroup::secp384r1MLKEM1024),
            (kx_group::X25519, NamedGroup::X25519),
            (kx_group::SECP256R1, NamedGroup::secp256r1),
            (kx_group::SECP384R1, NamedGroup::secp384r1),
            (kx_group::MLKEM768, NamedGroup::MLKEM768),
            (kx_group::MLKEM1024, NamedGroup::MLKEM1024),
        ];

        for (group, expected_name) in groups {
            let mut provider = default_provider();
            provider.kx_groups = vec![group];

            let (client, server) = run_handshake(
                provider.clone(),
                provider,
                &[&version::TLS13],
                &chain,
                chain.leaf_key.pkcs8(),
                ServerName::try_from("kx.example.com").unwrap(),
            )
            .unwrap();

            assert_eq!(
                client.negotiated_key_exchange_group().map(|g| g.name()),
                Some(expected_name)
            );
            assert_eq!(
                server.negotiated_key_exchange_group().map(|g| g.name()),
                Some(expected_name)
            );
        }

        // Classical fallback: client offers default groups (X25519MLKEM768 first + X25519),
        // server only enables X25519 -> completes in 1-RTT without HelloRetryRequest!
        let client_provider = default_provider();
        let mut server_provider = default_provider();
        server_provider.kx_groups = vec![kx_group::X25519];

        let (client, server) = run_handshake(
            client_provider,
            server_provider,
            &[&version::TLS13],
            &chain,
            chain.leaf_key.pkcs8(),
            ServerName::try_from("kx.example.com").unwrap(),
        )
        .unwrap();

        assert_eq!(
            client.negotiated_key_exchange_group().map(|g| g.name()),
            Some(NamedGroup::X25519)
        );
        assert_eq!(client.handshake_kind(), Some(HandshakeKind::Full));
        assert_eq!(server.handshake_kind(), Some(HandshakeKind::Full));

        // HelloRetryRequest: default client sends X25519MLKEM768 + X25519 shares,
        // server only enables SECP384R1 -> completes via HelloRetryRequest.
        let mut hrr_server_provider = default_provider();
        hrr_server_provider.kx_groups = vec![kx_group::SECP384R1];
        let (client, server) = run_handshake(
            default_provider(),
            hrr_server_provider,
            &[&version::TLS13],
            &chain,
            chain.leaf_key.pkcs8(),
            ServerName::try_from("kx.example.com").unwrap(),
        )
        .unwrap();
        assert_eq!(
            client.negotiated_key_exchange_group().map(|g| g.name()),
            Some(NamedGroup::secp384r1)
        );
        assert_eq!(
            client.handshake_kind(),
            Some(HandshakeKind::FullWithHelloRetryRequest)
        );
        assert_eq!(
            server.handshake_kind(),
            Some(HandshakeKind::FullWithHelloRetryRequest)
        );

        // Disjoint KX groups -> PeerIncompatible::NoKxGroupsInCommon.
        let mut client_only_x25519 = default_provider();
        client_only_x25519.kx_groups = vec![kx_group::X25519];
        let mut server_only_p384 = default_provider();
        server_only_p384.kx_groups = vec![kx_group::SECP384R1];
        assert_eq!(
            run_handshake(
                client_only_x25519,
                server_only_p384,
                &[&version::TLS13],
                &chain,
                chain.leaf_key.pkcs8(),
                ServerName::try_from("kx.example.com").unwrap(),
            )
            .unwrap_err(),
            Error::PeerIncompatible(PeerIncompatible::NoKxGroupsInCommon)
        );
    }

    #[test]
    fn tls13_server_auth_all_key_types_and_der_formats() {
        let mut rng = TestRng::seeded(0x0006_0001);
        let rsa = shared_rsa2048();
        let rsa_key = GeneratedKey {
            private: rsa.private.clone(),
            pkcs8_der: rsa.pkcs8_der.clone(),
            alt_der: rsa.alt_der.as_ref().map(|a| match a {
                AltKeyDer::Pkcs1(b) => AltKeyDer::Pkcs1(b.clone()),
                AltKeyDer::Sec1(b) => AltKeyDer::Sec1(b.clone()),
            }),
            sig_alg: rsa.sig_alg,
        };

        let keys = [
            ("ed25519", gen_ed25519(&mut rng)),
            ("ecdsa-p256", gen_ecdsa(CurveId::P256, &mut rng)),
            ("ecdsa-p384", gen_ecdsa(CurveId::P384, &mut rng)),
            ("ecdsa-p521", gen_ecdsa(CurveId::P521, &mut rng)),
            ("rsa-2048", rsa_key),
            ("ml-dsa-65", gen_ml_dsa_65(&mut rng)),
        ];

        for (label, key) in keys {
            let chain = TestChain::build(
                key,
                &[GeneralName::DnsName("auth.example.com".into())],
                &mut rng,
            );

            // PKCS#8 format
            run_handshake(
                default_provider(),
                default_provider(),
                &[&version::TLS13],
                &chain,
                chain.leaf_key.pkcs8(),
                ServerName::try_from("auth.example.com").unwrap(),
            )
            .unwrap_or_else(|e| panic!("PKCS#8 handshake failed for {label}: {e:?}"));

            // Alternate format (SEC1 for ECDSA, PKCS#1 for RSA)
            if let Some(alt_der) = chain.leaf_key.alt() {
                run_handshake(
                    default_provider(),
                    default_provider(),
                    &[&version::TLS13],
                    &chain,
                    alt_der,
                    ServerName::try_from("auth.example.com").unwrap(),
                )
                .unwrap_or_else(|e| panic!("alternate DER handshake failed for {label}: {e:?}"));
            }
        }
    }

    #[test]
    fn webpki_server_verifier_interop_with_crown_provider() {
        let mut rng = TestRng::seeded(0x0007_0001);
        let rsa = shared_rsa2048();
        let rsa_key = GeneratedKey {
            private: rsa.private.clone(),
            pkcs8_der: rsa.pkcs8_der.clone(),
            alt_der: None,
            sig_alg: rsa.sig_alg,
        };

        for key in [
            gen_ed25519(&mut rng),
            gen_ecdsa(CurveId::P256, &mut rng),
            gen_ecdsa(CurveId::P384, &mut rng),
            rsa_key,
        ] {
            let chain = TestChain::build(
                key,
                &[GeneralName::DnsName("webpki.example.com".into())],
                &mut rng,
            );
            let mut roots = RootCertStore::empty();
            roots.add(CertificateDer::from(chain.ca.encode())).unwrap();

            let provider = Arc::new(default_provider());
            let server_cfg = Arc::new(
                ServerConfig::builder_with_details(provider.clone(), fixed_time(VALID_NOW_UNIX))
                    .with_protocol_versions(&[&version::TLS13])
                    .unwrap()
                    .with_no_client_auth()
                    .with_single_cert(chain.server_cert_chain(), chain.leaf_key.pkcs8())
                    .unwrap(),
            );
            let client_cfg = Arc::new(
                ClientConfig::builder_with_details(provider, fixed_time(VALID_NOW_UNIX))
                    .with_protocol_versions(&[&version::TLS13])
                    .unwrap()
                    .with_root_certificates(roots)
                    .with_no_client_auth(),
            );

            let mut client = ClientConnection::new(
                client_cfg,
                ServerName::try_from("webpki.example.com").unwrap(),
            )
            .unwrap();
            let mut server = ServerConnection::new(server_cfg).unwrap();
            complete_handshake(&mut client, &mut server).unwrap();
            assert_bidirectional_app_data(&mut client, &mut server);
        }
    }

    #[test]
    fn mtls_required_optional_and_untrusted_client_auth() {
        let mut rng = TestRng::seeded(0x0008_0001);
        let srv_leaf = gen_ecdsa(CurveId::P256, &mut rng);
        let server_chain = TestChain::build(
            srv_leaf,
            &[GeneralName::DnsName("mtls.example.com".into())],
            &mut rng,
        );
        let cli_ca = gen_ed25519(&mut rng);
        let cli_inter = gen_ecdsa(CurveId::P256, &mut rng);
        let cli_leaf = gen_ecdsa(CurveId::P384, &mut rng);
        let client_chain = TestChain::build_with_keys(
            cli_ca,
            cli_inter,
            cli_leaf,
            &[],
            &[oid::OID_KP_CLIENT_AUTH],
            &mut rng,
        );
        let u_ca = gen_ed25519(&mut rng);
        let u_inter = gen_ecdsa(CurveId::P256, &mut rng);
        let u_leaf = gen_ed25519(&mut rng);
        let untrusted_client_chain = TestChain::build_with_keys(
            u_ca,
            u_inter,
            u_leaf,
            &[],
            &[oid::OID_KP_CLIENT_AUTH],
            &mut rng,
        );

        let provider = Arc::new(default_provider());
        let server_verifier = Arc::new(CrownServerCertVerifier::new(server_chain.store()));

        // 1. Required mTLS + valid client cert -> succeeds
        let required_client_verifier = Arc::new(CrownClientCertVerifier::new(client_chain.store()));
        let server_cfg = Arc::new(
            ServerConfig::builder_with_details(provider.clone(), fixed_time(VALID_NOW_UNIX))
                .with_protocol_versions(&[&version::TLS13])
                .unwrap()
                .with_client_cert_verifier(required_client_verifier)
                .with_single_cert(
                    server_chain.server_cert_chain(),
                    server_chain.leaf_key.pkcs8(),
                )
                .unwrap(),
        );
        let client_cfg = Arc::new(
            ClientConfig::builder_with_details(provider.clone(), fixed_time(VALID_NOW_UNIX))
                .with_protocol_versions(&[&version::TLS13])
                .unwrap()
                .dangerous()
                .with_custom_certificate_verifier(server_verifier.clone())
                .with_client_auth_cert(
                    client_chain.server_cert_chain(),
                    client_chain.leaf_key.pkcs8(),
                )
                .unwrap(),
        );
        let mut client = ClientConnection::new(
            client_cfg.clone(),
            ServerName::try_from("mtls.example.com").unwrap(),
        )
        .unwrap();
        let mut server = ServerConnection::new(server_cfg.clone()).unwrap();
        complete_handshake(&mut client, &mut server).unwrap();
        assert_bidirectional_app_data(&mut client, &mut server);
        assert_eq!(
            server.peer_certificates(),
            Some(client_chain.server_cert_chain().as_slice())
        );

        // 2. Required mTLS + untrusted client cert -> fails with UnknownIssuer
        let bad_client_cfg = Arc::new(
            ClientConfig::builder_with_details(provider.clone(), fixed_time(VALID_NOW_UNIX))
                .with_protocol_versions(&[&version::TLS13])
                .unwrap()
                .dangerous()
                .with_custom_certificate_verifier(server_verifier.clone())
                .with_client_auth_cert(
                    untrusted_client_chain.server_cert_chain(),
                    untrusted_client_chain.leaf_key.pkcs8(),
                )
                .unwrap(),
        );
        let mut client = ClientConnection::new(
            bad_client_cfg.clone(),
            ServerName::try_from("mtls.example.com").unwrap(),
        )
        .unwrap();
        let mut server = ServerConnection::new(server_cfg.clone()).unwrap();
        assert_eq!(
            complete_handshake(&mut client, &mut server).unwrap_err(),
            Error::InvalidCertificate(CertificateError::UnknownIssuer)
        );

        // 3. Required mTLS + no client cert -> fails with NoCertificatesPresented
        let anon_client_cfg = Arc::new(
            ClientConfig::builder_with_details(provider.clone(), fixed_time(VALID_NOW_UNIX))
                .with_protocol_versions(&[&version::TLS13])
                .unwrap()
                .dangerous()
                .with_custom_certificate_verifier(server_verifier.clone())
                .with_no_client_auth(),
        );
        let mut client = ClientConnection::new(
            anon_client_cfg.clone(),
            ServerName::try_from("mtls.example.com").unwrap(),
        )
        .unwrap();
        let mut server = ServerConnection::new(server_cfg).unwrap();
        assert_eq!(
            complete_handshake(&mut client, &mut server).unwrap_err(),
            Error::NoCertificatesPresented
        );

        // 4. Optional mTLS (`allow_unauthenticated`) + no client cert -> succeeds
        let optional_client_verifier = Arc::new(CrownClientCertVerifier::allow_unauthenticated(
            client_chain.store(),
        ));
        let optional_server_cfg = Arc::new(
            ServerConfig::builder_with_details(provider.clone(), fixed_time(VALID_NOW_UNIX))
                .with_protocol_versions(&[&version::TLS13])
                .unwrap()
                .with_client_cert_verifier(optional_client_verifier)
                .with_single_cert(
                    server_chain.server_cert_chain(),
                    server_chain.leaf_key.pkcs8(),
                )
                .unwrap(),
        );
        let mut client = ClientConnection::new(
            anon_client_cfg,
            ServerName::try_from("mtls.example.com").unwrap(),
        )
        .unwrap();
        let mut server = ServerConnection::new(optional_server_cfg.clone()).unwrap();
        complete_handshake(&mut client, &mut server).unwrap();
        assert_bidirectional_app_data(&mut client, &mut server);
        assert!(server.peer_certificates().is_none());

        // 5. Optional mTLS + untrusted client cert -> MUST still reject with UnknownIssuer
        let mut client = ClientConnection::new(
            bad_client_cfg,
            ServerName::try_from("mtls.example.com").unwrap(),
        )
        .unwrap();
        let mut server = ServerConnection::new(optional_server_cfg.clone()).unwrap();
        assert_eq!(
            complete_handshake(&mut client, &mut server).unwrap_err(),
            Error::InvalidCertificate(CertificateError::UnknownIssuer)
        );

        // 6. Optional mTLS + valid client cert -> succeeds with peer_certificates populated
        let mut client = ClientConnection::new(
            client_cfg,
            ServerName::try_from("mtls.example.com").unwrap(),
        )
        .unwrap();
        let mut server = ServerConnection::new(optional_server_cfg).unwrap();
        complete_handshake(&mut client, &mut server).unwrap();
        assert_eq!(
            server.peer_certificates(),
            Some(client_chain.server_cert_chain().as_slice())
        );

        // 7. TLS 1.2 mandatory mTLS exercises CrownClientCertVerifier::verify_tls12_signature
        #[cfg(feature = "tls12")]
        {
            let tls12_server_cfg = Arc::new(
                ServerConfig::builder_with_details(provider.clone(), fixed_time(VALID_NOW_UNIX))
                    .with_protocol_versions(&[&version::TLS12])
                    .unwrap()
                    .with_client_cert_verifier(Arc::new(CrownClientCertVerifier::new(
                        client_chain.store(),
                    )))
                    .with_single_cert(
                        server_chain.server_cert_chain(),
                        server_chain.leaf_key.pkcs8(),
                    )
                    .unwrap(),
            );
            let tls12_client_cfg = Arc::new(
                ClientConfig::builder_with_details(provider, fixed_time(VALID_NOW_UNIX))
                    .with_protocol_versions(&[&version::TLS12])
                    .unwrap()
                    .dangerous()
                    .with_custom_certificate_verifier(server_verifier)
                    .with_client_auth_cert(
                        client_chain.server_cert_chain(),
                        client_chain.leaf_key.pkcs8(),
                    )
                    .unwrap(),
            );
            let mut client = ClientConnection::new(
                tls12_client_cfg,
                ServerName::try_from("mtls.example.com").unwrap(),
            )
            .unwrap();
            let mut server = ServerConnection::new(tls12_server_cfg).unwrap();
            complete_handshake(&mut client, &mut server).unwrap();
            assert_eq!(client.protocol_version(), Some(ProtocolVersion::TLSv1_2));
            assert_bidirectional_app_data(&mut client, &mut server);
            assert_eq!(
                server.peer_certificates(),
                Some(client_chain.server_cert_chain().as_slice())
            );
        }
    }

    #[test]
    fn tls13_handshake_with_wildcard_ipv4_ipv6_and_negative_handshake() {
        let mut rng = TestRng::seeded(0x0009_0001);
        let leaf_key = gen_ed25519(&mut rng);
        let chain = TestChain::build(
            leaf_key,
            &[
                GeneralName::DnsName("*.svc.example.com".into()),
                GeneralName::IpAddress(vec![192, 0, 2, 10]),
                GeneralName::IpAddress(
                    std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 42)
                        .octets()
                        .to_vec(),
                ),
            ],
            &mut rng,
        );

        // Wildcard DNS, IPv4, IPv6 succeed end-to-end
        for name in [
            ServerName::try_from("api.svc.example.com").unwrap(),
            ServerName::IpAddress(IpAddr::V4(Ipv4Addr::from([192, 0, 2, 10]))),
            ServerName::IpAddress(IpAddr::V6(Ipv6Addr::from(std::net::Ipv6Addr::new(
                0x2001, 0xdb8, 0, 0, 0, 0, 0, 42,
            )))),
        ] {
            run_handshake(
                default_provider(),
                default_provider(),
                &[&version::TLS13],
                &chain,
                chain.leaf_key.pkcs8(),
                name,
            )
            .unwrap();
        }

        // Wrong hostname fails handshake with NotValidForName
        let err = run_handshake(
            default_provider(),
            default_provider(),
            &[&version::TLS13],
            &chain,
            chain.leaf_key.pkcs8(),
            ServerName::try_from("a.b.svc.example.com").unwrap(),
        )
        .unwrap_err();
        assert_eq!(
            err,
            Error::InvalidCertificate(CertificateError::NotValidForName)
        );
    }

    #[test]
    fn tls13_multi_record_large_payload_transfer() {
        let mut rng = TestRng::seeded(0x000a_0001);
        let leaf_key = gen_ed25519(&mut rng);
        let chain = TestChain::build(
            leaf_key,
            &[GeneralName::DnsName("stream.example.com".into())],
            &mut rng,
        );
        let (mut client, mut server) = run_handshake(
            default_provider(),
            default_provider(),
            &[&version::TLS13],
            &chain,
            chain.leaf_key.pkcs8(),
            ServerName::try_from("stream.example.com").unwrap(),
        )
        .unwrap();

        // Write > 2 full 16 KiB TLS records in a single write so rustls actually fragments into
        // two full 16,384-byte records plus a trailing 7,232-byte record.
        let large_c2s: Vec<u8> = (0..40_000).map(|i| (i % 251) as u8).collect();
        let large_s2c: Vec<u8> = (0..40_000).map(|i| ((i * 7) % 251) as u8).collect();

        fn count_full_16k_tls13_records(mut wire: &[u8]) -> (usize, usize) {
            let (mut total, mut full_16k) = (0usize, 0usize);
            while wire.len() >= 5 {
                let len = u16::from_be_bytes([wire[3], wire[4]]) as usize;
                wire = &wire[5 + len..];
                total += 1;
                if len == 16_384 + 1 + 16 {
                    full_16k += 1;
                }
            }
            assert!(wire.is_empty(), "trailing partial TLS record on wire");
            (total, full_16k)
        }

        fn receive_fragmented<S: rustls::SideData>(
            conn: &mut rustls::ConnectionCommon<S>,
            wire: &[u8],
        ) -> Vec<u8> {
            let mut cursor = wire;
            let mut got = Vec::new();
            let mut chunk = [0u8; 4096];
            while !cursor.is_empty() {
                let n = conn.read_tls(&mut cursor).unwrap();
                assert!(n > 0, "expected forward progress reading TLS records");
                conn.process_new_packets().unwrap();
                loop {
                    match conn.reader().read(&mut chunk) {
                        Ok(0) => break,
                        Ok(m) => got.extend_from_slice(&chunk[..m]),
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                        Err(e) => panic!("read error: {e}"),
                    }
                }
            }
            got
        }

        client.writer().write_all(&large_c2s).unwrap();
        let mut wire_c2s = Vec::new();
        while client.wants_write() {
            client.write_tls(&mut wire_c2s).unwrap();
        }
        assert_eq!(count_full_16k_tls13_records(&wire_c2s), (3, 2));
        let got_c2s = receive_fragmented(&mut server, &wire_c2s);
        assert_eq!(got_c2s, large_c2s);

        server.writer().write_all(&large_s2c).unwrap();
        let mut wire_s2c = Vec::new();
        while server.wants_write() {
            server.write_tls(&mut wire_s2c).unwrap();
        }
        assert_eq!(count_full_16k_tls13_records(&wire_s2c), (3, 2));
        let got_s2c = receive_fragmented(&mut client, &wire_s2c);
        assert_eq!(got_s2c, large_s2c);
    }

    #[cfg(feature = "tls12")]
    #[test]
    fn tls12_all_ecdhe_ecdsa_and_ecdhe_rsa_cipher_suites() {
        let mut rng = TestRng::seeded(0x000b_0001);
        let ecdsa_leaf = gen_ecdsa(CurveId::P256, &mut rng);
        let ecdsa_chain = TestChain::build(
            ecdsa_leaf,
            &[GeneralName::DnsName("tls12-ecdsa.example.com".into())],
            &mut rng,
        );
        let rsa = shared_rsa2048();
        let rsa_chain = TestChain::build(
            GeneratedKey {
                private: rsa.private.clone(),
                pkcs8_der: rsa.pkcs8_der.clone(),
                alt_der: None,
                sig_alg: rsa.sig_alg,
            },
            &[GeneralName::DnsName("tls12-rsa.example.com".into())],
            &mut rng,
        );

        let ecdsa_suites: &[(SupportedCipherSuite, CipherSuite)] = &[
            (
                cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
                CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
            ),
            (
                cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
                CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
            ),
            (
                cipher_suite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
                CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
            ),
        ];

        for &(suite, expected_id) in ecdsa_suites {
            let mut provider = default_provider();
            provider.cipher_suites = vec![suite];

            let (client, server) = run_handshake(
                provider.clone(),
                provider,
                &[&version::TLS12],
                &ecdsa_chain,
                ecdsa_chain.leaf_key.pkcs8(),
                ServerName::try_from("tls12-ecdsa.example.com").unwrap(),
            )
            .unwrap();

            assert_eq!(client.protocol_version(), Some(ProtocolVersion::TLSv1_2));
            assert_eq!(server.protocol_version(), Some(ProtocolVersion::TLSv1_2));
            assert_eq!(
                client.negotiated_cipher_suite().map(|s| s.suite()),
                Some(expected_id)
            );
            assert_eq!(
                server.negotiated_cipher_suite().map(|s| s.suite()),
                Some(expected_id)
            );
            // TLS 1.2 must negotiate a classical ECDHE group (never a TLS 1.3-only PQ/hybrid group).
            assert!(matches!(
                client.negotiated_key_exchange_group().map(|g| g.name()),
                Some(NamedGroup::X25519 | NamedGroup::secp256r1 | NamedGroup::secp384r1)
            ));
        }

        let rsa_suites: &[(SupportedCipherSuite, CipherSuite)] = &[
            (
                cipher_suite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
                CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
            ),
            (
                cipher_suite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
                CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
            ),
            (
                cipher_suite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
                CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
            ),
        ];

        for &(suite, expected_id) in rsa_suites {
            let mut provider = default_provider();
            provider.cipher_suites = vec![suite];

            let (client, server) = run_handshake(
                provider.clone(),
                provider,
                &[&version::TLS12],
                &rsa_chain,
                rsa_chain.leaf_key.pkcs8(),
                ServerName::try_from("tls12-rsa.example.com").unwrap(),
            )
            .unwrap();

            assert_eq!(client.protocol_version(), Some(ProtocolVersion::TLSv1_2));
            assert_eq!(server.protocol_version(), Some(ProtocolVersion::TLSv1_2));
            assert_eq!(
                client.negotiated_cipher_suite().map(|s| s.suite()),
                Some(expected_id)
            );
            assert_eq!(
                server.negotiated_cipher_suite().map(|s| s.suite()),
                Some(expected_id)
            );
            // TLS 1.2 must negotiate a classical ECDHE group (never a TLS 1.3-only PQ/hybrid group).
            assert!(matches!(
                client.negotiated_key_exchange_group().map(|g| g.name()),
                Some(NamedGroup::X25519 | NamedGroup::secp256r1 | NamedGroup::secp384r1)
            ));
        }

        // Verify all three classical KX groups negotiate cleanly over TLS 1.2.
        for (group, expected_name) in [
            (kx_group::X25519, NamedGroup::X25519),
            (kx_group::SECP256R1, NamedGroup::secp256r1),
            (kx_group::SECP384R1, NamedGroup::secp384r1),
        ] {
            let mut provider = default_provider();
            provider.kx_groups = vec![group];
            let (client, server) = run_handshake(
                provider.clone(),
                provider,
                &[&version::TLS12],
                &ecdsa_chain,
                ecdsa_chain.leaf_key.pkcs8(),
                ServerName::try_from("tls12-ecdsa.example.com").unwrap(),
            )
            .unwrap();
            assert_eq!(client.protocol_version(), Some(ProtocolVersion::TLSv1_2));
            assert_eq!(
                client.negotiated_key_exchange_group().map(|g| g.name()),
                Some(expected_name)
            );
            assert_eq!(
                server.negotiated_key_exchange_group().map(|g| g.name()),
                Some(expected_name)
            );
        }
    }

    #[cfg(feature = "platform-cert")]
    #[test]
    fn platform_cert_system_verifier_and_extra_pqc_roots_handshake() {
        let mut rng = TestRng::seeded(0x504c_4154);
        let chain = TestChain::build_with_keys(
            gen_ml_dsa_65(&mut rng),
            gen_ml_dsa_65(&mut rng),
            gen_ml_dsa_65(&mut rng),
            &[GeneralName::DnsName("pqc-sys.example.com".into())],
            &[oid::OID_KP_SERVER_AUTH],
            &mut rng,
        );

        let leaf_der = CertificateDer::from(chain.leaf.encode());
        let inter_der = [CertificateDer::from(chain.intermediate.encode())];

        // Plain OS system verifier rejects an unanchored private PQC chain as UnknownIssuer.
        let sys_verifier = Arc::new(CrownServerCertVerifier::system().unwrap());
        assert!(format!("{sys_verifier:?}").contains("system_pool"));
        let untrusted_err = sys_verifier
            .verify_server_cert(
                &leaf_der,
                &inter_der,
                &ServerName::try_from("pqc-sys.example.com").unwrap(),
                &[],
                UnixTime::since_unix_epoch(core::time::Duration::from_secs(VALID_NOW_UNIX)),
            )
            .unwrap_err();
        assert_eq!(
            untrusted_err,
            Error::InvalidCertificate(CertificateError::UnknownIssuer)
        );

        // System verifier augmented with custom PQC root deduplicates repeated roots
        // and completes a full TLS 1.3 PQ handshake.
        let base_count = sys_verifier.store().trusted_certificates().len();
        let raw_verifier_with_extra =
            CrownServerCertVerifier::system_with_extra_roots([chain.ca.clone(), chain.ca.clone()])
                .unwrap();
        assert_eq!(
            raw_verifier_with_extra.store().trusted_certificates().len(),
            base_count + 1
        );
        let verifier_with_extra = Arc::new(raw_verifier_with_extra);
        let provider = Arc::new(default_provider());
        let client_cfg = Arc::new(
            ClientConfig::builder_with_details(provider.clone(), fixed_time(VALID_NOW_UNIX))
                .with_protocol_versions(&[&version::TLS13])
                .unwrap()
                .dangerous()
                .with_custom_certificate_verifier(verifier_with_extra)
                .with_no_client_auth(),
        );
        let server_cfg = Arc::new(
            ServerConfig::builder_with_details(provider, fixed_time(VALID_NOW_UNIX))
                .with_protocol_versions(&[&version::TLS13])
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(chain.server_cert_chain(), chain.leaf_key.pkcs8())
                .unwrap(),
        );

        let mut client = ClientConnection::new(
            client_cfg,
            ServerName::try_from("pqc-sys.example.com").unwrap(),
        )
        .unwrap();
        let mut server = ServerConnection::new(server_cfg).unwrap();
        complete_handshake(&mut client, &mut server).unwrap();
        assert_bidirectional_app_data(&mut client, &mut server);
        assert_eq!(client.protocol_version(), Some(ProtocolVersion::TLSv1_3));
        assert_eq!(
            client.negotiated_key_exchange_group().map(|g| g.name()),
            Some(NamedGroup::X25519MLKEM768)
        );
    }
}
