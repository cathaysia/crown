//! Deterministic adversarial fuzz smoke tests for `crown-rustls`.
//!
//! Exercises all untrusted-input surfaces covered by `fuzz/fuzz_targets/rustls_fuzz.rs`
//! under all crate feature profiles (`default`, `--no-default-features`, `-F alloc`,
//! and `-F std`), verifying positive baselines, exact error rejection contracts, and
//! zero panics on malformed, truncated, oversized, bit-flipped, and pseudo-random inputs.

use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use crown::asn1::der;
use crown::asn1::oid::{self, ObjectIdentifier};
use crown::asn1::time::Asn1Time;
use crown::bn::Bn;
use crown::ec::{self, CurveId};
use crown::ecdh;
use crown::ecdsa::DigestId;
use crown::ed25519;
use crown::envelope::EvpHash;
use crown::kdf::HashFactory;
use crown::ml_dsa::{self, MlDsaVariant};
use crown::rng::Rng;
use crown::rsa::{der as rsa_der, RsaPrivateKey};
use crown::x509::algorithm::encode_ecdsa_signature;
use crown::x509::extensions::{
    encode_general_names, BasicConstraints, ExtendedKeyUsage, Extension, GeneralName, KeyUsage,
};
use crown::x509::{
    AlgorithmIdentifier, CertificateBuilder, CertificateList, Hash as X509Hash, Name, PrivateKey,
    PrivateKeyInfo, RevokedCertificate, SignatureAlgorithm as X509SigAlg, Store,
    SubjectPublicKeyInfo, VerifyFlags,
};
use crown_rustls::{
    cipher_suite, default_provider, kx_group, sign, CrownClientCertVerifier,
    CrownServerCertVerifier, SUPPORTED_SIG_ALGS,
};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{ActiveKeyExchange, CryptoProvider, SharedSecret, SupportedKxGroup};
use rustls::ffdhe_groups::FfdheGroup;
use rustls::server::danger::ClientCertVerifier;
use rustls::sign::{CertifiedKey, Signer, SigningKey, SingleCertAndKey};
use rustls::time_provider::TimeProvider;
use rustls::unbuffered::{ConnectionState, UnbufferedStatus};
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, Error, NamedGroup, PeerMisbehaved,
    ServerConfig, SignatureAlgorithm, SignatureScheme,
};
use rustls_pki_types::{
    alg_id, AlgorithmIdentifier as PkiAlgId, CertificateDer, InvalidSignature, IpAddr, Ipv4Addr,
    Ipv6Addr, PrivateKeyDer, PrivatePkcs1KeyDer, PrivatePkcs8KeyDer, PrivateSec1KeyDer, ServerName,
    UnixTime,
};

/// Fixed timestamp inside `[2025-01-01, 2035-01-01]`: `2026-06-15T00:00:00Z`.
const VALID_NOW_UNIX: u64 = 1_781_481_600;

struct SplitMix64(u64);

impl SplitMix64 {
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

    fn random_vec(&mut self, len: usize) -> Vec<u8> {
        let mut out = vec![0u8; len];
        self.fill_bytes(&mut out);
        out
    }
}

impl Rng for SplitMix64 {
    fn fill_bytes(&mut self, out: &mut [u8]) {
        for chunk in out.chunks_mut(8) {
            let bytes = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&bytes[..chunk.len()]);
        }
    }
}

fn unix_time(secs: u64) -> UnixTime {
    UnixTime::since_unix_epoch(Duration::from_secs(secs))
}

struct RsaFixture {
    private: RsaPrivateKey,
    pkcs1_der: Vec<u8>,
    pkcs8_der: Vec<u8>,
    pub_der: Vec<u8>,
}

fn generate_prime_1024(e: u64, rng: &mut impl Rng) -> Bn {
    const SMALL_PRIMES: &[u64] = &[
        3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71, 73, 79, 83, 89,
        97, 101, 103, 107, 109, 113, 127, 131, 137, 139, 149, 151, 157, 163, 167, 173, 179, 181,
        191, 193, 197, 199, 211, 223, 227, 229, 233, 239, 241, 251,
    ];
    let mut buf = [0u8; 128];
    loop {
        rng.fill_bytes(&mut buf);
        buf[0] |= 0xc0;
        buf[127] |= 0x01;
        let cand = Bn::from_be_bytes(&buf);
        if SMALL_PRIMES.iter().any(|&sp| cand.rem_small(sp) == 0) || cand.rem_small(e) == 1 {
            continue;
        }
        if is_miller_rabin_prime(&cand, 16, rng) {
            return cand;
        }
    }
}

fn is_miller_rabin_prime(n: &Bn, rounds: usize, rng: &mut impl Rng) -> bool {
    let one = Bn::one();
    let n_minus_1 = n.sub(&one).unwrap();
    let mut d = n_minus_1.clone();
    let mut s = 0usize;
    while d.is_even() {
        d.shr1();
        s += 1;
    }

    let mut buf = [0u8; 128];
    for _ in 0..rounds {
        rng.fill_bytes(&mut buf);
        let a = Bn::from_be_bytes(&buf).modulus(&n_minus_1);
        if a.is_zero() || a.is_one() {
            continue;
        }
        let mut x = a.mod_pow(&d, n).unwrap();
        if x == one || x == n_minus_1 {
            continue;
        }
        let mut composite = true;
        for _ in 1..s {
            x = x.modmul(&x, n);
            if x == n_minus_1 {
                composite = false;
                break;
            }
        }
        if composite {
            return false;
        }
    }
    true
}

fn shared_rsa2048() -> &'static RsaFixture {
    static RSA2048: OnceLock<RsaFixture> = OnceLock::new();
    RSA2048.get_or_init(|| {
        const E: u64 = 65537;
        let e_bn = Bn::from_u64(E);
        let mut rng = SplitMix64::new(0x5253_4132_3034_3899);
        let p = generate_prime_1024(E, &mut rng);
        let q = loop {
            let cand = generate_prime_1024(E, &mut rng);
            let (lo, hi) = if p.lt(&cand) {
                (&p, &cand)
            } else {
                (&cand, &p)
            };
            if hi.sub(lo).unwrap().bit_len() >= 924 {
                break cand;
            }
        };
        let (p, q) = if p.lt(&q) { (q, p) } else { (p, q) };
        let n = p.mul(&q);
        let p1 = p.sub(&Bn::one()).unwrap();
        let q1 = q.sub(&Bn::one()).unwrap();
        let phi = p1.mul(&q1);
        let d = e_bn.mod_inverse(&phi).unwrap();
        let dp = d.modulus(&p1);
        let dq = d.modulus(&q1);
        let qinv = q.mod_inverse(&p).unwrap();

        let (n_b, e_b, d_b, p_b, q_b, dp_b, dq_b, qinv_b) = (
            n.to_be_bytes(),
            e_bn.to_be_bytes(),
            d.to_be_bytes(),
            p.to_be_bytes(),
            q.to_be_bytes(),
            dp.to_be_bytes(),
            dq.to_be_bytes(),
            qinv.to_be_bytes(),
        );
        let private = RsaPrivateKey::from_components(
            &n_b,
            &e_b,
            &d_b,
            Some(&p_b),
            Some(&q_b),
            Some(&dp_b),
            Some(&dq_b),
            Some(&qinv_b),
        )
        .unwrap();
        let pkcs1_der =
            rsa_der::rsa_private_key_der(&n_b, &e_b, &d_b, &p_b, &q_b, &dp_b, &dq_b, &qinv_b);
        let pkcs8_der = PrivateKeyInfo {
            algorithm: AlgorithmIdentifier::with_null(
                ObjectIdentifier::new(oid::OID_RSA_ENCRYPTION).unwrap(),
            ),
            private_key: pkcs1_der.clone(),
            attributes: None,
            public_key: None,
        }
        .encode();
        let pub_der = rsa_der::rsa_public_key_der(&n_b, &e_b);
        RsaFixture {
            private,
            pkcs1_der,
            pkcs8_der,
            pub_der,
        }
    })
}

#[derive(Debug)]
struct FixedTimeProvider;

impl TimeProvider for FixedTimeProvider {
    fn current_time(&self) -> Option<UnixTime> {
        Some(unix_time(VALID_NOW_UNIX))
    }
}

/// Zero-cost key exchange group used solely to drive an in-memory TLS 1.3
/// `CertificateVerify` record so rustls constructs a `DigitallySignedStruct`
/// (whose `new` constructor is `pub(crate)` in rustls 0.23).
#[derive(Debug)]
struct StubKxGroup;

static STUB_KX_GROUP: &dyn SupportedKxGroup = &StubKxGroup;

impl SupportedKxGroup for StubKxGroup {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        Ok(Box::new(StubActiveKx))
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::X25519
    }
}

struct StubActiveKx;

impl ActiveKeyExchange for StubActiveKx {
    fn complete(self: Box<Self>, _peer_pub_key: &[u8]) -> Result<SharedSecret, Error> {
        Ok(SharedSecret::from(&[0x22u8; 32][..]))
    }

    fn pub_key(&self) -> &[u8] {
        &[0x11u8; 32]
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::X25519
    }
}

#[derive(Debug)]
struct ArbitrarySigningKey {
    scheme: SignatureScheme,
    signature: Vec<u8>,
}

impl SigningKey for ArbitrarySigningKey {
    fn choose_scheme(&self, _offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        Some(Box::new(ArbitrarySigner {
            scheme: self.scheme,
            signature: self.signature.clone(),
        }))
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::Unknown(0)
    }
}

#[derive(Debug)]
struct ArbitrarySigner {
    scheme: SignatureScheme,
    signature: Vec<u8>,
}

impl Signer for ArbitrarySigner {
    fn sign(&self, _message: &[u8]) -> Result<Vec<u8>, Error> {
        Ok(self.signature.clone())
    }

    fn scheme(&self) -> SignatureScheme {
        self.scheme
    }
}

#[derive(Debug)]
struct CaptureDssVerifier {
    scheme: SignatureScheme,
    captured: Mutex<Option<DigitallySignedStruct>>,
}

impl ServerCertVerifier for CaptureDssVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        *self.captured.lock().expect("Mutex poisoned") = Some(dss.clone());
        Err(Error::General("captured".into()))
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        *self.captured.lock().expect("Mutex poisoned") = Some(dss.clone());
        Err(Error::General("captured".into()))
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![self.scheme]
    }
}

fn make_dss(scheme: SignatureScheme, signature: Vec<u8>) -> DigitallySignedStruct {
    let base = default_provider();
    let provider = Arc::new(CryptoProvider {
        cipher_suites: vec![cipher_suite::TLS13_AES_128_GCM_SHA256],
        kx_groups: vec![STUB_KX_GROUP],
        signature_verification_algorithms: base.signature_verification_algorithms,
        secure_random: base.secure_random,
        key_provider: base.key_provider,
    });

    let capture = Arc::new(CaptureDssVerifier {
        scheme,
        captured: Mutex::new(None),
    });

    let client_cfg = Arc::new(
        ClientConfig::builder_with_details(provider.clone(), Arc::new(FixedTimeProvider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(capture.clone())
            .with_no_client_auth(),
    );

    let certified = CertifiedKey::new(
        vec![CertificateDer::from(vec![0x00])],
        Arc::new(ArbitrarySigningKey { scheme, signature }),
    );
    let server_cfg = Arc::new(
        ServerConfig::builder_with_details(provider, Arc::new(FixedTimeProvider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(SingleCertAndKey::from(certified))),
    );

    let sni = ServerName::try_from("fuzz.invalid").unwrap();
    let mut client = rustls::client::UnbufferedClientConnection::new(client_cfg, sni).unwrap();
    let mut server = rustls::server::UnbufferedServerConnection::new(server_cfg).unwrap();

    let mut c_to_s = Vec::new();
    let mut s_to_c = Vec::new();
    let mut scratch = vec![0u8; 24 * 1024];

    for _ in 0..8 {
        loop {
            let UnbufferedStatus { discard, state } = client.process_tls_records(&mut s_to_c);
            let mut progressed = discard > 0;
            let stop = match state {
                Ok(ConnectionState::EncodeTlsData(mut enc)) => {
                    let n = enc.encode(&mut scratch).unwrap();
                    c_to_s.extend_from_slice(&scratch[..n]);
                    progressed = true;
                    false
                }
                Ok(ConnectionState::TransmitTlsData(tx)) => {
                    tx.done();
                    progressed = true;
                    false
                }
                _ => true,
            };
            if discard > 0 {
                s_to_c.drain(..discard);
            }
            if let Some(dss) = capture.captured.lock().expect("Mutex poisoned").take() {
                return dss;
            }
            if stop || !progressed {
                break;
            }
        }

        loop {
            let UnbufferedStatus { discard, state } = server.process_tls_records(&mut c_to_s);
            let mut progressed = discard > 0;
            let stop = match state {
                Ok(ConnectionState::EncodeTlsData(mut enc)) => {
                    let n = enc.encode(&mut scratch).unwrap();
                    s_to_c.extend_from_slice(&scratch[..n]);
                    progressed = true;
                    false
                }
                Ok(ConnectionState::TransmitTlsData(tx)) => {
                    tx.done();
                    progressed = true;
                    false
                }
                _ => true,
            };
            if discard > 0 {
                c_to_s.drain(..discard);
            }
            if stop || !progressed {
                break;
            }
        }
    }

    panic!("failed to capture DigitallySignedStruct for {scheme:?}");
}

struct CertFixture {
    store: Store,
    store_with_revoked_leaves: Store,
    server_cert: CertificateDer<'static>,
    client_cert: CertificateDer<'static>,
    server_seed: [u8; 32],
}

fn build_fixture_certs() -> CertFixture {
    let mut rng = SplitMix64::new(0x4655_5a5a_0001);
    let not_before = Asn1Time::new(2025, 1, 1, 0, 0, 0, true).unwrap();
    let not_after = Asn1Time::new(2035, 1, 1, 0, 0, 0, true).unwrap();

    let ca_key = PrivateKey::Ed25519([0x11u8; 32]);
    let ca_name = Name::from_common_name("Fuzz Smoke Test Root CA");
    let ca_spki = SubjectPublicKeyInfo::from_public_key(&ca_key.public_key().unwrap()).unwrap();
    let ca_cert = CertificateBuilder::new(ca_name.clone(), ca_spki, X509SigAlg::Ed25519)
        .serial(vec![1])
        .validity(not_before, not_after)
        .issuer(ca_name.clone())
        .extension(Extension::new(
            ObjectIdentifier::new(oid::OID_BASIC_CONSTRAINTS).unwrap(),
            true,
            BasicConstraints {
                ca: true,
                path_len: None,
            }
            .encode(),
        ))
        .extension(Extension::new(
            ObjectIdentifier::new(oid::OID_KEY_USAGE).unwrap(),
            true,
            KeyUsage {
                key_cert_sign: true,
                crl_sign: true,
                ..KeyUsage::default()
            }
            .encode(),
        ))
        .sign(&ca_key, &mut rng)
        .unwrap();

    let server_seed = [0x22u8; 32];
    let server_key = PrivateKey::Ed25519(server_seed);
    let server_spki =
        SubjectPublicKeyInfo::from_public_key(&server_key.public_key().unwrap()).unwrap();
    let server_cert = CertificateBuilder::new(
        Name::from_common_name("server.example.com"),
        server_spki,
        X509SigAlg::Ed25519,
    )
    .serial(vec![2])
    .validity(not_before, not_after)
    .issuer(ca_name.clone())
    .extension(Extension::new(
        ObjectIdentifier::new(oid::OID_KEY_USAGE).unwrap(),
        true,
        KeyUsage {
            digital_signature: true,
            ..KeyUsage::default()
        }
        .encode(),
    ))
    .extension(Extension::new(
        ObjectIdentifier::new(oid::OID_EXTENDED_KEY_USAGE).unwrap(),
        false,
        ExtendedKeyUsage {
            purposes: vec![ObjectIdentifier::new(oid::OID_KP_SERVER_AUTH).unwrap()],
        }
        .encode(),
    ))
    .extension(Extension::new(
        ObjectIdentifier::new(oid::OID_SUBJECT_ALT_NAME).unwrap(),
        false,
        encode_general_names(&[GeneralName::DnsName("server.example.com".into())]),
    ))
    .sign(&ca_key, &mut rng)
    .unwrap();

    let client_key = PrivateKey::Ed25519([0x33u8; 32]);
    let client_spki =
        SubjectPublicKeyInfo::from_public_key(&client_key.public_key().unwrap()).unwrap();
    let client_cert = CertificateBuilder::new(
        Name::from_common_name("client.example.com"),
        client_spki,
        X509SigAlg::Ed25519,
    )
    .serial(vec![3])
    .validity(not_before, not_after)
    .issuer(ca_name.clone())
    .extension(Extension::new(
        ObjectIdentifier::new(oid::OID_KEY_USAGE).unwrap(),
        true,
        KeyUsage {
            digital_signature: true,
            ..KeyUsage::default()
        }
        .encode(),
    ))
    .extension(Extension::new(
        ObjectIdentifier::new(oid::OID_EXTENDED_KEY_USAGE).unwrap(),
        false,
        ExtendedKeyUsage {
            purposes: vec![ObjectIdentifier::new(oid::OID_KP_CLIENT_AUTH).unwrap()],
        }
        .encode(),
    ))
    .sign(&ca_key, &mut rng)
    .unwrap();

    let crl = CertificateList::build(
        ca_name,
        not_before,
        Some(not_after),
        vec![
            RevokedCertificate::new(vec![2], not_before),
            RevokedCertificate::new(vec![3], not_before),
        ],
        Vec::new(),
        X509SigAlg::Ed25519,
        &ca_key,
        &mut rng,
    )
    .unwrap();

    let mut store = Store::new();
    store.add_trusted_certificate(ca_cert.clone());

    let mut store_with_revoked_leaves = Store::new();
    store_with_revoked_leaves.add_trusted_certificate(ca_cert);
    store_with_revoked_leaves.add_crl(crl);

    CertFixture {
        store,
        store_with_revoked_leaves,
        server_cert: CertificateDer::from(server_cert.encode()),
        client_cert: CertificateDer::from(client_cert.encode()),
        server_seed,
    }
}

/// Return `(unparseable_der, bit_flipped_valid)` so callers can assert exact
/// `BadEncoding` on structurally unparseable DER and corruption rejection on
/// bit-flipped valid certificates at a valid time and identity.
fn split_adversarial_der_blobs(
    seed_valid: &[u8],
    rng: &mut SplitMix64,
) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
    let mut unparseable = vec![
        Vec::new(),
        vec![0x00],
        vec![0x30],
        vec![0x30, 0x00],
        vec![0x30, 0x80, 0x00, 0x00],
        vec![0x30, 0x84, 0xff, 0xff, 0xff, 0xff],
        vec![0xff; 64],
        vec![0x30; 4096],
        vec![0x00; 16 * 1024],
    ];

    for cut in [
        1usize,
        2,
        4,
        8,
        16,
        32,
        seed_valid.len() / 2,
        seed_valid.len().saturating_sub(1),
    ] {
        if cut < seed_valid.len() {
            unparseable.push(seed_valid[..cut].to_vec());
        }
    }

    let mut with_trailing = seed_valid.to_vec();
    with_trailing.extend_from_slice(&[0x00, 0x05, 0x00]);
    unparseable.push(with_trailing);

    for len in [1usize, 7, 16, 32, 64, 128, 256, 512, 1024, 2048] {
        unparseable.push(rng.random_vec(len));
    }

    let mut bit_flipped = Vec::new();
    if !seed_valid.is_empty() {
        let step = (seed_valid.len() / 24).max(1);
        for idx in (0..seed_valid.len()).step_by(step) {
            let mut flipped = seed_valid.to_vec();
            flipped[idx] ^= 0x01 << (idx % 8);
            bit_flipped.push(flipped);
        }
    }

    (unparseable, bit_flipped)
}

fn der_u64(v: u64) -> Vec<u8> {
    if v == 0 {
        der::integer(&[])
    } else {
        let bytes = v.to_be_bytes();
        let first_nz = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len());
        der::integer(&bytes[first_nz..])
    }
}

fn der_sequence_of(parts: &[Vec<u8>]) -> Vec<u8> {
    let mut content = Vec::new();
    for part in parts {
        content.extend_from_slice(part);
    }
    der::sequence(&content)
}

#[test]
fn server_cert_verifier_rejects_adversarial_inputs() {
    let fixture = build_fixture_certs();
    let verifier = CrownServerCertVerifier::new(fixture.store);
    let revoking_verifier = CrownServerCertVerifier::new(fixture.store_with_revoked_leaves)
        .with_flags(VerifyFlags {
            crl_check: true,
            ..VerifyFlags::default()
        });
    let mut rng = SplitMix64::new(0x5345_5256_0002);

    let valid_sni = ServerName::try_from("server.example.com").unwrap();
    let mismatched_snis = [
        ServerName::try_from("other.example.com").unwrap(),
        ServerName::try_from("a.b.server.example.com").unwrap(),
        ServerName::IpAddress(IpAddr::V4(Ipv4Addr::from([127, 0, 0, 1]))),
        ServerName::IpAddress(IpAddr::V6(Ipv6Addr::from([0u16; 8]))),
    ];

    // Positive baseline.
    assert!(verifier
        .verify_server_cert(
            &fixture.server_cert,
            &[],
            &valid_sni,
            &[],
            unix_time(VALID_NOW_UNIX),
        )
        .is_ok());

    // Wrong EKU purpose and CRL revocation checks.
    assert_eq!(
        verifier
            .verify_server_cert(
                &fixture.client_cert,
                &[],
                &valid_sni,
                &[],
                unix_time(VALID_NOW_UNIX),
            )
            .unwrap_err(),
        Error::InvalidCertificate(CertificateError::InvalidPurpose)
    );
    assert_eq!(
        revoking_verifier
            .verify_server_cert(
                &fixture.server_cert,
                &[],
                &valid_sni,
                &[],
                unix_time(VALID_NOW_UNIX),
            )
            .unwrap_err(),
        Error::InvalidCertificate(CertificateError::Revoked)
    );

    // Mismatched DNS / IP SNIs against valid cert at valid time -> NotValidForName.
    for bad_sni in &mismatched_snis {
        assert_eq!(
            verifier
                .verify_server_cert(
                    &fixture.server_cert,
                    &[],
                    bad_sni,
                    &[],
                    unix_time(VALID_NOW_UNIX),
                )
                .unwrap_err(),
            Error::InvalidCertificate(CertificateError::NotValidForName),
            "expected NotValidForName for {bad_sni:?}"
        );
    }

    // Extreme and overflowing UnixTime boundaries on valid cert.
    for ts in [i64::MAX as u64, (i64::MAX as u64) + 1, u64::MAX] {
        assert_eq!(
            verifier
                .verify_server_cert(
                    &fixture.server_cert,
                    &[],
                    &valid_sni,
                    b"ignored ocsp bytes",
                    unix_time(ts),
                )
                .unwrap_err(),
            Error::InvalidCertificate(CertificateError::Expired)
        );
    }
    assert_eq!(
        verifier
            .verify_server_cert(&fixture.server_cert, &[], &valid_sni, &[], unix_time(0))
            .unwrap_err(),
        Error::InvalidCertificate(CertificateError::NotValidYet)
    );

    // All unparseable DER blobs at valid time + valid SNI must fail with BadEncoding.
    let (unparseable_der, bit_flipped) =
        split_adversarial_der_blobs(fixture.server_cert.as_ref(), &mut rng);
    let ocsp_samples: [&[u8]; 3] = [&[], &[0x30, 0x82, 0xff, 0xff], &[0xa5; 512]];

    for (i, blob) in unparseable_der.iter().enumerate() {
        let leaf = CertificateDer::from(blob.as_slice());
        let ocsp = ocsp_samples[i % ocsp_samples.len()];
        assert_eq!(
            verifier
                .verify_server_cert(&leaf, &[], &valid_sni, ocsp, unix_time(VALID_NOW_UNIX))
                .unwrap_err(),
            Error::InvalidCertificate(CertificateError::BadEncoding),
            "expected BadEncoding for unparseable leaf #{i} (len={})",
            blob.len()
        );
    }

    // Every bit-flipped copy of the valid cert at valid time + valid SNI must be rejected.
    for (i, blob) in bit_flipped.iter().enumerate() {
        let leaf = CertificateDer::from(blob.as_slice());
        let res =
            verifier.verify_server_cert(&leaf, &[], &valid_sni, &[], unix_time(VALID_NOW_UNIX));
        assert!(
            matches!(res, Err(Error::InvalidCertificate(_))),
            "expected InvalidCertificate for bit-flipped leaf #{i}, got {res:?}"
        );
    }

    // Malformed intermediates alongside a valid leaf must fail with BadEncoding.
    for blob in [
        &[][..],
        &[0x30, 0x84, 0xff, 0xff],
        &[0xde, 0xad, 0xbe, 0xef],
    ] {
        let inter = [CertificateDer::from(blob)];
        assert_eq!(
            verifier
                .verify_server_cert(
                    &fixture.server_cert,
                    &inter,
                    &valid_sni,
                    &[],
                    unix_time(VALID_NOW_UNIX),
                )
                .unwrap_err(),
            Error::InvalidCertificate(CertificateError::BadEncoding)
        );
    }
}

#[test]
fn client_cert_verifier_rejects_adversarial_inputs() {
    let fixture = build_fixture_certs();
    let store = Arc::new(fixture.store);
    let mandatory = CrownClientCertVerifier::new(store.clone());
    let optional = CrownClientCertVerifier::allow_unauthenticated(store);
    let revoking =
        CrownClientCertVerifier::new(fixture.store_with_revoked_leaves).with_flags(VerifyFlags {
            crl_check: true,
            ..VerifyFlags::default()
        });
    let mut rng = SplitMix64::new(0x434c_4945_0003);

    // Positive baselines, wrong purpose, and revocation.
    assert!(mandatory
        .verify_client_cert(&fixture.client_cert, &[], unix_time(VALID_NOW_UNIX))
        .is_ok());
    assert!(optional
        .verify_client_cert(&fixture.client_cert, &[], unix_time(VALID_NOW_UNIX))
        .is_ok());
    assert_eq!(
        mandatory
            .verify_client_cert(&fixture.server_cert, &[], unix_time(VALID_NOW_UNIX))
            .unwrap_err(),
        Error::InvalidCertificate(CertificateError::InvalidPurpose)
    );
    assert_eq!(
        revoking
            .verify_client_cert(&fixture.client_cert, &[], unix_time(VALID_NOW_UNIX))
            .unwrap_err(),
        Error::InvalidCertificate(CertificateError::Revoked)
    );

    let (unparseable_der, bit_flipped) =
        split_adversarial_der_blobs(fixture.client_cert.as_ref(), &mut rng);

    for verifier in [&mandatory, &optional] {
        for ts in [i64::MAX as u64, (i64::MAX as u64) + 1, u64::MAX] {
            assert_eq!(
                verifier
                    .verify_client_cert(&fixture.client_cert, &[], unix_time(ts))
                    .unwrap_err(),
                Error::InvalidCertificate(CertificateError::Expired)
            );
        }
        assert_eq!(
            verifier
                .verify_client_cert(&fixture.client_cert, &[], unix_time(0))
                .unwrap_err(),
            Error::InvalidCertificate(CertificateError::NotValidYet)
        );

        for (i, blob) in unparseable_der.iter().enumerate() {
            let leaf = CertificateDer::from(blob.as_slice());
            assert_eq!(
                verifier
                    .verify_client_cert(&leaf, &[], unix_time(VALID_NOW_UNIX))
                    .unwrap_err(),
                Error::InvalidCertificate(CertificateError::BadEncoding),
                "expected BadEncoding for client unparseable leaf #{i} (len={})",
                blob.len()
            );
        }

        for (i, blob) in bit_flipped.iter().enumerate() {
            let leaf = CertificateDer::from(blob.as_slice());
            let res = verifier.verify_client_cert(&leaf, &[], unix_time(VALID_NOW_UNIX));
            assert!(
                matches!(res, Err(Error::InvalidCertificate(_))),
                "expected InvalidCertificate for bit-flipped client leaf #{i}, got {res:?}"
            );
        }
    }

    let bad_inter = [CertificateDer::from(&[0x30, 0x01][..])];
    assert_eq!(
        mandatory
            .verify_client_cert(&fixture.client_cert, &bad_inter, unix_time(VALID_NOW_UNIX))
            .unwrap_err(),
        Error::InvalidCertificate(CertificateError::BadEncoding)
    );
}

#[test]
fn handshake_signature_verifiers_reject_adversarial_inputs() {
    fn expected_handshake_err(
        scheme: SignatureScheme,
        is_tls13: bool,
        cert_is_valid_der: bool,
    ) -> Error {
        let supported = if is_tls13 {
            matches!(
                scheme,
                SignatureScheme::ECDSA_NISTP256_SHA256
                    | SignatureScheme::ECDSA_NISTP384_SHA384
                    | SignatureScheme::ECDSA_NISTP521_SHA512
                    | SignatureScheme::ED25519
                    | SignatureScheme::RSA_PSS_SHA256
                    | SignatureScheme::RSA_PSS_SHA384
                    | SignatureScheme::RSA_PSS_SHA512
                    | SignatureScheme::ML_DSA_44
                    | SignatureScheme::ML_DSA_65
                    | SignatureScheme::ML_DSA_87
            )
        } else {
            matches!(
                scheme,
                SignatureScheme::ECDSA_NISTP256_SHA256
                    | SignatureScheme::ECDSA_NISTP384_SHA384
                    | SignatureScheme::ECDSA_NISTP521_SHA512
                    | SignatureScheme::ED25519
                    | SignatureScheme::RSA_PSS_SHA256
                    | SignatureScheme::RSA_PSS_SHA384
                    | SignatureScheme::RSA_PSS_SHA512
                    | SignatureScheme::RSA_PKCS1_SHA256
                    | SignatureScheme::RSA_PKCS1_SHA384
                    | SignatureScheme::RSA_PKCS1_SHA512
            )
        };
        if !supported {
            Error::PeerMisbehaved(PeerMisbehaved::SignedHandshakeWithUnadvertisedSigScheme)
        } else if !cert_is_valid_der {
            Error::InvalidCertificate(CertificateError::BadEncoding)
        } else {
            Error::InvalidCertificate(CertificateError::BadSignature)
        }
    }

    let fixture = build_fixture_certs();
    let server_verifier = CrownServerCertVerifier::new(Store::new());
    let client_verifier = CrownClientCertVerifier::new(Store::new());
    let mut rng = SplitMix64::new(0x4853_4947_0004);

    let not_before = Asn1Time::new(2025, 1, 1, 0, 0, 0, true).unwrap();
    let not_after = Asn1Time::new(2035, 1, 1, 0, 0, 0, true).unwrap();
    let name = Name::from_common_name("sig-fuzz.example.com");

    let p256_scalar = Bn::from_be_bytes(&[0x42u8; 32]);
    let p256_key = PrivateKey::Ec {
        curve: CurveId::P256,
        scalar: p256_scalar.clone(),
    };
    let p256_cert = CertificateDer::from(
        CertificateBuilder::new(
            name.clone(),
            SubjectPublicKeyInfo::from_public_key(&p256_key.public_key().unwrap()).unwrap(),
            X509SigAlg::Ecdsa(X509Hash::Sha256),
        )
        .serial(vec![10])
        .validity(not_before, not_after)
        .issuer(name.clone())
        .sign(&p256_key, &mut rng)
        .unwrap()
        .encode(),
    );

    let rsa = shared_rsa2048();
    let rsa_priv = PrivateKey::Rsa(rsa.private.clone());
    let rsa_cert = CertificateDer::from(
        CertificateBuilder::new(
            name.clone(),
            SubjectPublicKeyInfo::from_public_key(&rsa_priv.public_key().unwrap()).unwrap(),
            X509SigAlg::RsaPkcs1v15(X509Hash::Sha256),
        )
        .serial(vec![11])
        .validity(not_before, not_after)
        .issuer(name.clone())
        .sign(&rsa_priv, &mut rng)
        .unwrap()
        .encode(),
    );

    let (_, mldsa_sk) = ml_dsa::keygen(MlDsaVariant::MlDsa44, &[0x44u8; 32]).unwrap();
    let mldsa_key = PrivateKey::MlDsa(mldsa_sk.clone());
    let mldsa_cert = CertificateDer::from(
        CertificateBuilder::new(
            name.clone(),
            SubjectPublicKeyInfo::from_public_key(&mldsa_key.public_key().unwrap()).unwrap(),
            X509SigAlg::MlDsa(MlDsaVariant::MlDsa44),
        )
        .serial(vec![12])
        .validity(not_before, not_after)
        .issuer(name)
        .sign(&mldsa_key, &mut rng)
        .unwrap()
        .encode(),
    );

    // Positive baselines + single-bit tamper rejection across all 4 key families.
    let baseline_msg = b"tls handshake transcript";
    let ed_sig = ed25519::sign(&fixture.server_seed, baseline_msg).to_vec();
    let (r, s) = crown::ecdsa::sign(
        CurveId::P256,
        DigestId::Sha256,
        &p256_scalar,
        baseline_msg,
        &mut rng,
    )
    .unwrap();
    let p256_sig = encode_ecdsa_signature(&r, &s);
    let rsa_pss_sig = rsa
        .private
        .sign_pss(EvpHash::new_sha256, baseline_msg, 32, &mut rng)
        .unwrap();
    let rsa_pkcs1_sig = rsa
        .private
        .sign_pkcs1v15_blinded(EvpHash::new_sha256, baseline_msg, &mut rng)
        .unwrap();
    let mldsa_sig = ml_dsa::sign(&mldsa_sk, baseline_msg, b"", None).unwrap();

    let baselines: &[(&CertificateDer<'_>, SignatureScheme, &[u8], bool, bool)] = &[
        (
            &fixture.server_cert,
            SignatureScheme::ED25519,
            &ed_sig,
            true,
            true,
        ),
        (
            &p256_cert,
            SignatureScheme::ECDSA_NISTP256_SHA256,
            &p256_sig,
            true,
            true,
        ),
        (
            &rsa_cert,
            SignatureScheme::RSA_PSS_SHA256,
            &rsa_pss_sig,
            true,
            true,
        ),
        (
            &rsa_cert,
            SignatureScheme::RSA_PKCS1_SHA256,
            &rsa_pkcs1_sig,
            true,
            false,
        ),
        (
            &mldsa_cert,
            SignatureScheme::ML_DSA_44,
            &mldsa_sig,
            false,
            true,
        ),
    ];

    for &(cert, scheme, valid_sig, allow_tls12, allow_tls13) in baselines {
        let valid_dss = make_dss(scheme, valid_sig.to_vec());
        let mut bad_sig = valid_sig.to_vec();
        bad_sig[0] ^= 0x01;
        let bad_dss = make_dss(scheme, bad_sig);

        if allow_tls12 {
            assert!(server_verifier
                .verify_tls12_signature(baseline_msg, cert, &valid_dss)
                .is_ok());
            assert!(client_verifier
                .verify_tls12_signature(baseline_msg, cert, &valid_dss)
                .is_ok());
            assert_eq!(
                server_verifier
                    .verify_tls12_signature(baseline_msg, cert, &bad_dss)
                    .unwrap_err(),
                Error::InvalidCertificate(CertificateError::BadSignature)
            );
        } else {
            assert_eq!(
                server_verifier
                    .verify_tls12_signature(baseline_msg, cert, &valid_dss)
                    .unwrap_err(),
                Error::PeerMisbehaved(PeerMisbehaved::SignedHandshakeWithUnadvertisedSigScheme)
            );
        }

        if allow_tls13 {
            assert!(server_verifier
                .verify_tls13_signature(baseline_msg, cert, &valid_dss)
                .is_ok());
            assert!(client_verifier
                .verify_tls13_signature(baseline_msg, cert, &valid_dss)
                .is_ok());
            assert_eq!(
                server_verifier
                    .verify_tls13_signature(baseline_msg, cert, &bad_dss)
                    .unwrap_err(),
                Error::InvalidCertificate(CertificateError::BadSignature)
            );
        } else {
            assert_eq!(
                server_verifier
                    .verify_tls13_signature(baseline_msg, cert, &valid_dss)
                    .unwrap_err(),
                Error::PeerMisbehaved(PeerMisbehaved::SignedHandshakeWithUnadvertisedSigScheme)
            );
        }
    }

    // Full adversarial matrix across all schemes, adversarial signatures, and valid/corrupt certs.
    let all_schemes = [
        SignatureScheme::ECDSA_NISTP256_SHA256,
        SignatureScheme::ECDSA_NISTP384_SHA384,
        SignatureScheme::ECDSA_NISTP521_SHA512,
        SignatureScheme::ED25519,
        SignatureScheme::ED448,
        SignatureScheme::RSA_PSS_SHA256,
        SignatureScheme::RSA_PSS_SHA384,
        SignatureScheme::RSA_PSS_SHA512,
        SignatureScheme::RSA_PKCS1_SHA256,
        SignatureScheme::RSA_PKCS1_SHA384,
        SignatureScheme::RSA_PKCS1_SHA512,
        SignatureScheme::RSA_PKCS1_SHA1,
        SignatureScheme::ECDSA_SHA1_Legacy,
        SignatureScheme::ML_DSA_44,
        SignatureScheme::ML_DSA_65,
        SignatureScheme::ML_DSA_87,
        SignatureScheme::Unknown(0x0000),
        SignatureScheme::Unknown(0xffff),
    ];

    let cert_samples: [(CertificateDer<'_>, bool); 7] = [
        (fixture.server_cert, true),
        (p256_cert, true),
        (rsa_cert, true),
        (mldsa_cert, true),
        (CertificateDer::from(Vec::new()), false),
        (CertificateDer::from(vec![0x30, 0x84, 0xff, 0xff]), false),
        (CertificateDer::from(rng.random_vec(512)), false),
    ];

    let sig_samples = [
        Vec::new(),
        vec![0x00],
        vec![0x30, 0x06, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00],
        vec![0xff; 64],
        vec![0x00; 256],
        vec![0xaa; 2420],
        rng.random_vec(5000),
    ];

    let messages: [&[u8]; 3] = [&[], baseline_msg, &[0x5a; 4096]];

    for (scheme_idx, &scheme) in all_schemes.iter().enumerate() {
        for (sig_idx, sig) in sig_samples.iter().enumerate() {
            let dss = make_dss(scheme, sig.clone());
            for (cert_idx, (cert, is_valid_der)) in cert_samples.iter().enumerate() {
                let msg = messages[(scheme_idx + sig_idx + cert_idx) % messages.len()];
                let exp12 = expected_handshake_err(scheme, false, *is_valid_der);
                let exp13 = expected_handshake_err(scheme, true, *is_valid_der);

                assert_eq!(
                    server_verifier
                        .verify_tls12_signature(msg, cert, &dss)
                        .unwrap_err(),
                    exp12
                );
                assert_eq!(
                    server_verifier
                        .verify_tls13_signature(msg, cert, &dss)
                        .unwrap_err(),
                    exp13
                );
                assert_eq!(
                    client_verifier
                        .verify_tls12_signature(msg, cert, &dss)
                        .unwrap_err(),
                    exp12
                );
                assert_eq!(
                    client_verifier
                        .verify_tls13_signature(msg, cert, &dss)
                        .unwrap_err(),
                    exp13
                );
            }
        }
    }
}

#[test]
fn private_key_loader_rejects_adversarial_der() {
    let mut rng = SplitMix64::new(0x504b_4559_0005);
    let provider = default_provider();

    // Positive baselines across all supported private key formats (PKCS#8 Ed25519 & ML-DSA-44,
    // SEC1 P-256, PKCS#1 & PKCS#8 RSA-2048) via both `sign::any_supported_type` and `KeyProvider`.
    let valid_ed_pkcs8 = PrivateKeyInfo {
        algorithm: AlgorithmIdentifier::new(ObjectIdentifier::new(oid::OID_ED25519).unwrap(), None),
        private_key: der::octet_string(&[0x77u8; 32]),
        attributes: None,
        public_key: None,
    }
    .encode();

    let (_, mldsa_sk) = ml_dsa::keygen(MlDsaVariant::MlDsa44, &[0x44u8; 32]).unwrap();
    let valid_mldsa_pkcs8 = PrivateKeyInfo {
        algorithm: AlgorithmIdentifier::new(
            ObjectIdentifier::new(oid::OID_ML_DSA_44).unwrap(),
            None,
        ),
        private_key: mldsa_sk.to_bytes(),
        attributes: None,
        public_key: None,
    }
    .encode();

    let (p256_scalar, p256_pub) = ecdh::generate(CurveId::P256, &mut rng).unwrap();
    let p256_pub_bytes = p256_pub.to_bytes_with(&ec::curve(CurveId::P256));
    let valid_p256_sec1 = crown::x509::keys::encode_ec_private_key(
        oid::OID_SECP256R1,
        &p256_scalar,
        Some(&p256_pub_bytes),
    )
    .unwrap();

    let rsa = shared_rsa2048();

    let positive_keys: [(PrivateKeyDer<'static>, SignatureScheme); 5] = [
        (
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(valid_ed_pkcs8.clone())),
            SignatureScheme::ED25519,
        ),
        (
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(valid_mldsa_pkcs8)),
            SignatureScheme::ML_DSA_44,
        ),
        (
            PrivateKeyDer::Sec1(PrivateSec1KeyDer::from(valid_p256_sec1.clone())),
            SignatureScheme::ECDSA_NISTP256_SHA256,
        ),
        (
            PrivateKeyDer::Pkcs1(PrivatePkcs1KeyDer::from(rsa.pkcs1_der.clone())),
            SignatureScheme::RSA_PSS_SHA256,
        ),
        (
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(rsa.pkcs8_der.clone())),
            SignatureScheme::RSA_PSS_SHA256,
        ),
    ];

    for (key_der, expected_scheme) in positive_keys {
        let loaded = sign::any_supported_type(&key_der).unwrap();
        assert!(loaded.public_key().is_some());
        let _ = loaded.algorithm();
        assert!(loaded.choose_scheme(&[expected_scheme]).is_some());

        let via_provider = provider
            .key_provider
            .load_private_key(key_der)
            .expect("KeyProvider should accept valid key");
        assert!(via_provider.choose_scheme(&[expected_scheme]).is_some());
    }

    // Cross-format rejections.
    assert_eq!(
        sign::any_ecdsa_type(&PrivateKeyDer::Pkcs1(PrivatePkcs1KeyDer::from(
            rsa.pkcs1_der.as_slice()
        )))
        .unwrap_err(),
        Error::General("failed to parse ECDSA private key as PKCS#8 or SEC1".into())
    );
    assert_eq!(
        sign::any_eddsa_type(&PrivatePkcs8KeyDer::from(rsa.pkcs8_der.as_slice())).unwrap_err(),
        Error::General("PKCS#8 private key is not an Ed25519 key".into())
    );

    // Named semantic policy guards with exact error assertions.
    // The weak RSA key uses mathematically consistent CRT parameters
    // (p=61, q=53, n=3233, e=17, d=2753, dp=53, dq=49, qinv=38) so rejection
    // specifically tests the 2048-bit modulus floor.
    let sec1_zero_scalar = der_sequence_of(&[der_u64(1), der::octet_string(&[0u8; 32])]);
    let sec1_bad_version = der_sequence_of(&[der_u64(2), der::octet_string(&[1u8; 32])]);
    let pkcs1_bad_version = der_sequence_of(&[
        der_u64(1),
        der_u64(3233),
        der_u64(17),
        der_u64(2753),
        der_u64(61),
        der_u64(53),
        der_u64(53),
        der_u64(49),
        der_u64(38),
    ]);
    let pkcs1_weak_modulus = der_sequence_of(&[
        der_u64(0),
        der_u64(3233),
        der_u64(17),
        der_u64(2753),
        der_u64(61),
        der_u64(53),
        der_u64(53),
        der_u64(49),
        der_u64(38),
    ]);

    assert_eq!(
        sign::any_supported_type(&PrivateKeyDer::Sec1(PrivateSec1KeyDer::from(
            sec1_zero_scalar
        )))
        .unwrap_err(),
        Error::General("ECDSA private scalar out of range".into())
    );
    assert_eq!(
        sign::any_supported_type(&PrivateKeyDer::Sec1(PrivateSec1KeyDer::from(
            sec1_bad_version
        )))
        .unwrap_err(),
        Error::General("unsupported SEC1 EC key version".into())
    );
    assert_eq!(
        sign::any_supported_type(&PrivateKeyDer::Pkcs1(PrivatePkcs1KeyDer::from(
            pkcs1_bad_version
        )))
        .unwrap_err(),
        Error::General("unsupported PKCS#1 RSA key version".into())
    );
    assert_eq!(
        sign::any_supported_type(&PrivateKeyDer::Pkcs1(PrivatePkcs1KeyDer::from(
            pkcs1_weak_modulus
        )))
        .unwrap_err(),
        Error::General("RSA private key modulus size must be between 2048 and 8192 bits".into())
    );

    // Structural header bit-flips on PKCS#8 Ed25519 (verifying RFC 5958 v2 version=1 is accepted).
    let header_len = valid_ed_pkcs8.len() - 32;
    assert_eq!(valid_ed_pkcs8[4], 0x00);
    let mut pkcs8_v2 = valid_ed_pkcs8.clone();
    pkcs8_v2[4] = 0x01;
    assert!(
        sign::any_supported_type(&PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8_v2))).is_ok()
    );

    for idx in (0..header_len).filter(|&i| i != 4) {
        let mut flipped = valid_ed_pkcs8.clone();
        flipped[idx] ^= 0x01;
        let pkcs8 = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(flipped.as_slice()));
        assert!(
            matches!(sign::any_supported_type(&pkcs8), Err(Error::General(_))),
            "expected General error when flipping PKCS#8 structural byte {idx}"
        );
    }

    // Per-format truncations and trailing garbage ensure SEC1 and PKCS#1 parsers are
    // exercised through their full field sets and trailing-byte checks.
    fn format_mutations(valid: &[u8]) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        for cut in [
            1usize,
            2,
            4,
            8,
            16,
            valid.len() / 2,
            valid.len().saturating_sub(1),
        ] {
            if cut < valid.len() {
                out.push(valid[..cut].to_vec());
            }
        }
        let mut trailing = valid.to_vec();
        trailing.extend_from_slice(&[0x00, 0x05, 0x00]);
        out.push(trailing);
        out
    }

    for blob in format_mutations(&valid_ed_pkcs8) {
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(blob.as_slice()));
        assert!(matches!(
            sign::any_supported_type(&key),
            Err(Error::General(_))
        ));
    }
    for blob in format_mutations(&valid_p256_sec1) {
        let key = PrivateKeyDer::Sec1(PrivateSec1KeyDer::from(blob.as_slice()));
        assert!(matches!(
            sign::any_supported_type(&key),
            Err(Error::General(_))
        ));
        assert!(matches!(sign::any_ecdsa_type(&key), Err(Error::General(_))));
    }
    for blob in format_mutations(&rsa.pkcs1_der) {
        let key = PrivateKeyDer::Pkcs1(PrivatePkcs1KeyDer::from(blob.as_slice()));
        assert!(matches!(
            sign::any_supported_type(&key),
            Err(Error::General(_))
        ));
    }

    // Generic malformed, oversized, and random blobs across all 3 container parsers.
    let mut generic_malformed = vec![
        Vec::new(),
        vec![0x00],
        vec![0x30],
        vec![0x30, 0x00],
        vec![0x30, 0x80, 0x00, 0x00],
        vec![0x30, 0x84, 0xff, 0xff, 0xff, 0xff],
        vec![0xff; 64],
        vec![0x30; 4096],
        vec![0x00; 16 * 1024],
    ];
    for len in [1usize, 7, 16, 32, 48, 64, 128, 256, 512, 1024, 2048] {
        generic_malformed.push(rng.random_vec(len));
    }

    for (i, blob) in generic_malformed.iter().enumerate() {
        let pkcs8 = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(blob.as_slice()));
        let sec1 = PrivateKeyDer::Sec1(PrivateSec1KeyDer::from(blob.as_slice()));
        let pkcs1 = PrivateKeyDer::Pkcs1(PrivatePkcs1KeyDer::from(blob.as_slice()));

        assert!(
            matches!(sign::any_supported_type(&pkcs8), Err(Error::General(_))),
            "expected General error for generic malformed PKCS#8 #{i} (len={})",
            blob.len()
        );
        assert!(
            matches!(sign::any_supported_type(&sec1), Err(Error::General(_))),
            "expected General error for generic malformed SEC1 #{i} (len={})",
            blob.len()
        );
        assert!(
            matches!(sign::any_supported_type(&pkcs1), Err(Error::General(_))),
            "expected General error for generic malformed PKCS#1 #{i} (len={})",
            blob.len()
        );
        assert!(matches!(
            sign::any_ecdsa_type(&pkcs8),
            Err(Error::General(_))
        ));
        assert!(matches!(
            sign::any_ecdsa_type(&sec1),
            Err(Error::General(_))
        ));
        assert!(matches!(
            sign::any_eddsa_type(&PrivatePkcs8KeyDer::from(blob.as_slice())),
            Err(Error::General(_))
        ));
    }
}

#[test]
fn supported_sig_algs_reject_adversarial_inputs() {
    let mut rng = SplitMix64::new(0x5349_4741_0006);
    let baseline_msg = b"adversarial verify payload";

    // Build real deterministic (valid_pk, valid_sig) baselines for every algorithm family
    // in `SUPPORTED_SIG_ALGS.all` so adversarial signatures exercise core verification math
    // past public-key parsing, and adversarial keys exercise parsing against real signatures.
    let (p256_sk, p256_pt) = ecdh::generate(CurveId::P256, &mut rng).unwrap();
    let p256_pk = p256_pt.to_bytes_with(&ec::curve(CurveId::P256));
    let (p384_sk, p384_pt) = ecdh::generate(CurveId::P384, &mut rng).unwrap();
    let p384_pk = p384_pt.to_bytes_with(&ec::curve(CurveId::P384));
    let (p521_sk, p521_pt) = ecdh::generate(CurveId::P521, &mut rng).unwrap();
    let p521_pk = p521_pt.to_bytes_with(&ec::curve(CurveId::P521));

    let ecdsa_sig = |curve: CurveId, digest: DigestId, sk: &Bn, rng: &mut SplitMix64| {
        let (r, s) = crown::ecdsa::sign(curve, digest, sk, baseline_msg, rng).unwrap();
        encode_ecdsa_signature(&r, &s)
    };

    let ed_seed = [0x61u8; 32];
    let ed_pk = ed25519::public_from_secret(&ed_seed).to_vec();
    let ed_sig = ed25519::sign(&ed_seed, baseline_msg).to_vec();

    let rsa = shared_rsa2048();
    let rsa_pss_256 = rsa
        .private
        .sign_pss(
            EvpHash::new_sha256 as HashFactory,
            baseline_msg,
            32,
            &mut rng,
        )
        .unwrap();
    let rsa_pss_384 = rsa
        .private
        .sign_pss(
            EvpHash::new_sha384 as HashFactory,
            baseline_msg,
            48,
            &mut rng,
        )
        .unwrap();
    let rsa_pss_512 = rsa
        .private
        .sign_pss(
            EvpHash::new_sha512 as HashFactory,
            baseline_msg,
            64,
            &mut rng,
        )
        .unwrap();
    let rsa_pkcs1_256 = rsa
        .private
        .sign_pkcs1v15_blinded(EvpHash::new_sha256 as HashFactory, baseline_msg, &mut rng)
        .unwrap();
    let rsa_pkcs1_384 = rsa
        .private
        .sign_pkcs1v15_blinded(EvpHash::new_sha384 as HashFactory, baseline_msg, &mut rng)
        .unwrap();
    let rsa_pkcs1_512 = rsa
        .private
        .sign_pkcs1v15_blinded(EvpHash::new_sha512 as HashFactory, baseline_msg, &mut rng)
        .unwrap();

    let (mldsa44_pk_obj, mldsa44_sk) =
        ml_dsa::keygen(MlDsaVariant::MlDsa44, &[0x44u8; 32]).unwrap();
    let mldsa44_pk = mldsa44_pk_obj.to_bytes();
    let mldsa44_sig = ml_dsa::sign(&mldsa44_sk, baseline_msg, b"", None).unwrap();

    let (mldsa65_pk_obj, mldsa65_sk) =
        ml_dsa::keygen(MlDsaVariant::MlDsa65, &[0x65u8; 32]).unwrap();
    let mldsa65_pk = mldsa65_pk_obj.to_bytes();
    let mldsa65_sig = ml_dsa::sign(&mldsa65_sk, baseline_msg, b"", None).unwrap();

    let (mldsa87_pk_obj, mldsa87_sk) =
        ml_dsa::keygen(MlDsaVariant::MlDsa87, &[0x87u8; 32]).unwrap();
    let mldsa87_pk = mldsa87_pk_obj.to_bytes();
    let mldsa87_sig = ml_dsa::sign(&mldsa87_sk, baseline_msg, b"", None).unwrap();

    const RSA_PKCS1_SHA256_ABSENT: PkiAlgId = PkiAlgId::from_slice(&[
        0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b,
    ]);
    const RSA_PKCS1_SHA384_ABSENT: PkiAlgId = PkiAlgId::from_slice(&[
        0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0c,
    ]);
    const RSA_PKCS1_SHA512_ABSENT: PkiAlgId = PkiAlgId::from_slice(&[
        0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0d,
    ]);

    let key_inputs: Vec<Vec<u8>> = vec![
        Vec::new(),
        vec![0x00],
        vec![0x02; 33],
        vec![0x03; 49],
        vec![0x04; 65],
        vec![0x04; 97],
        vec![0x04; 133],
        vec![0x00; 32],
        vec![0xff; 32],
        vec![0x30, 0x84, 0xff, 0xff, 0xff, 0xff],
        der_sequence_of(&[der_u64(3233), der_u64(65537)]),
        vec![0x00; 1312],
        vec![0xff; 1952],
        vec![0xff; 2592],
        vec![0xaa; 8192],
        rng.random_vec(65),
        rng.random_vec(300),
    ];

    let sig_inputs: Vec<Vec<u8>> = vec![
        Vec::new(),
        vec![0x00],
        vec![0x00; 64],
        vec![0xff; 64],
        vec![0x30, 0x06, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00],
        vec![0x30, 0x08, 0x02, 0x02, 0x00, 0x01, 0x02, 0x02, 0x00, 0x01],
        vec![0x00; 256],
        vec![0xff; 2420],
        vec![0xff; 3309],
        vec![0xff; 4627],
        rng.random_vec(128),
    ];

    let messages: [&[u8]; 3] = [&[], baseline_msg, &[0x3c; 2048]];

    let mut covered = 0usize;
    for &alg in SUPPORTED_SIG_ALGS.all {
        let (valid_pk, valid_sig): (&[u8], Vec<u8>) =
            match (alg.public_key_alg_id(), alg.signature_alg_id()) {
                (pk, sig) if pk == alg_id::ECDSA_P256 && sig == alg_id::ECDSA_SHA256 => (
                    &p256_pk,
                    ecdsa_sig(CurveId::P256, DigestId::Sha256, &p256_sk, &mut rng),
                ),
                (pk, sig) if pk == alg_id::ECDSA_P256 && sig == alg_id::ECDSA_SHA384 => (
                    &p256_pk,
                    ecdsa_sig(CurveId::P256, DigestId::Sha384, &p256_sk, &mut rng),
                ),
                (pk, sig) if pk == alg_id::ECDSA_P256 && sig == alg_id::ECDSA_SHA512 => (
                    &p256_pk,
                    ecdsa_sig(CurveId::P256, DigestId::Sha512, &p256_sk, &mut rng),
                ),
                (pk, sig) if pk == alg_id::ECDSA_P384 && sig == alg_id::ECDSA_SHA256 => (
                    &p384_pk,
                    ecdsa_sig(CurveId::P384, DigestId::Sha256, &p384_sk, &mut rng),
                ),
                (pk, sig) if pk == alg_id::ECDSA_P384 && sig == alg_id::ECDSA_SHA384 => (
                    &p384_pk,
                    ecdsa_sig(CurveId::P384, DigestId::Sha384, &p384_sk, &mut rng),
                ),
                (pk, sig) if pk == alg_id::ECDSA_P384 && sig == alg_id::ECDSA_SHA512 => (
                    &p384_pk,
                    ecdsa_sig(CurveId::P384, DigestId::Sha512, &p384_sk, &mut rng),
                ),
                (pk, sig) if pk == alg_id::ECDSA_P521 && sig == alg_id::ECDSA_SHA256 => (
                    &p521_pk,
                    ecdsa_sig(CurveId::P521, DigestId::Sha256, &p521_sk, &mut rng),
                ),
                (pk, sig) if pk == alg_id::ECDSA_P521 && sig == alg_id::ECDSA_SHA384 => (
                    &p521_pk,
                    ecdsa_sig(CurveId::P521, DigestId::Sha384, &p521_sk, &mut rng),
                ),
                (pk, sig) if pk == alg_id::ECDSA_P521 && sig == alg_id::ECDSA_SHA512 => (
                    &p521_pk,
                    ecdsa_sig(CurveId::P521, DigestId::Sha512, &p521_sk, &mut rng),
                ),
                (pk, sig) if pk == alg_id::ED25519 && sig == alg_id::ED25519 => {
                    (&ed_pk, ed_sig.clone())
                }
                (pk, sig) if pk == alg_id::RSA_ENCRYPTION && sig == alg_id::RSA_PSS_SHA256 => {
                    (&rsa.pub_der, rsa_pss_256.clone())
                }
                (pk, sig) if pk == alg_id::RSA_ENCRYPTION && sig == alg_id::RSA_PSS_SHA384 => {
                    (&rsa.pub_der, rsa_pss_384.clone())
                }
                (pk, sig) if pk == alg_id::RSA_ENCRYPTION && sig == alg_id::RSA_PSS_SHA512 => {
                    (&rsa.pub_der, rsa_pss_512.clone())
                }
                (pk, sig)
                    if pk == alg_id::RSA_ENCRYPTION
                        && (sig == alg_id::RSA_PKCS1_SHA256 || sig == RSA_PKCS1_SHA256_ABSENT) =>
                {
                    (&rsa.pub_der, rsa_pkcs1_256.clone())
                }
                (pk, sig)
                    if pk == alg_id::RSA_ENCRYPTION
                        && (sig == alg_id::RSA_PKCS1_SHA384 || sig == RSA_PKCS1_SHA384_ABSENT) =>
                {
                    (&rsa.pub_der, rsa_pkcs1_384.clone())
                }
                (pk, sig)
                    if pk == alg_id::RSA_ENCRYPTION
                        && (sig == alg_id::RSA_PKCS1_SHA512 || sig == RSA_PKCS1_SHA512_ABSENT) =>
                {
                    (&rsa.pub_der, rsa_pkcs1_512.clone())
                }
                (pk, sig) if pk == alg_id::ML_DSA_44 && sig == alg_id::ML_DSA_44 => {
                    (&mldsa44_pk, mldsa44_sig.clone())
                }
                (pk, sig) if pk == alg_id::ML_DSA_65 && sig == alg_id::ML_DSA_65 => {
                    (&mldsa65_pk, mldsa65_sig.clone())
                }
                (pk, sig) if pk == alg_id::ML_DSA_87 && sig == alg_id::ML_DSA_87 => {
                    (&mldsa87_pk, mldsa87_sig.clone())
                }
                other => panic!("unhandled algorithm in SUPPORTED_SIG_ALGS: {other:?}"),
            };

        covered += 1;

        // 1. Positive baseline succeeds.
        assert!(
            alg.verify_signature(valid_pk, baseline_msg, &valid_sig)
                .is_ok(),
            "baseline verification failed for {alg:?}"
        );

        // 2. Single-bit signature tamper and wrong message fail cleanly.
        let mut flipped_sig = valid_sig.clone();
        flipped_sig[0] ^= 0x01;
        assert!(matches!(
            alg.verify_signature(valid_pk, baseline_msg, &flipped_sig),
            Err(InvalidSignature)
        ));
        assert!(matches!(
            alg.verify_signature(valid_pk, b"different message", &valid_sig),
            Err(InvalidSignature)
        ));

        // 3. Adversarial signatures against the VALID public key exercise core verification math.
        for (i, bad_sig) in sig_inputs.iter().enumerate() {
            let msg = messages[i % messages.len()];
            assert!(
                matches!(
                    alg.verify_signature(valid_pk, msg, bad_sig),
                    Err(InvalidSignature)
                ),
                "{alg:?} accepted adversarial signature #{i} under valid key"
            );
        }

        // 4. Adversarial public keys against a REAL signature exercise key parsing & validation.
        for (i, bad_pk) in key_inputs.iter().enumerate() {
            let msg = messages[i % messages.len()];
            assert!(
                matches!(
                    alg.verify_signature(bad_pk, msg, &valid_sig),
                    Err(InvalidSignature)
                ),
                "{alg:?} accepted adversarial key #{i} under valid signature"
            );
        }
    }

    assert_eq!(covered, SUPPORTED_SIG_ALGS.all.len());
}

#[test]
fn kx_groups_reject_invalid_and_handle_adversarial_shares() {
    const INVALID: Error = Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare);

    struct KxSpec {
        group: &'static dyn SupportedKxGroup,
        client_share_len: usize,
        server_share_len: usize,
        secret_len: usize,
        /// Offset inside `server_share` that flips the PQ ciphertext for ML-KEM/hybrids,
        /// the y-coordinate for EC, or byte 0 for X25519.
        tamper_offset: usize,
        /// Whether flipping `server_share[tamper_offset]` must fail with `INVALID`
        /// (true for NIST EC off-curve points; false for X25519 and ML-KEM implicit rejection).
        tamper_must_reject: bool,
        /// Whether `ActiveKeyExchange::complete` accepts arbitrary bytes of exact length
        /// via FIPS 203 implicit rejection.
        complete_accepts_arbitrary_len_share: bool,
        hybrid_classical_len: Option<usize>,
        pq_first: bool,
    }

    let specs = [
        KxSpec {
            group: kx_group::X25519,
            client_share_len: 32,
            server_share_len: 32,
            secret_len: 32,
            tamper_offset: 0,
            tamper_must_reject: false,
            complete_accepts_arbitrary_len_share: false,
            hybrid_classical_len: None,
            pq_first: false,
        },
        KxSpec {
            group: kx_group::SECP256R1,
            client_share_len: 65,
            server_share_len: 65,
            secret_len: 32,
            tamper_offset: 64,
            tamper_must_reject: true,
            complete_accepts_arbitrary_len_share: false,
            hybrid_classical_len: None,
            pq_first: false,
        },
        KxSpec {
            group: kx_group::SECP384R1,
            client_share_len: 97,
            server_share_len: 97,
            secret_len: 48,
            tamper_offset: 96,
            tamper_must_reject: true,
            complete_accepts_arbitrary_len_share: false,
            hybrid_classical_len: None,
            pq_first: false,
        },
        KxSpec {
            group: kx_group::MLKEM768,
            client_share_len: 1184,
            server_share_len: 1088,
            secret_len: 32,
            tamper_offset: 0,
            tamper_must_reject: false,
            complete_accepts_arbitrary_len_share: true,
            hybrid_classical_len: None,
            pq_first: true,
        },
        KxSpec {
            group: kx_group::MLKEM1024,
            client_share_len: 1568,
            server_share_len: 1568,
            secret_len: 32,
            tamper_offset: 0,
            tamper_must_reject: false,
            complete_accepts_arbitrary_len_share: true,
            hybrid_classical_len: None,
            pq_first: true,
        },
        KxSpec {
            group: kx_group::X25519MLKEM768,
            client_share_len: 1216,
            server_share_len: 1120,
            secret_len: 64,
            tamper_offset: 0,
            tamper_must_reject: false,
            complete_accepts_arbitrary_len_share: false,
            hybrid_classical_len: Some(32),
            pq_first: true,
        },
        KxSpec {
            group: kx_group::SECP256R1MLKEM768,
            client_share_len: 1249,
            server_share_len: 1153,
            secret_len: 64,
            tamper_offset: 1152,
            tamper_must_reject: false,
            complete_accepts_arbitrary_len_share: false,
            hybrid_classical_len: Some(65),
            pq_first: false,
        },
        KxSpec {
            group: kx_group::SECP384R1MLKEM1024,
            client_share_len: 1665,
            server_share_len: 1665,
            secret_len: 80,
            tamper_offset: 1664,
            tamper_must_reject: false,
            complete_accepts_arbitrary_len_share: false,
            hybrid_classical_len: Some(97),
            pq_first: false,
        },
    ];

    let mut rng = SplitMix64::new(0x4b58_4752_0007);

    for spec in &specs {
        // 1. Positive roundtrip baseline.
        let ok_client = spec.group.start().unwrap();
        let ok_server = spec.group.start_and_complete(ok_client.pub_key()).unwrap();
        assert_eq!(ok_server.group, spec.group.name());
        assert_eq!(ok_server.pub_key.len(), spec.server_share_len);
        assert_eq!(ok_server.secret.secret_bytes().len(), spec.secret_len);
        let ok_client_ss = ok_client.complete(&ok_server.pub_key).unwrap();
        assert_eq!(ok_client_ss.secret_bytes(), ok_server.secret.secret_bytes());

        // 2. Wrong lengths (empty, 1-byte, off-by-one, oversized) -> InvalidKeyShare.
        for bad_len in [
            0usize,
            1,
            spec.client_share_len - 1,
            spec.client_share_len + 1,
            8192,
        ] {
            let share = rng.random_vec(bad_len);
            assert_eq!(
                spec.group.start_and_complete(&share).err(),
                Some(INVALID),
                "{:?} should reject client share length {bad_len}",
                spec.group.name()
            );
        }

        for bad_len in [
            0usize,
            1,
            spec.server_share_len - 1,
            spec.server_share_len + 1,
            8192,
        ] {
            let share = rng.random_vec(bad_len);
            let active = spec.group.start().unwrap();
            assert_eq!(
                active.complete(&share).err(),
                Some(INVALID),
                "{:?} should reject server share length {bad_len}",
                spec.group.name()
            );
        }

        // 3. Exact-length invalid encodings on both `start_and_complete` and `complete`.
        let client_all_zero = vec![0x00u8; spec.client_share_len];
        let client_all_ff = vec![0xffu8; spec.client_share_len];
        let server_all_zero = vec![0x00u8; spec.server_share_len];
        let server_all_ff = vec![0xffu8; spec.server_share_len];
        if spec.group.name() != NamedGroup::MLKEM768 && spec.group.name() != NamedGroup::MLKEM1024 {
            assert_eq!(
                spec.group.start_and_complete(&client_all_zero).err(),
                Some(INVALID)
            );
            assert_eq!(
                spec.group.start().unwrap().complete(&server_all_zero).err(),
                Some(INVALID)
            );
        }
        if spec.group.name() != NamedGroup::X25519 {
            assert_eq!(
                spec.group.start_and_complete(&client_all_ff).err(),
                Some(INVALID)
            );
        }
        if matches!(
            spec.group.name(),
            NamedGroup::secp256r1
                | NamedGroup::secp384r1
                | NamedGroup::secp256r1MLKEM768
                | NamedGroup::secp384r1MLKEM1024
        ) {
            assert_eq!(
                spec.group.start().unwrap().complete(&server_all_ff).err(),
                Some(INVALID)
            );
        }

        // 4. Deterministic tamper check with exhaustive Ok/Err assertions.
        let tamper_client = spec.group.start().unwrap();
        let tamper_server = spec
            .group
            .start_and_complete(tamper_client.pub_key())
            .unwrap();
        let mut flipped_server_share = tamper_server.pub_key.clone();
        flipped_server_share[spec.tamper_offset] ^= 0x80;
        match tamper_client.complete(&flipped_server_share) {
            Ok(derived) => {
                assert!(
                    !spec.tamper_must_reject,
                    "{:?} accepted off-curve tampered share",
                    spec.group.name()
                );
                assert_ne!(
                    derived.secret_bytes(),
                    tamper_server.secret.secret_bytes(),
                    "{:?} derived identical secret after server share tamper",
                    spec.group.name()
                );
            }
            Err(err) => {
                assert!(
                    spec.tamper_must_reject,
                    "{:?} broke implicit rejection / agreement on tampered share: {err:?}",
                    spec.group.name()
                );
                assert_eq!(err, INVALID);
            }
        }

        // 5. Random-share fuzzing with exhaustive Ok/Err assertions.
        for _ in 0..8 {
            let rand_client_share = rng.random_vec(spec.client_share_len);
            match spec.group.start_and_complete(&rand_client_share) {
                Ok(completed) => {
                    assert_eq!(completed.group, spec.group.name());
                    assert_eq!(completed.pub_key.len(), spec.server_share_len);
                    assert_eq!(completed.secret.secret_bytes().len(), spec.secret_len);
                }
                Err(err) => assert_eq!(err, INVALID),
            }

            let active = spec.group.start().unwrap();
            let rand_server_share = rng.random_vec(spec.server_share_len);
            match active.complete(&rand_server_share) {
                Ok(secret) => assert_eq!(secret.secret_bytes().len(), spec.secret_len),
                Err(err) => {
                    assert!(
                        !spec.complete_accepts_arbitrary_len_share,
                        "{:?} rejected valid-length ciphertext: {err:?}",
                        spec.group.name()
                    );
                    assert_eq!(err, INVALID);
                }
            }
        }

        // 6. Hybrid single-component corruption & fallback boundary checks.
        if let Some(cl_len) = spec.hybrid_classical_len {
            let valid_client = spec.group.start().unwrap();
            let valid_pub = valid_client.pub_key();
            let mut corrupt_pq = valid_pub.to_vec();
            let mut corrupt_cl = valid_pub.to_vec();
            if spec.pq_first {
                let pq_len = valid_pub.len() - cl_len;
                corrupt_pq[..pq_len].fill(0xff);
                corrupt_cl[pq_len..].fill(0x00);
            } else {
                corrupt_cl[..cl_len].fill(0x00);
                corrupt_pq[cl_len..].fill(0xff);
            }
            assert_eq!(
                spec.group.start_and_complete(&corrupt_pq).err(),
                Some(INVALID)
            );
            assert_eq!(
                spec.group.start_and_complete(&corrupt_cl).err(),
                Some(INVALID)
            );

            for bad_fb in [
                Vec::new(),
                vec![0u8; 1],
                vec![0u8; cl_len - 1],
                vec![0u8; cl_len + 1],
                vec![0u8; cl_len],
                vec![0u8; 8192],
            ] {
                let active_fb = spec.group.start().unwrap();
                assert_eq!(
                    active_fb.complete_hybrid_component(&bad_fb).err(),
                    Some(INVALID)
                );
            }
        }
    }
}
