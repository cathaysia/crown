#![no_main]

//! `crown-rustls` TLS provider and certificate verifier fuzzing.
//!
//! Exercises server/client X.509 verification, TLS 1.2/1.3 handshake signature
//! verification, private key DER parsing, `SUPPORTED_SIG_ALGS` raw signature
//! verification, and classical / post-quantum hybrid key exchange on arbitrary
//! untrusted inputs.

use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use arbitrary::Arbitrary;
use crown::x509::{Certificate, CertificateList, Store, VerifyFlags};
use crown_rustls::{
    cipher_suite, default_provider, kx_group, sign, CrownClientCertVerifier,
    CrownServerCertVerifier, Ticketer, SUPPORTED_SIG_ALGS,
};
use libfuzzer_sys::fuzz_target;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{ActiveKeyExchange, CryptoProvider, SharedSecret, SupportedKxGroup};
use rustls::ffdhe_groups::FfdheGroup;
use rustls::server::danger::ClientCertVerifier;
use rustls::server::ProducesTickets;
use rustls::sign::{CertifiedKey, Signer, SigningKey, SingleCertAndKey};
use rustls::time_provider::TimeProvider;
use rustls::unbuffered::{ConnectionState, UnbufferedStatus};
use rustls::{
    ClientConfig, DigitallySignedStruct, Error, NamedGroup, ServerConfig, SignatureAlgorithm,
    SignatureScheme,
};
use rustls_pki_types::{
    CertificateDer, IpAddr, Ipv4Addr, Ipv6Addr, PrivateKeyDer, PrivatePkcs1KeyDer,
    PrivatePkcs8KeyDer, PrivateSec1KeyDer, ServerName, UnixTime,
};

/// Cap oversized inputs so individual libFuzzer iterations stay fast while
/// still exercising keys and certificates well beyond normal TLS sizes (e.g.
/// >8192-bit RSA keys and ML-DSA-87 keys).
const MAX_INPUT_LEN: usize = 16 * 1024;

const ALL_KX_GROUPS: [&dyn SupportedKxGroup; 8] = [
    kx_group::X25519,
    kx_group::SECP256R1,
    kx_group::SECP384R1,
    kx_group::MLKEM768,
    kx_group::MLKEM1024,
    kx_group::X25519MLKEM768,
    kx_group::SECP256R1MLKEM768,
    kx_group::SECP384R1MLKEM1024,
];

#[derive(Arbitrary, Debug)]
enum FuzzServerName {
    Dns(String),
    Ipv4([u8; 4]),
    Ipv6([u8; 16]),
}

#[derive(Arbitrary, Debug)]
enum FuzzTime {
    Arbitrary(u64),
    Zero,
    I64Max,
    I64MaxPlusOne,
    U64Max,
}

#[derive(Arbitrary, Debug)]
enum FuzzPrivateKeyKind {
    Pkcs8,
    Sec1,
    Pkcs1,
}

#[derive(Arbitrary, Debug)]
enum Action {
    VerifyServerCert {
        leaf: Vec<u8>,
        intermediates: Vec<Vec<u8>>,
        anchors: Vec<Vec<u8>>,
        crls: Vec<Vec<u8>>,
        server_name: FuzzServerName,
        ocsp: Vec<u8>,
        now: FuzzTime,
        flags: u8,
    },
    VerifyClientCert {
        leaf: Vec<u8>,
        intermediates: Vec<Vec<u8>>,
        anchors: Vec<Vec<u8>>,
        crls: Vec<Vec<u8>>,
        now: FuzzTime,
        flags: u8,
        mandatory: bool,
    },
    VerifyHandshakeSignature {
        is_tls13: bool,
        use_client_verifier: bool,
        scheme_selector: u8,
        unknown_scheme: u16,
        message: Vec<u8>,
        cert: Vec<u8>,
        signature: Vec<u8>,
    },
    LoadPrivateKey {
        kind: FuzzPrivateKeyKind,
        der: Vec<u8>,
        scheme_selector: u8,
    },
    VerifyRawSignature {
        alg_idx: u8,
        public_key: Vec<u8>,
        message: Vec<u8>,
        signature: Vec<u8>,
    },
    KeyExchange {
        group_idx: u8,
        peer_share: Vec<u8>,
        exercise_client_complete: bool,
        exercise_hybrid_fallback: bool,
    },
    Ticketer {
        payload: Vec<u8>,
        fuzzed_ticket: Vec<u8>,
        tamper_byte: u16,
    },
}

fn shared_ticketer() -> &'static Arc<dyn ProducesTickets> {
    static TICKETER: OnceLock<Arc<dyn ProducesTickets>> = OnceLock::new();
    TICKETER.get_or_init(|| {
        let t = Ticketer::new().expect("crown-rustls Ticketer::new");
        // Seed maximum_ciphertext_len so arbitrary fuzzed tickets up to MAX_INPUT_LEN
        // reach key-name comparison and AEAD decryption rather than failing early on len=0.
        let _ = t.encrypt(&vec![0u8; MAX_INPUT_LEN]);
        t
    })
}

fn clamp(bytes: &[u8]) -> &[u8] {
    &bytes[..bytes.len().min(MAX_INPUT_LEN)]
}

fn map_flags(bits: u8) -> VerifyFlags {
    VerifyFlags {
        crl_check: bits & 0x01 != 0,
        crl_check_all: bits & 0x02 != 0,
        policy_check: bits & 0x04 != 0,
        explicit_policy: bits & 0x08 != 0,
        inhibit_any_policy: bits & 0x10 != 0,
        inhibit_map: bits & 0x80 != 0,
        x509_strict: bits & 0x20 != 0,
        partial_chain: bits & 0x40 != 0,
    }
}

fn map_time(time: FuzzTime) -> UnixTime {
    let secs = match time {
        FuzzTime::Arbitrary(secs) => secs,
        FuzzTime::Zero => 0,
        FuzzTime::I64Max => i64::MAX as u64,
        FuzzTime::I64MaxPlusOne => (i64::MAX as u64) + 1,
        FuzzTime::U64Max => u64::MAX,
    };
    UnixTime::since_unix_epoch(Duration::from_secs(secs))
}

fn ipv6_from_bytes(octets: [u8; 16]) -> Ipv6Addr {
    let segments = core::array::from_fn(|i| u16::from_be_bytes([octets[2 * i], octets[2 * i + 1]]));
    Ipv6Addr::from(segments)
}

fn map_server_name(name: FuzzServerName) -> ServerName<'static> {
    match name {
        FuzzServerName::Dns(host) => ServerName::try_from(host)
            .unwrap_or_else(|_| ServerName::try_from("example.com").expect("valid fallback DNS")),
        FuzzServerName::Ipv4(octets) => ServerName::IpAddress(IpAddr::V4(Ipv4Addr::from(octets))),
        FuzzServerName::Ipv6(octets) => ServerName::IpAddress(IpAddr::V6(ipv6_from_bytes(octets))),
    }
}

fn map_scheme(selector: u8, unknown: u16) -> SignatureScheme {
    match selector % 17 {
        0 => SignatureScheme::ECDSA_NISTP256_SHA256,
        1 => SignatureScheme::ECDSA_NISTP384_SHA384,
        2 => SignatureScheme::ECDSA_NISTP521_SHA512,
        3 => SignatureScheme::ED25519,
        4 => SignatureScheme::ED448,
        5 => SignatureScheme::RSA_PSS_SHA256,
        6 => SignatureScheme::RSA_PSS_SHA384,
        7 => SignatureScheme::RSA_PSS_SHA512,
        8 => SignatureScheme::RSA_PKCS1_SHA256,
        9 => SignatureScheme::RSA_PKCS1_SHA384,
        10 => SignatureScheme::RSA_PKCS1_SHA512,
        11 => SignatureScheme::RSA_PKCS1_SHA1,
        12 => SignatureScheme::ECDSA_SHA1_Legacy,
        13 => SignatureScheme::ML_DSA_44,
        14 => SignatureScheme::ML_DSA_65,
        15 => SignatureScheme::ML_DSA_87,
        _ => SignatureScheme::Unknown(unknown),
    }
}

fn build_store(anchors: &[Vec<u8>], crls: &[Vec<u8>]) -> Arc<Store> {
    let mut store = Store::new();
    for raw in anchors.iter().take(4) {
        if let Ok(cert) = Certificate::parse(clamp(raw)) {
            store.add_trusted_certificate(cert);
        }
    }
    for raw in crls.iter().take(4) {
        if let Ok(crl) = CertificateList::parse(clamp(raw)) {
            store.add_crl(crl);
        }
    }
    Arc::new(store)
}

#[derive(Debug)]
struct FixedTimeProvider;

impl TimeProvider for FixedTimeProvider {
    fn current_time(&self) -> Option<UnixTime> {
        Some(UnixTime::since_unix_epoch(Duration::from_secs(
            1_781_481_600,
        )))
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

/// Build a `DigitallySignedStruct` carrying an arbitrary `(scheme, signature)`
/// through public rustls 0.23 unbuffered handshake APIs.
fn make_dss(scheme: SignatureScheme, signature: &[u8]) -> Option<DigitallySignedStruct> {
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
            .ok()?
            .dangerous()
            .with_custom_certificate_verifier(capture.clone())
            .with_no_client_auth(),
    );

    let certified = CertifiedKey::new(
        vec![CertificateDer::from(vec![0x00])],
        Arc::new(ArbitrarySigningKey {
            scheme,
            signature: signature.to_vec(),
        }),
    );
    let server_cfg = Arc::new(
        ServerConfig::builder_with_details(provider, Arc::new(FixedTimeProvider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .ok()?
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(SingleCertAndKey::from(certified))),
    );

    let sni = ServerName::try_from("fuzz.invalid").ok()?;
    let mut client = rustls::client::UnbufferedClientConnection::new(client_cfg, sni).ok()?;
    let mut server = rustls::server::UnbufferedServerConnection::new(server_cfg).ok()?;

    let mut c_to_s = Vec::new();
    let mut s_to_c = Vec::new();
    let mut scratch = vec![0u8; 24 * 1024];

    for _ in 0..8 {
        loop {
            let UnbufferedStatus { discard, state } = client.process_tls_records(&mut s_to_c);
            let mut progressed = discard > 0;
            let stop = match state {
                Ok(ConnectionState::EncodeTlsData(mut enc)) => {
                    let n = enc.encode(&mut scratch).ok()?;
                    c_to_s.extend_from_slice(&scratch[..n]);
                    progressed = true;
                    false
                }
                Ok(ConnectionState::TransmitTlsData(tx)) => {
                    tx.done();
                    progressed = true;
                    false
                }
                Ok(ConnectionState::BlockedHandshake) => true,
                _ => true,
            };
            if discard > 0 {
                s_to_c.drain(..discard);
            }
            if let Some(dss) = capture.captured.lock().expect("Mutex poisoned").take() {
                return Some(dss);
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
                    let n = enc.encode(&mut scratch).ok()?;
                    s_to_c.extend_from_slice(&scratch[..n]);
                    progressed = true;
                    false
                }
                Ok(ConnectionState::TransmitTlsData(tx)) => {
                    tx.done();
                    progressed = true;
                    false
                }
                Ok(ConnectionState::BlockedHandshake) => true,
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

    let dss = capture.captured.lock().expect("Mutex poisoned").take();
    dss
}

fuzz_target!(|action: Action| {
    match action {
        Action::VerifyServerCert {
            leaf,
            intermediates,
            anchors,
            crls,
            server_name,
            ocsp,
            now,
            flags,
        } => {
            let verifier = CrownServerCertVerifier::new(build_store(&anchors, &crls))
                .with_flags(map_flags(flags));
            let leaf_der = CertificateDer::from(clamp(&leaf));
            let inter_ders: Vec<CertificateDer<'_>> = intermediates
                .iter()
                .take(4)
                .map(|raw| CertificateDer::from(clamp(raw)))
                .collect();
            let sni = map_server_name(server_name);
            let _ = verifier.verify_server_cert(
                &leaf_der,
                &inter_ders,
                &sni,
                clamp(&ocsp),
                map_time(now),
            );
        }
        Action::VerifyClientCert {
            leaf,
            intermediates,
            anchors,
            crls,
            now,
            flags,
            mandatory,
        } => {
            let store = build_store(&anchors, &crls);
            let verifier = if mandatory {
                CrownClientCertVerifier::new(store)
            } else {
                CrownClientCertVerifier::allow_unauthenticated(store)
            }
            .with_flags(map_flags(flags));

            let leaf_der = CertificateDer::from(clamp(&leaf));
            let inter_ders: Vec<CertificateDer<'_>> = intermediates
                .iter()
                .take(4)
                .map(|raw| CertificateDer::from(clamp(raw)))
                .collect();
            let _ = verifier.verify_client_cert(&leaf_der, &inter_ders, map_time(now));
        }
        Action::VerifyHandshakeSignature {
            is_tls13,
            use_client_verifier,
            scheme_selector,
            unknown_scheme,
            message,
            cert,
            signature,
        } => {
            let scheme = map_scheme(scheme_selector, unknown_scheme);
            let Some(dss) = make_dss(scheme, clamp(&signature)) else {
                return;
            };
            let cert_der = CertificateDer::from(clamp(&cert));
            let msg = clamp(&message);

            if use_client_verifier {
                let verifier = CrownClientCertVerifier::new(Store::new());
                if is_tls13 {
                    let _ = verifier.verify_tls13_signature(msg, &cert_der, &dss);
                } else {
                    let _ = verifier.verify_tls12_signature(msg, &cert_der, &dss);
                }
            } else {
                let verifier = CrownServerCertVerifier::new(Store::new());
                if is_tls13 {
                    let _ = verifier.verify_tls13_signature(msg, &cert_der, &dss);
                } else {
                    let _ = verifier.verify_tls12_signature(msg, &cert_der, &dss);
                }
            }
        }
        Action::LoadPrivateKey {
            kind,
            der,
            scheme_selector,
        } => {
            let bounded = clamp(&der);
            let key_der = match kind {
                FuzzPrivateKeyKind::Pkcs8 => {
                    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(bounded))
                }
                FuzzPrivateKeyKind::Sec1 => PrivateKeyDer::Sec1(PrivateSec1KeyDer::from(bounded)),
                FuzzPrivateKeyKind::Pkcs1 => {
                    PrivateKeyDer::Pkcs1(PrivatePkcs1KeyDer::from(bounded))
                }
            };
            if let Ok(key) = sign::any_supported_type(&key_der) {
                let _ = key.algorithm();
                let _ = key.public_key();
                let scheme = map_scheme(scheme_selector, 0);
                let _ = key.choose_scheme(&[scheme]);
            }
            let _ = sign::any_ecdsa_type(&key_der);
            if let PrivateKeyDer::Pkcs8(pkcs8) = &key_der {
                let _ = sign::any_eddsa_type(pkcs8);
            }
        }
        Action::VerifyRawSignature {
            alg_idx,
            public_key,
            message,
            signature,
        } => {
            let alg = SUPPORTED_SIG_ALGS.all[alg_idx as usize % SUPPORTED_SIG_ALGS.all.len()];
            let _ = alg.verify_signature(clamp(&public_key), clamp(&message), clamp(&signature));
        }
        Action::KeyExchange {
            group_idx,
            peer_share,
            exercise_client_complete,
            exercise_hybrid_fallback,
        } => {
            let group = ALL_KX_GROUPS[group_idx as usize % ALL_KX_GROUPS.len()];
            let share = clamp(&peer_share);
            let _ = group.start_and_complete(share);
            if exercise_client_complete {
                if let Ok(active) = group.start() {
                    if exercise_hybrid_fallback && active.hybrid_component().is_some() {
                        let _ = active.complete_hybrid_component(share);
                    } else {
                        let _ = active.complete(share);
                    }
                }
            }
        }
        Action::Ticketer {
            payload,
            fuzzed_ticket,
            tamper_byte,
        } => {
            let ticketer = shared_ticketer();
            let msg = clamp(&payload);
            if let Some(mut ticket) = ticketer.encrypt(msg) {
                assert_eq!(
                    ticketer.decrypt(&ticket).as_deref(),
                    Some(msg),
                    "ticketer failed to decrypt its own ticket"
                );
                if !ticket.is_empty() {
                    let idx = tamper_byte as usize % ticket.len();
                    ticket[idx] ^= 1;
                    assert_eq!(
                        ticketer.decrypt(&ticket),
                        None,
                        "ticketer accepted tampered ticket"
                    );
                }
            }
            let _ = ticketer.decrypt(clamp(&fuzzed_ticket));
        }
    }
});
