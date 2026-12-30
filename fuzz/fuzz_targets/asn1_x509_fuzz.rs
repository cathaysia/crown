#![no_main]

//! ASN.1/DER/BER/PEM and X.509 parser fuzzing.
//!
//! Exercises low-level ASN.1/PEM decoding plus X.509 certificates, CSRs, CRLs,
//! SPKI/PKCS#8 keys, encrypted PKCS#8 keys, attribute certificates, name
//! matching, and RFC 5280 path validation on arbitrary untrusted inputs.

use arbitrary::Arbitrary;
use crown::pki::asn1::der::Reader;
use crown::pki::asn1::oid::{self, ObjectIdentifier};
use crown::pki::asn1::pem;
use crown::pki::asn1::time::Asn1Time;
use crown::x509::ac::AttributeCertificate;
use crown::x509::algorithm::{AlgorithmIdentifier, SignatureAlgorithm};
use crown::x509::cert::Certificate;
use crown::x509::crl::CertificateList;
use crown::x509::csr::CertificationRequest;
use crown::x509::keys::{EncryptedPrivateKeyInfo, PrivateKeyInfo, SubjectPublicKeyInfo};
use crown::x509::pbe::{self, LegacyPbe, Pbes2};
use crown::x509::verify::{verify_certificate, Purpose, Store, VerifyFlags, VerifyOptions};
use libfuzzer_sys::fuzz_target;

/// Cap KDF iterations in the fuzz harness to keep per-input execution fast
/// while the parsers themselves still validate arbitrary iteration counts.
const FUZZ_MAX_KDF_ITERATIONS: u32 = 4096;

#[derive(Arbitrary, Debug)]
enum Action {
    Asn1Reader {
        data: Vec<u8>,
        tag_num: u8,
    },
    Pem {
        text: String,
        label: String,
        payload: Vec<u8>,
    },
    Certificate {
        data: Vec<u8>,
        host: String,
        email: String,
        ip: Vec<u8>,
        ip_str: String,
    },
    CertificatePem {
        text: String,
    },
    VerifyChain {
        leaf: Vec<u8>,
        intermediates: Vec<Vec<u8>>,
        anchors: Vec<Vec<u8>>,
        crls: Vec<Vec<u8>>,
        time: Option<i64>,
        purpose: u8,
        flags: u8,
    },
    Csr {
        data: Vec<u8>,
        as_pem: bool,
    },
    Crl {
        data: Vec<u8>,
        serial: Vec<u8>,
        as_pem: bool,
    },
    Spki {
        data: Vec<u8>,
    },
    PrivateKeyInfo {
        data: Vec<u8>,
    },
    EncryptedPrivateKeyInfo {
        data: Vec<u8>,
        password: Vec<u8>,
    },
    AttributeCertificate {
        data: Vec<u8>,
        issuer: Vec<u8>,
        now: i64,
        as_pem: bool,
    },
}

/// Recursively walk DER/BER TLVs with strict depth and step bounds.
fn walk_asn1(data: &[u8], depth: usize, steps: &mut usize) {
    if depth > 32 || *steps >= 256 {
        return;
    }
    let mut reader = Reader::new(data);
    while !reader.is_empty() && *steps < 256 {
        *steps += 1;
        let _ = reader.peek_tag();
        let Ok((tag, content)) = reader.read_tlv() else {
            break;
        };
        if tag.constructed {
            walk_asn1(content, depth + 1, steps);
        }
    }
}

fn exercise_certificate(cert: &Certificate, host: &str, email: &str, ip: &[u8], ip_str: &str) {
    let encoded = cert.encode();
    let _ = Certificate::parse(&encoded);
    let pem_text = cert.to_pem();
    let _ = Certificate::from_pem(&pem_text);

    for ext in cert.extensions() {
        let _ = ext.parsed();
        let _ = ext.encode();
    }
    let _ = cert.tbs().basic_constraints();
    let _ = cert.tbs().key_usage();
    let _ = cert.tbs().extended_key_usage();
    let _ = cert.tbs().subject_alt_names();
    let _ = cert.tbs().subject_key_identifier();
    let _ = cert.tbs().authority_key_identifier();
    let _ = cert.is_self_signed();
    let _ = cert.ocsp_urls();
    let _ = cert.ca_issuer_urls();
    let _ = cert.crl_urls();
    let _ = cert.freshest_crl_urls();

    let _ = cert.check_host(host);
    let _ = cert.check_email(email);
    let _ = cert.check_ip(ip);
    let _ = cert.check_ip_asc(ip_str);

    if cert.subject_public_key_info().key.len() <= 1024 {
        let _ = cert.verify_signature(cert.public_key());
    }
}

fn map_purpose(selector: u8) -> Purpose {
    match selector % 9 {
        0 => Purpose::Any,
        1 => Purpose::SslServer,
        2 => Purpose::SslClient,
        3 => Purpose::SmimeSign,
        4 => Purpose::SmimeEncrypt,
        5 => Purpose::CodeSigning,
        6 => Purpose::OcspHelper,
        7 => Purpose::TimeStamping,
        _ => Purpose::CrlSign,
    }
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

fuzz_target!(|action: Action| {
    match action {
        Action::Asn1Reader { data, tag_num } => {
            let mut steps = 0;
            walk_asn1(&data, 0, &mut steps);

            let _ = Reader::new(&data).read_tlv();
            let _ = Reader::new(&data).read_raw_tlv();
            let _ = Reader::new(&data).read_sequence();
            let _ = Reader::new(&data).read_set();
            let _ = Reader::new(&data).read_integer();
            let _ = Reader::new(&data).read_integer_i64();
            let _ = Reader::new(&data).read_boolean();
            let _ = Reader::new(&data).read_oid();
            let _ = Reader::new(&data).read_bit_string();
            let _ = Reader::new(&data).read_bit_string_bytes();
            let _ = Reader::new(&data).read_octet_string();
            let _ = Reader::new(&data).read_octet_string_owned();
            let _ = Reader::new(&data).read_null();
            let _ = Reader::new(&data).read_directory_string();
            let _ = Reader::new(&data).read_utc_time();
            let _ = Reader::new(&data).read_generalized_time();
            let _ = Reader::new(&data).read_time();
            let _ = Reader::new(&data).read_explicit(tag_num as u32);
            let _ = Reader::new(&data).read_implicit(tag_num as u32, false);
            let _ = Reader::new(&data).read_implicit_constructed(tag_num as u32);

            if let Ok(oid) = ObjectIdentifier::from_der_content(&data) {
                let encoded = oid.to_der_content();
                let dotted = oid.to_dotted_string();
                assert_eq!(ObjectIdentifier::from_der_content(&encoded).unwrap(), oid);
                assert_eq!(ObjectIdentifier::from_dotted_string(&dotted).unwrap(), oid);
            }
            if let Ok(time) = Asn1Time::parse_utc(&data) {
                let _ = time.to_unix();
                let _ = time.encode();
            }
            if let Ok(time) = Asn1Time::parse_generalized(&data) {
                let _ = time.to_unix();
                let _ = time.encode();
            }
            if let Ok(alg) = AlgorithmIdentifier::parse(&mut Reader::new(&data)) {
                let _ = alg.encode();
                let _ = SignatureAlgorithm::from_identifier(&alg);
            }
            if let Ok(text) = core::str::from_utf8(&data) {
                let _ = pem::parse(text);
                let _ = pem::parse_first(text);
                let _ = ObjectIdentifier::from_dotted_string(text);
            }
        }
        Action::Pem {
            text,
            label,
            payload,
        } => {
            let _ = pem::parse(&text);
            let _ = pem::parse_first(&text);
            if !label.is_empty()
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b' ')
                && !label.starts_with(' ')
                && !label.ends_with(' ')
            {
                let encoded = pem::encode(&label, &payload);
                let block = pem::parse_first(&encoded).expect("pem round trip");
                assert_eq!(block.label, label);
                assert_eq!(block.data, payload);
            }
        }
        Action::Certificate {
            data,
            host,
            email,
            ip,
            ip_str,
        } => {
            if let Ok(cert) = Certificate::parse(&data) {
                exercise_certificate(&cert, &host, &email, &ip, &ip_str);
            }
        }
        Action::CertificatePem { text } => {
            if let Ok(cert) = Certificate::from_pem(&text) {
                exercise_certificate(
                    &cert,
                    "example.com",
                    "user@example.com",
                    &[127, 0, 0, 1],
                    "::1",
                );
            }
        }
        Action::VerifyChain {
            leaf,
            intermediates,
            anchors,
            crls,
            time,
            purpose,
            flags,
        } => {
            let Ok(leaf) = Certificate::parse(&leaf) else {
                return;
            };
            let mut store = Store::new();
            for raw in anchors.iter().take(4) {
                if let Ok(cert) = Certificate::parse(raw) {
                    store.add_trusted_certificate(cert);
                }
            }
            for raw in crls.iter().take(4) {
                if let Ok(crl) = CertificateList::parse(raw) {
                    store.add_crl(crl);
                }
            }
            let mut options = VerifyOptions {
                time,
                max_depth: 8,
                purpose: map_purpose(purpose),
                flags: map_flags(flags),
                ..VerifyOptions::default()
            };
            for raw in intermediates.iter().take(4) {
                if let Ok(cert) = Certificate::parse(raw) {
                    options.untrusted.push(cert);
                }
            }
            let _ = verify_certificate(&store, &leaf, &options);
        }
        Action::Csr { data, as_pem } => {
            let parsed = if as_pem {
                core::str::from_utf8(&data)
                    .ok()
                    .and_then(|text| CertificationRequest::from_pem(text).ok())
            } else {
                CertificationRequest::parse(&data).ok()
            };
            if let Some(csr) = parsed {
                let _ = csr.encode();
                let _ = csr.to_pem();
                let _ = csr.extensions();
                if csr.info().subject_public_key_info.key.len() <= 1024 {
                    let _ = csr.verify_signature();
                }
            }
        }
        Action::Crl {
            data,
            serial,
            as_pem,
        } => {
            let parsed = if as_pem {
                core::str::from_utf8(&data)
                    .ok()
                    .and_then(|text| CertificateList::from_pem(text).ok())
            } else {
                CertificateList::parse(&data).ok()
            };
            if let Some(crl) = parsed {
                let encoded = crl.encode();
                let _ = CertificateList::parse(&encoded);
                let _ = crl.to_pem();
                let _ = crl.is_revoked(&serial);
            }
        }
        Action::Spki { data } => {
            if let Ok(spki) = SubjectPublicKeyInfo::parse(&data) {
                let _ = spki.encode();
                let _ = spki.key_identifier();
            }
        }
        Action::PrivateKeyInfo { data } => {
            if let Ok(pki) = PrivateKeyInfo::parse(&data) {
                let _ = pki.encode();
                let too_large_dsa = pki.algorithm.oid.matches(oid::OID_DSA)
                    && pki
                        .algorithm
                        .parameters
                        .as_deref()
                        .is_some_and(|p| p.len() > 1024);
                if pki.private_key.len() <= 8192 && !too_large_dsa {
                    let _ = pki.decode();
                }
            }
        }
        Action::EncryptedPrivateKeyInfo { data, password } => {
            if let Ok(epki) = EncryptedPrivateKeyInfo::parse(&data) {
                let _ = epki.encode();
                let password = &password[..password.len().min(64)];
                let cheap = if epki.algorithm.oid.matches(oid::OID_PBES2) {
                    Pbes2::parse(&epki.algorithm)
                        .map(|p| p.iterations <= FUZZ_MAX_KDF_ITERATIONS)
                        .unwrap_or(true)
                } else {
                    LegacyPbe::parse(&epki.algorithm)
                        .map(|p| p.iterations <= FUZZ_MAX_KDF_ITERATIONS)
                        .unwrap_or(true)
                };
                if cheap {
                    if let Ok(pki) = pbe::decrypt_private_key(&epki, password) {
                        let _ = pki.decode();
                    }
                }
            }
        }
        Action::AttributeCertificate {
            data,
            issuer,
            now,
            as_pem,
        } => {
            let parsed = if as_pem {
                core::str::from_utf8(&data)
                    .ok()
                    .and_then(|text| AttributeCertificate::from_pem(text).ok())
            } else {
                AttributeCertificate::parse(&data).ok()
            };
            if let Some(ac) = parsed {
                let encoded = ac.encode();
                let _ = AttributeCertificate::parse(&encoded);
                let _ = ac.to_pem();
                let _ = ac.is_valid_at(now);
                if let Ok(cert) = Certificate::parse(&issuer) {
                    let _ = ac.holder_matches(&cert);
                    if cert.subject_public_key_info().key.len() <= 1024 {
                        let _ = ac.verify(&cert, Some(now));
                    }
                }
            }
        }
    }
});
