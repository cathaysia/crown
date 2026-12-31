#![cfg(feature = "pki")]
//! Deterministic smoke-fuzz tests for ASN.1 and all PKI parsers.
//!
//! Feeds adversarial crafted inputs (deep nesting, BER indefinite lengths,
//! huge declared lengths, unaligned ciphertexts, extreme KDF iteration counts,
//! malformed PEM), mutated copies of real `tests/data/pki/` fixtures, and
//! deterministic PRNG buffers across ASN.1, X.509, PKCS#7, CMS, PKCS#12, OCSP,
//! CMP, CRMF, and RFC 3161 TS parsers, asserting that none panic, abort, or
//! hang, and that every targeted security guard fails with the expected error.

use std::path::{Path, PathBuf};

use crown::error::CryptoError;
use crown::pki::asn1::der::{self, Reader};
use crown::pki::asn1::oid::{self, ObjectIdentifier};
use crown::pki::asn1::pem;
use crown::pki::asn1::time::Asn1Time;
use crown::pki::cmp::PkiMessage;
use crown::pki::cms::{
    AuthEnvelopedData, AuthenticatedData, ContentCipher, DigestedData, EncryptedContentInfo,
    EncryptedData, EnvelopedData, KekRecipientInfo, PasswordRecipientInfo, RecipientInfo,
};
use crown::pki::crmf::{CertReqMessages, CertTemplate, EncryptedValue, PbmParameter};
use crown::pki::ocsp::{BasicOcspResponse, OcspRequest, OcspResponse};
use crown::pki::pkcs12::{self, MacData, Pfx};
use crown::pki::pkcs7::{ContentInfo, Pkcs7, SignedData};
use crown::pki::ts::{
    SigningCertificate, SigningCertificateV2, TimeStampReq, TimeStampResp, TstInfo,
};
use crown::x509::ac::AttributeCertificate;
use crown::x509::algorithm::{AlgorithmIdentifier, Hash, SignatureAlgorithm};
use crown::x509::cert::Certificate;
use crown::x509::crl::CertificateList;
use crown::x509::csr::CertificationRequest;
use crown::x509::keys::{EncryptedPrivateKeyInfo, PrivateKeyInfo, SubjectPublicKeyInfo};
use crown::x509::pbe;
use crown::x509::verify::{verify_certificate, Store, VerifyOptions};

/// Keep random-mutation KDF calls fast in debug builds; extreme iteration
/// counts are tested directly in `adversarial_unaligned_cbc_and_extreme_iterations`.
const SMOKE_MAX_KDF_ITERATIONS: u32 = 4096;

/// Small deterministic PRNG (xorshift64*) for reproducible smoke-fuzzing.
struct DetRng(u64);

impl DetRng {
    fn new(seed: u64) -> Self {
        Self(if seed == 0 {
            0x9E37_79B9_7F4A_7C15
        } else {
            seed
        })
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn next_usize(&mut self, bound: usize) -> usize {
        if bound == 0 {
            0
        } else {
            (self.next_u64() as usize) % bound
        }
    }

    fn fill_bytes(&mut self, out: &mut [u8]) {
        for chunk in out.chunks_mut(8) {
            let bytes = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&bytes[..chunk.len()]);
        }
    }
}

fn seed_for_fixture(path: &Path) -> u64 {
    let mut hash: u64 = 0x504B_495F_4655_5A5A;
    if let Some(name) = path.file_name().and_then(|s| s.to_str()) {
        for &b in name.as_bytes() {
            hash ^= b as u64;
            hash = hash.wrapping_mul(0x1000_0000_01B3);
        }
    }
    hash
}

fn pbe_alg_is_cheap(alg: &AlgorithmIdentifier) -> bool {
    if alg.oid.matches(oid::OID_PBES2) {
        pbe::Pbes2::parse(alg)
            .map(|p| p.iterations <= SMOKE_MAX_KDF_ITERATIONS)
            .unwrap_or(true)
    } else {
        pbe::LegacyPbe::parse(alg)
            .map(|p| p.iterations <= SMOKE_MAX_KDF_ITERATIONS)
            .unwrap_or(true)
    }
}

fn pwri_is_cheap(info: &PasswordRecipientInfo) -> bool {
    let Some(params) = info
        .key_derivation_algorithm
        .as_ref()
        .and_then(|kdf| kdf.parameters.as_deref())
    else {
        return true;
    };
    let mut reader = Reader::new(params);
    let Ok(mut seq) = reader.read_sequence() else {
        return true;
    };
    let Ok(_) = seq.read_octet_string() else {
        return true;
    };
    let Ok(iter) = seq.read_integer_i64() else {
        return true;
    };
    (1..=SMOKE_MAX_KDF_ITERATIONS as i64).contains(&iter)
}

fn recipients_pwri_cheap(recipients: &[RecipientInfo]) -> bool {
    recipients.iter().all(|recipient| match recipient {
        RecipientInfo::Password(info) => pwri_is_cheap(info),
        _ => true,
    })
}

fn pfx_bags_cheap(pfx: &Pfx) -> bool {
    let Ok(auth_safe) = pfx.authenticated_safe() else {
        return true;
    };
    let mut reader = Reader::new(&auth_safe);
    let Ok(mut seq) = reader.read_sequence() else {
        return true;
    };
    while !seq.is_empty() {
        let Ok(info) = ContentInfo::parse_reader(&mut seq) else {
            return true;
        };
        if info.content_type.matches(oid::OID_PKCS7_ENCRYPTED_DATA) {
            let mut r = Reader::new(&info.content);
            let Ok(mut ed) = r.read_sequence() else {
                return true;
            };
            let Ok(_) = ed.read_integer() else {
                return true;
            };
            let Ok(mut eci) = ed.read_sequence() else {
                return true;
            };
            let Ok(_) = eci.read_oid() else {
                return true;
            };
            if let Ok(alg) = AlgorithmIdentifier::parse(&mut eci) {
                if !pbe_alg_is_cheap(&alg) {
                    return false;
                }
            }
        }
    }
    true
}

/// Traverse an ASN.1 buffer with bounded recursion depth and step count.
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

fn exercise_asn1(data: &[u8]) {
    let mut steps = 0;
    walk_asn1(data, 0, &mut steps);

    let mut r = Reader::new(data);
    let _ = r.read_raw_tlv();
    let _ = Reader::new(data).read_sequence();
    let _ = Reader::new(data).read_set();
    let _ = Reader::new(data).read_integer();
    let _ = Reader::new(data).read_integer_i64();
    let _ = Reader::new(data).read_boolean();
    let _ = Reader::new(data).read_octet_string();
    let _ = Reader::new(data).read_octet_string_owned();
    let _ = Reader::new(data).read_bit_string();
    let _ = Reader::new(data).read_bit_string_bytes();
    let _ = Reader::new(data).read_null();
    let _ = Reader::new(data).read_oid();
    let _ = Reader::new(data).read_directory_string();
    let _ = Reader::new(data).read_utc_time();
    let _ = Reader::new(data).read_generalized_time();
    let _ = Reader::new(data).read_time();
    let _ = Reader::new(data).read_explicit(0);
    let _ = Reader::new(data).read_implicit(0, false);
    let _ = Reader::new(data).read_implicit_constructed(0);

    if let Ok(oid) = ObjectIdentifier::from_der_content(data) {
        let encoded = oid.to_der_content();
        assert_eq!(ObjectIdentifier::from_der_content(&encoded).unwrap(), oid);
        let dotted = oid.to_dotted_string();
        assert_eq!(ObjectIdentifier::from_dotted_string(&dotted).unwrap(), oid);
    }
    if let Ok(t) = Asn1Time::parse_utc(data) {
        let _ = t.to_unix();
        let _ = t.encode();
    }
    if let Ok(t) = Asn1Time::parse_generalized(data) {
        let _ = t.to_unix();
        let _ = t.encode();
    }
    if let Ok(text) = core::str::from_utf8(data) {
        let _ = pem::parse(text);
        let _ = pem::parse_first(text);
        let _ = ObjectIdentifier::from_dotted_string(text);
    }
}

fn exercise_x509(data: &[u8]) {
    if let Ok(cert) = Certificate::parse(data) {
        let _ = cert.encode();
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
        let _ = cert.check_host("www.crown.example");
        let _ = cert.check_host("*.example");
        let _ = cert.check_host("");
        let _ = cert.check_email("user@crown.example");
        let _ = cert.check_ip(&[127, 0, 0, 1]);
        let _ = cert.check_ip_asc("::ffff:127.0.0.1");
        let _ = cert.verify_signature(cert.public_key());
        let mut store = Store::new();
        store.add_trusted_certificate(cert.clone());
        let _ = verify_certificate(&store, &cert, &VerifyOptions::at(1_700_000_000));
    }

    if let Ok(csr) = CertificationRequest::parse(data) {
        let _ = csr.encode();
        let _ = csr.extensions();
        let _ = csr.verify_signature();
    }

    if let Ok(crl) = CertificateList::parse(data) {
        let _ = crl.encode();
        let _ = crl.is_revoked(&[1]);
    }

    if let Ok(spki) = SubjectPublicKeyInfo::parse(data) {
        let _ = spki.encode();
        let _ = spki.key_identifier();
    }

    if let Ok(pki) = PrivateKeyInfo::parse(data) {
        let _ = pki.encode();
        let _ = pki.decode();
    }

    if let Ok(epki) = EncryptedPrivateKeyInfo::parse(data) {
        let _ = epki.encode();
        if pbe_alg_is_cheap(&epki.algorithm) {
            let _ = pbe::decrypt_private_key(&epki, b"");
            let _ = pbe::decrypt_private_key(&epki, b"crown-test");
        }
    }

    if let Ok(ac) = AttributeCertificate::parse(data) {
        let _ = ac.encode();
        let _ = ac.is_valid_at(1_700_000_000);
    }

    if let Ok(alg) = AlgorithmIdentifier::parse(&mut Reader::new(data)) {
        let _ = SignatureAlgorithm::from_identifier(&alg);
        let _ = pbe::Pbes2::parse(&alg);
        let _ = pbe::LegacyPbe::parse(&alg);
        let _ = ContentCipher::parse(&alg);
    }

    if let Ok(text) = core::str::from_utf8(data) {
        let _ = Certificate::from_pem(text);
        let _ = CertificationRequest::from_pem(text);
        let _ = CertificateList::from_pem(text);
        let _ = AttributeCertificate::from_pem(text);
    }
}

fn exercise_pki_protocols(data: &[u8]) {
    if let Ok(info) = ContentInfo::parse(data) {
        let _ = info.encode();
        if let Ok(ed) = EnvelopedData::from_content_info(&info) {
            let _ = ed.encode();
            if recipients_pwri_cheap(&ed.recipient_infos) {
                let _ = ed.decrypt_with_password(b"");
            }
            let _ = ed.decrypt_with_kek(&[0u8; 16], b"id");
            let _ = ed.decrypt_content(&[0u8; 16]);
            let _ = ed.decrypt_content(&[0u8; 24]);
            let _ = ed.decrypt_content(&[0u8; 32]);
        }
        if let Ok(aed) = AuthEnvelopedData::from_content_info(&info) {
            let _ = aed.encode();
            if recipients_pwri_cheap(&aed.recipient_infos) {
                let _ = aed.decrypt_with_password(b"");
            }
            let _ = aed.decrypt_content(&[0u8; 16]);
            let _ = aed.decrypt_content(&[0u8; 32]);
        }
        if let Ok(ad) = AuthenticatedData::from_content_info(&info) {
            let _ = ad.encode();
            let _ = ad.verify_mac(&[0u8; 32]);
            if recipients_pwri_cheap(&ad.recipient_infos) {
                let _ = ad.verify_with_password(b"");
            }
        }
        if let Ok(ed) = EncryptedData::from_content_info(&info) {
            let _ = ed.encode();
            let _ = ed.decrypt_with_key(&[0u8; 16]);
            let _ = ed.decrypt_with_key(&[0u8; 24]);
            let _ = ed.decrypt_with_key(&[0u8; 32]);
            if pbe_alg_is_cheap(&ed.encrypted_content_info.content_encryption_algorithm) {
                let _ = ed.decrypt_with_password(b"");
            }
        }
        if let Ok(dd) = DigestedData::from_content_info(&info) {
            let _ = dd.encode();
            let _ = dd.verify();
        }
    }

    if let Ok(p7) = Pkcs7::parse(data) {
        let _ = p7.encode();
        if let Pkcs7::SignedData(sd) = &p7 {
            let _ = sd.verify(None);
            let _ = sd.verify(Some(b"payload"));
        }
    }

    if let Ok(sd) = SignedData::parse(data) {
        let _ = sd.encode();
        let _ = sd.verify(None);
    }

    if let Ok(ed) = EnvelopedData::parse(data) {
        let _ = ed.encode();
        if recipients_pwri_cheap(&ed.recipient_infos) {
            let _ = ed.decrypt_with_password(b"");
        }
        let _ = ed.decrypt_content(&[0u8; 16]);
        let _ = ed.decrypt_content(&[0u8; 24]);
        let _ = ed.decrypt_content(&[0u8; 32]);
    }
    if let Ok(aed) = AuthEnvelopedData::parse(data) {
        let _ = aed.encode();
        let _ = aed.decrypt_content(&[0u8; 16]);
        let _ = aed.decrypt_content(&[0u8; 32]);
    }
    if let Ok(ad) = AuthenticatedData::parse(data) {
        let _ = ad.encode();
        let _ = ad.verify_mac(&[0u8; 32]);
    }
    if let Ok(ed) = EncryptedData::parse(data) {
        let _ = ed.encode();
        let _ = ed.decrypt_with_key(&[0u8; 16]);
        let _ = ed.decrypt_with_key(&[0u8; 24]);
        let _ = ed.decrypt_with_key(&[0u8; 32]);
        if pbe_alg_is_cheap(&ed.encrypted_content_info.content_encryption_algorithm) {
            let _ = ed.decrypt_with_password(b"");
        }
    }
    if let Ok(dd) = DigestedData::parse(data) {
        let _ = dd.encode();
        let _ = dd.verify();
    }

    if let Ok(pfx) = Pfx::parse(data) {
        let _ = pfx.encode();
        let _ = pfx.authenticated_safe();
        if pfx
            .mac
            .as_ref()
            .is_none_or(|m| m.iterations <= SMOKE_MAX_KDF_ITERATIONS)
        {
            let _ = pfx.verify_mac(b"");
            let _ = pfx.verify_mac(b"pw");
        }
        if pfx_bags_cheap(&pfx) {
            let _ = pfx.decoded_bags(b"");
            let _ = pfx.decoded_bags(b"pw");
        }
    }
    if let Ok(bags) = pkcs12::parse_safe_contents(data) {
        let _ = pkcs12::encode_safe_contents(&bags);
    }

    if let Ok(req) = OcspRequest::parse(data) {
        let _ = req.encode();
        let _ = req.nonce();
        let _ = req.verify_signature(None);
    }
    if let Ok(resp) = OcspResponse::parse(data) {
        let _ = resp.encode();
        let _ = resp.basic();
        let _ = resp.nonce();
    }
    if let Ok(basic) = BasicOcspResponse::parse(data) {
        let _ = basic.encode();
    }

    if let Ok(msg) = PkiMessage::parse(data) {
        let _ = msg.encode();
        let _ = msg.protected_part();
        let _ = msg.verify_signature();
        let pbm_cheap = msg
            .protection
            .as_ref()
            .and_then(|p| p.alg_id.parameters.as_deref())
            .and_then(|der| PbmParameter::parse(der).ok())
            .is_none_or(|p| p.iteration_count <= SMOKE_MAX_KDF_ITERATIONS);
        if pbm_cheap {
            let _ = msg.verify_password(b"test");
        }
    }

    if let Ok(msgs) = CertReqMessages::parse(data) {
        let _ = msgs.encode();
        for msg in &msgs.messages {
            let _ = msg.verify_popo();
        }
    }
    let _ = CertTemplate::parse(data);
    let _ = EncryptedValue::parse(data);
    if let Ok(pbm) = PbmParameter::parse(data) {
        let _ = pbm.encode();
        if pbm.iteration_count <= SMOKE_MAX_KDF_ITERATIONS {
            let _ = pbm.mac(b"pw", b"msg");
        }
    }

    if let Ok(req) = TimeStampReq::parse(data) {
        let _ = req.encode();
        let _ = req.verify_message_imprint(b"payload");
    }
    if let Ok(resp) = TimeStampResp::parse(data) {
        let _ = resp.encode();
        let _ = resp.basic();
    }
    if let Ok(info) = TstInfo::parse(data) {
        let _ = info.encode();
    }
    let _ = SigningCertificate::parse(data);
    let _ = SigningCertificateV2::parse(data);

    if let Ok(text) = core::str::from_utf8(data) {
        let _ = EnvelopedData::from_pem(text);
        let _ = AuthEnvelopedData::from_pem(text);
        let _ = AuthenticatedData::from_pem(text);
        let _ = EncryptedData::from_pem(text);
        let _ = DigestedData::from_pem(text);
        let _ = Pfx::from_pem(text);
        let _ = OcspRequest::from_pem(text);
        let _ = OcspResponse::from_pem(text);
        let _ = PkiMessage::from_pem(text);
        let _ = TimeStampReq::from_pem(text);
        let _ = TimeStampResp::from_pem(text);
    }
}

fn exercise_all(data: &[u8]) {
    exercise_asn1(data);
    exercise_x509(data);
    exercise_pki_protocols(data);
}

fn wrap_definite_sequences(depth: usize, inner: Vec<u8>) -> Vec<u8> {
    let mut current = inner;
    for _ in 0..depth {
        current = der::sequence(&current);
    }
    current
}

fn wrap_definite_constructed_octets(depth: usize, inner: Vec<u8>) -> Vec<u8> {
    let constructed_octet = der::Tag::universal_constructed(0x04);
    let mut current = inner;
    for _ in 0..depth {
        current = der::tlv(constructed_octet, &current);
    }
    current
}

fn make_indef_sequences(depth: usize, closed: bool) -> Vec<u8> {
    let mut buf = Vec::with_capacity(depth * if closed { 4 } else { 2 });
    for _ in 0..depth {
        buf.extend_from_slice(&[0x30, 0x80]);
    }
    if closed {
        buf.extend(std::iter::repeat_n(0x00u8, depth * 2));
    }
    buf
}

fn wrap_nested_safe_bags(depth: usize) -> Vec<u8> {
    let safe_contents_oid = ObjectIdentifier::new(oid::OID_PKCS12_SAFE_CONTENTS_BAG).unwrap();
    let mut current = der::sequence(&[]);
    for _ in 0..depth {
        let mut bag_content = der::oid(&safe_contents_oid);
        bag_content.extend_from_slice(&der::explicit(0, &current));
        let bag = der::sequence(&bag_content);
        current = der::sequence(&bag);
    }
    current
}

#[test]
fn adversarial_asn1_and_ber_inputs() {
    // 1. Exact BER indefinite-length depth boundary (MAX_DEPTH = 96, 0-indexed:
    // 97 nested frames reach depth 96 and succeed; 98+ fail cleanly).
    assert!(Reader::new(&make_indef_sequences(97, true))
        .read_tlv()
        .is_ok());
    for depth in [98usize, 512, 2048] {
        let closed = make_indef_sequences(depth, true);
        let unclosed = make_indef_sequences(depth, false);
        assert_eq!(
            Reader::new(&closed).read_tlv().unwrap_err(),
            CryptoError::Asn1Error(crown::error::Asn1Error::DepthExceeded)
        );
        assert_eq!(
            Reader::new(&unclosed).read_tlv().unwrap_err(),
            CryptoError::Asn1Error(crown::error::Asn1Error::DepthExceeded)
        );
        exercise_all(&closed);
        exercise_all(&unclosed);
    }

    // 2. Constructed OCTET STRING depth boundary (collect_octets caps depth > 64).
    assert_eq!(
        Reader::new(&wrap_definite_constructed_octets(
            64,
            der::octet_string(b"x")
        ))
        .read_octet_string_owned()
        .unwrap(),
        b"x"
    );
    for depth in [65usize, 512] {
        let nested = wrap_definite_constructed_octets(depth, der::octet_string(b"x"));
        assert_eq!(
            Reader::new(&nested).read_octet_string_owned().unwrap_err(),
            CryptoError::Asn1Error(crown::error::Asn1Error::DepthExceeded)
        );
        exercise_all(&nested);
    }
    {
        let mut indef_octets = Vec::new();
        for _ in 0..512 {
            indef_octets.extend_from_slice(&[0x24, 0x80]);
        }
        indef_octets.extend_from_slice(&der::octet_string(b"x"));
        indef_octets.extend(std::iter::repeat_n(0x00u8, 512 * 2));
        assert_eq!(
            Reader::new(&indef_octets)
                .read_octet_string_owned()
                .unwrap_err(),
            CryptoError::Asn1Error(crown::error::Asn1Error::DepthExceeded)
        );
        exercise_all(&indef_octets);
    }

    // 3. Targeted malformed DER/BER TLV rejection assertions.
    assert_eq!(
        Reader::new(&[0x04, 0x80, 0x00, 0x00])
            .read_tlv()
            .unwrap_err(),
        CryptoError::Asn1Error(crown::error::Asn1Error::InvalidLength)
    );
    assert_eq!(
        Reader::new(&[0x02, 0x80, 0x00, 0x00])
            .read_tlv()
            .unwrap_err(),
        CryptoError::Asn1Error(crown::error::Asn1Error::InvalidLength)
    );
    assert_eq!(
        Reader::new(&[0x30, 0x84, 0xff, 0xff, 0xff, 0xff])
            .read_tlv()
            .unwrap_err(),
        CryptoError::Asn1Error(crown::error::Asn1Error::UnexpectedEof)
    );
    assert_eq!(
        Reader::new(&[0x30, 0x88, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff])
            .read_tlv()
            .unwrap_err(),
        CryptoError::Asn1Error(crown::error::Asn1Error::UnexpectedEof)
    );
    assert_eq!(
        Reader::new(&[0x30, 0x89, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00])
            .read_tlv()
            .unwrap_err(),
        CryptoError::Asn1Error(crown::error::Asn1Error::InvalidLength)
    );
    assert_eq!(
        Reader::new(&[0x30, 0xff, 0x01]).read_tlv().unwrap_err(),
        CryptoError::Asn1Error(crown::error::Asn1Error::InvalidLength)
    );
    assert_eq!(
        Reader::new(&[0x1f, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f, 0x00])
            .read_tlv()
            .unwrap_err(),
        CryptoError::Asn1Error(crown::error::Asn1Error::UnexpectedTag)
    );
    assert_eq!(
        Reader::new(&[0x1f]).read_tlv().unwrap_err(),
        CryptoError::Asn1Error(crown::error::Asn1Error::UnexpectedEof)
    );
    for (bad_bit_string, expected) in [
        (
            &[0x03, 0x01, 0x08][..],
            crown::error::Asn1Error::InvalidBitString,
        ),
        (
            &[0x03, 0x01, 0x01][..],
            crown::error::Asn1Error::InvalidBitString,
        ),
        (&[0x03, 0x00][..], crown::error::Asn1Error::InvalidBitString),
    ] {
        assert_eq!(
            Reader::new(bad_bit_string).read_bit_string().unwrap_err(),
            CryptoError::Asn1Error(expected)
        );
    }
    for (bad_oid, expected) in [
        (
            &[0x06, 0x01, 0x80][..],
            crown::error::Asn1Error::UnexpectedEof,
        ),
        (
            &[
                0x06, 0x0a, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f,
            ][..],
            crown::error::Asn1Error::InvalidOid,
        ),
    ] {
        assert_eq!(
            Reader::new(bad_oid).read_oid().unwrap_err(),
            CryptoError::Asn1Error(expected)
        );
    }

    // 4. Targeted malformed PEM rejection assertions (valid UTF-8 inputs so
    // pem::parse actually executes, including excess/mismatched `=` padding).
    for (bad_pem, expected) in [
        (
            "-----BEGIN CERTIFICATE-----\n",
            crown::error::Asn1Error::InvalidPem,
        ),
        (
            "-----BEGIN CERTIFICATE-----\n=====\n-----END CERTIFICATE-----\n",
            crown::error::Asn1Error::InvalidBase64,
        ),
        (
            "-----BEGIN CERTIFICATE-----\n==\n-----END CERTIFICATE-----\n",
            crown::error::Asn1Error::InvalidBase64,
        ),
        (
            "-----BEGIN CERTIFICATE-----\nAAAA=\n-----END CERTIFICATE-----\n",
            crown::error::Asn1Error::InvalidBase64,
        ),
        (
            "-----BEGIN CERTIFICATE-----\nZg=\n-----END CERTIFICATE-----\n",
            crown::error::Asn1Error::InvalidBase64,
        ),
        (
            "-----BEGIN CERTIFICATE-----\nA\n-----END CERTIFICATE-----\n",
            crown::error::Asn1Error::InvalidBase64,
        ),
        (
            "-----BEGIN CERTIFICATE-----\nAA=A\n-----END CERTIFICATE-----\n",
            crown::error::Asn1Error::InvalidBase64,
        ),
        (
            "-----BEGIN CERTIFICATE-----\nAB==\n-----END CERTIFICATE-----\n",
            crown::error::Asn1Error::InvalidBase64,
        ),
        (
            "-----BEGIN CERTIFICATE-----\nAA==\n-----END WRONG-----\n",
            crown::error::Asn1Error::InvalidPem,
        ),
        (
            "-----BEGIN UNTERMINATED\n",
            crown::error::Asn1Error::InvalidPem,
        ),
        (
            "-----BEGIN CERTIFICATE-----\n\u{00ff}\u{00fe}\n-----END CERTIFICATE-----\n",
            crown::error::Asn1Error::InvalidBase64,
        ),
    ] {
        assert_eq!(
            pem::parse(bad_pem).unwrap_err(),
            CryptoError::Asn1Error(expected),
            "malformed PEM error mismatch: {bad_pem:?}"
        );
        exercise_all(bad_pem.as_bytes());
    }

    // 5. Broad no-panic sweep over edge-case byte buffers and deep definite
    // SEQUENCE nesting.
    let mut inputs: Vec<Vec<u8>> = Vec::new();
    inputs.push(Vec::new());
    for b in 0u8..=255 {
        inputs.push(vec![b]);
    }
    inputs.push(vec![0x00; 256]);
    inputs.push(vec![0xff; 256]);
    inputs.push(vec![0x30; 256]);
    inputs.push(wrap_definite_sequences(512, der::null()));
    inputs.push(wrap_definite_sequences(1024, der::null()));
    inputs.push(b"-----BEGIN CERTIFICATE-----\n\xff\xfe\xfd\n-----END CERTIFICATE-----\n".to_vec());
    for input in &inputs {
        exercise_all(input);
    }

    // 6. Exact OID arc overflow boundary: 2.(u64::MAX - 80) is the largest
    // valid OID second arc; 2.(u64::MAX - 79) overflows 2 * 40 + arc1.
    let max_oid = ObjectIdentifier::new(&[2, u64::MAX - 80]).expect("max arc2 must succeed");
    assert_eq!(
        ObjectIdentifier::from_der_content(&max_oid.to_der_content()).unwrap(),
        max_oid
    );
    assert_eq!(
        ObjectIdentifier::new(&[2, u64::MAX - 79]).unwrap_err(),
        CryptoError::Asn1Error(crown::error::Asn1Error::InvalidOid)
    );
    assert_eq!(
        ObjectIdentifier::new(&[2, u64::MAX]).unwrap_err(),
        CryptoError::Asn1Error(crown::error::Asn1Error::InvalidOid)
    );
    assert_eq!(
        ObjectIdentifier::from_dotted_string("2.18446744073709551615").unwrap_err(),
        CryptoError::Asn1Error(crown::error::Asn1Error::InvalidOid)
    );
}

#[test]
fn adversarial_pkcs12_deep_safebag_recursion() {
    // Exact MAX_SAFE_BAG_DEPTH = 32 boundary (0-indexed depth 0..=32 => 33 nested
    // SafeContentsBags succeed, 34 exceed the depth limit).
    assert!(pkcs12::parse_safe_contents(&wrap_nested_safe_bags(33)).is_ok());
    assert_eq!(
        pkcs12::parse_safe_contents(&wrap_nested_safe_bags(34)).unwrap_err(),
        CryptoError::PkiError(crown::error::PkiError::DepthExceeded)
    );

    // 512 levels of nested SafeContentsBag using definite lengths must hit the
    // nesting depth guard rather than overflowing the stack.
    let deep_safe_contents = wrap_nested_safe_bags(512);
    assert_eq!(
        pkcs12::parse_safe_contents(&deep_safe_contents).unwrap_err(),
        CryptoError::PkiError(crown::error::PkiError::DepthExceeded)
    );

    // Outer PFX wrapper holds the SafeContents inside an opaque OCTET STRING,
    // so Pfx::parse succeeds and decoded_bags must reject the deep recursion.
    let inner_ci = ContentInfo::data(&deep_safe_contents);
    let auth_safe_seq = der::sequence(&inner_ci.encode());
    let outer_ci = ContentInfo::data(&auth_safe_seq);
    let pfx_der = der::sequence(&[der::integer(&[3]), outer_ci.encode()].concat());
    let pfx = Pfx::parse(&pfx_der).expect("outer PFX wrapper must parse");
    assert_eq!(
        pfx.decoded_bags(b"").unwrap_err(),
        CryptoError::PkiError(crown::error::PkiError::DepthExceeded)
    );
}

#[test]
fn adversarial_unaligned_cbc_and_extreme_iterations() {
    // 1. Legacy PBE (3DES, 2DES, RC2-40) with non-block-aligned ciphertexts
    // must hit the alignment guard instead of panicking in CBC decrypt.
    for oid_arcs in [
        oid::OID_PBE_SHA1_3DES,
        oid::OID_PBE_SHA1_2DES,
        oid::OID_PBE_SHA1_40BIT_RC2,
    ] {
        let params = der::sequence(&[der::octet_string(&[1u8; 8]), der::integer(&[1])].concat());
        let alg = AlgorithmIdentifier::new(ObjectIdentifier::new(oid_arcs).unwrap(), Some(params));
        for ct_len in [0usize, 1, 3, 7, 9, 15] {
            let epki = EncryptedPrivateKeyInfo {
                algorithm: alg.clone(),
                encrypted_data: vec![0xaa; ct_len],
            };
            assert_eq!(
                pbe::decrypt_private_key(&epki, b"pw").unwrap_err(),
                CryptoError::PkiError(crown::error::PkiError::Other(
                    "pkcs: invalid PBE ciphertext length"
                )),
                "unaligned legacy PBE ct_len={ct_len}"
            );
        }
    }

    // 2. PBES2 (AES-128/192/256-CBC and 3DES-CBC) with non-block-aligned
    // ciphertexts must hit the PBES2 alignment guard cleanly.
    let cheap_kdf = AlgorithmIdentifier::new(
        ObjectIdentifier::new(oid::OID_PBKDF2).unwrap(),
        Some(der::sequence(
            &[der::octet_string(&[1u8; 8]), der::integer(&[1])].concat(),
        )),
    );
    for (oid_arcs, iv_len) in [
        (oid::OID_AES_128_CBC, 16usize),
        (oid::OID_AES_192_CBC, 16),
        (oid::OID_AES_256_CBC, 16),
        (oid::OID_DES_EDE3_CBC, 8),
    ] {
        let enc = AlgorithmIdentifier::new(
            ObjectIdentifier::new(oid_arcs).unwrap(),
            Some(der::octet_string(&vec![0u8; iv_len])),
        );
        let alg = AlgorithmIdentifier::new(
            ObjectIdentifier::new(oid::OID_PBES2).unwrap(),
            Some(der::sequence(&[cheap_kdf.encode(), enc.encode()].concat())),
        );
        for ct_len in [0usize, 1, 5, 7, 9, 15, 17] {
            if ct_len != 0 && ct_len % iv_len == 0 {
                continue;
            }
            let epki = EncryptedPrivateKeyInfo {
                algorithm: alg.clone(),
                encrypted_data: vec![0xaa; ct_len],
            };
            assert_eq!(
                pbe::decrypt_private_key(&epki, b"pw").unwrap_err(),
                CryptoError::PkiError(crown::error::PkiError::Other(
                    "pkcs: invalid PBES2 ciphertext length"
                )),
                "unaligned PBES2 ct_len={ct_len}"
            );
        }
    }

    // 3. CMS ContentCipher CBC modes with non-block-aligned ciphertexts and
    // AES-GCM with truncated ciphertexts must fail cleanly.
    for (oid_arcs, iv_len, key_len) in [
        (oid::OID_AES_128_CBC, 16usize, 16usize),
        (oid::OID_AES_192_CBC, 16, 24),
        (oid::OID_AES_256_CBC, 16, 32),
        (oid::OID_DES_EDE3_CBC, 8, 24),
    ] {
        let alg = AlgorithmIdentifier::new(
            ObjectIdentifier::new(oid_arcs).unwrap(),
            Some(der::octet_string(&vec![0u8; iv_len])),
        );
        let key = vec![0x42u8; key_len];
        for ct_len in [0usize, 1, 5, 7, 9, 15, 17] {
            if ct_len != 0 && ct_len % iv_len == 0 {
                continue;
            }
            let ed = EncryptedData {
                version: 0,
                encrypted_content_info: EncryptedContentInfo {
                    content_type: ObjectIdentifier::new(oid::OID_PKCS7_DATA).unwrap(),
                    content_encryption_algorithm: alg.clone(),
                    encrypted_content: Some(vec![0xbb; ct_len]),
                },
                unprotected_attrs: Vec::new(),
            };
            assert_eq!(
                ed.decrypt_with_key(&key).unwrap_err(),
                CryptoError::PkiError(crown::error::PkiError::Other(
                    "cms: invalid CBC ciphertext length"
                )),
                "unaligned CMS CBC ct_len={ct_len}"
            );
        }
    }
    {
        let gcm_alg = AlgorithmIdentifier::new(
            ObjectIdentifier::new(&[2, 16, 840, 1, 101, 3, 4, 1, 6]).unwrap(),
            Some(der::sequence(
                &[der::octet_string(&[0u8; 12]), der::integer(&[16])].concat(),
            )),
        );
        for ct_len in [0usize, 1, 15] {
            let ed = EncryptedData {
                version: 0,
                encrypted_content_info: EncryptedContentInfo {
                    content_type: ObjectIdentifier::new(oid::OID_PKCS7_DATA).unwrap(),
                    content_encryption_algorithm: gcm_alg.clone(),
                    encrypted_content: Some(vec![0xcc; ct_len]),
                },
                unprotected_attrs: Vec::new(),
            };
            assert_eq!(
                ed.decrypt_with_key(&[0x42u8; 16]).unwrap_err(),
                CryptoError::PkiError(crown::error::PkiError::Other(
                    "cms: truncated GCM ciphertext"
                ))
            );
        }
    }

    // 4. Direct pbkdf2 and PbmParameter iteration bounds.
    let mut derived = [0u8; 16];
    assert_eq!(
        pbe::pbkdf2(Hash::Sha256, b"pw", b"salt", 0, &mut derived).unwrap_err(),
        CryptoError::InvalidParameter(crown::error::ParameterError::InvalidCost)
    );
    assert_eq!(
        pbe::pbkdf2(Hash::Sha256, b"pw", b"salt", 2_000_001, &mut derived).unwrap_err(),
        CryptoError::InvalidParameter(crown::error::ParameterError::InvalidCost)
    );
    for bad_pbm_iter in [0u32, 99, 100_001, u32::MAX] {
        let pbm = PbmParameter::new(vec![1u8; 8], Hash::Sha256, bad_pbm_iter, Hash::Sha256);
        assert_eq!(
            pbm.derive_key(b"pw").unwrap_err(),
            CryptoError::PkiError(crown::error::PkiError::Other(
                "crmf: invalid PBMParameter iteration count"
            ))
        );
    }

    // 5. Extreme & zero KDF iteration counts (0, 2_000_001, u32::MAX) across
    // PBES2, LegacyPbe, PKCS#12 MacData, and CMS PWRI.
    let aes128_cbc = AlgorithmIdentifier::new(
        ObjectIdentifier::new(oid::OID_AES_128_CBC).unwrap(),
        Some(der::octet_string(&[0u8; 16])),
    );
    let sha256_alg =
        AlgorithmIdentifier::with_null(ObjectIdentifier::new(oid::OID_SHA256).unwrap());
    let valid_digest_info =
        der::sequence(&[sha256_alg.encode(), der::octet_string(&[0u8; 32])].concat());

    for bad_iter in [0u32, 2_000_001, u32::MAX] {
        let iter_der = der::integer(&bad_iter.to_be_bytes());
        let kdf_params = der::sequence(&[der::octet_string(&[1u8; 8]), iter_der.clone()].concat());
        let kdf = AlgorithmIdentifier::new(
            ObjectIdentifier::new(oid::OID_PBKDF2).unwrap(),
            Some(kdf_params),
        );

        let pbes2_alg = AlgorithmIdentifier::new(
            ObjectIdentifier::new(oid::OID_PBES2).unwrap(),
            Some(der::sequence(&[kdf.encode(), aes128_cbc.encode()].concat())),
        );
        let epki_pbes2 = EncryptedPrivateKeyInfo {
            algorithm: pbes2_alg,
            encrypted_data: vec![0u8; 16],
        };
        assert_eq!(
            pbe::decrypt_private_key(&epki_pbes2, b"pw").unwrap_err(),
            CryptoError::PkiError(crown::error::PkiError::Other(
                "pkcs: invalid PBKDF2 iterations"
            ))
        );

        let legacy_alg = AlgorithmIdentifier::new(
            ObjectIdentifier::new(oid::OID_PBE_SHA1_3DES).unwrap(),
            Some(der::sequence(
                &[der::octet_string(&[1u8; 8]), iter_der.clone()].concat(),
            )),
        );
        let epki_legacy = EncryptedPrivateKeyInfo {
            algorithm: legacy_alg,
            encrypted_data: vec![0u8; 8],
        };
        assert_eq!(
            pbe::decrypt_private_key(&epki_legacy, b"pw").unwrap_err(),
            CryptoError::PkiError(crown::error::PkiError::Other(
                "pkcs: invalid PBE iterations"
            ))
        );

        let mac_data = der::sequence(
            &[
                valid_digest_info.clone(),
                der::octet_string(&[1u8; 16]),
                iter_der,
            ]
            .concat(),
        );
        let pfx_der = der::sequence(
            &[
                der::integer(&[3]),
                ContentInfo::data(&der::sequence(&[])).encode(),
                mac_data,
            ]
            .concat(),
        );
        assert_eq!(
            Pfx::parse(&pfx_der).unwrap_err(),
            CryptoError::PkiError(crown::error::PkiError::Other(
                "pkcs12: invalid MAC iterations"
            ))
        );

        let pwri_alg = AlgorithmIdentifier::new(
            ObjectIdentifier::new(&[1, 2, 840, 113549, 1, 9, 16, 3, 9]).unwrap(),
            Some(aes128_cbc.encode()),
        );
        let pwri = PasswordRecipientInfo {
            version: 0,
            key_derivation_algorithm: Some(kdf),
            key_encryption_algorithm: pwri_alg,
            encrypted_key: vec![0u8; 32],
        };
        assert_eq!(
            pwri.decrypt(b"pw").unwrap_err(),
            CryptoError::PkiError(crown::error::PkiError::Other(
                "cms: invalid PBKDF2 iterations"
            ))
        );
    }

    // 6. PKCS#12 verify_mac independently rejects oversized MAC digest before
    // KDF derivation, and rejects huge iterations when Pfx is built directly.
    let oversized_digest_info =
        der::sequence(&[sha256_alg.encode(), der::octet_string(&vec![0u8; 8192])].concat());
    let oversized_mac = der::sequence(
        &[
            oversized_digest_info,
            der::octet_string(&[1u8; 16]),
            der::integer(&[1]),
        ]
        .concat(),
    );
    let pfx_oversized_der = der::sequence(
        &[
            der::integer(&[3]),
            ContentInfo::data(&der::sequence(&[])).encode(),
            oversized_mac,
        ]
        .concat(),
    );
    let pfx_oversized = Pfx::parse(&pfx_oversized_der).expect("oversized digest PFX parses");
    assert_eq!(
        pfx_oversized.verify_mac(b"pw").unwrap_err(),
        CryptoError::AuthenticationFailed
    );

    let direct_pfx = Pfx {
        version: 3,
        auth_safe: ContentInfo::data(&der::sequence(&[])),
        mac: Some(MacData {
            digest_algorithm: sha256_alg,
            digest: vec![0u8; 32],
            salt: vec![1u8; 16],
            iterations: u32::MAX,
        }),
    };
    assert_eq!(
        direct_pfx.verify_mac(b"pw").unwrap_err(),
        CryptoError::PkiError(crown::error::PkiError::Other(
            "pkcs12: invalid MAC iterations"
        ))
    );

    // 7. CMS PWRI short/unaligned encrypted_key and KEK invalid wrapped key.
    let pwri_short = PasswordRecipientInfo {
        version: 0,
        key_derivation_algorithm: Some(cheap_kdf),
        key_encryption_algorithm: AlgorithmIdentifier::new(
            ObjectIdentifier::new(&[1, 2, 840, 113549, 1, 9, 16, 3, 9]).unwrap(),
            Some(aes128_cbc.encode()),
        ),
        encrypted_key: vec![0u8; 17],
    };
    assert_eq!(
        pwri_short.decrypt(b"pw").unwrap_err(),
        CryptoError::AuthenticationFailed
    );

    let kek = KekRecipientInfo {
        version: 4,
        kekid: crown::pki::cms::KekIdentifier {
            key_id: b"id".to_vec(),
            date: None,
            other: None,
        },
        key_encryption_algorithm: AlgorithmIdentifier::new(
            ObjectIdentifier::new(&[2, 16, 840, 1, 101, 3, 4, 1, 5]).unwrap(),
            None,
        ),
        encrypted_key: vec![0u8; 5],
    };
    assert_eq!(
        kek.decrypt(&[0u8; 16]).unwrap_err(),
        CryptoError::InvalidLength
    );
    let encoded_kek = RecipientInfo::Kek(kek.clone()).encode();
    let mut kek_reader = Reader::new(&encoded_kek);
    assert_eq!(
        RecipientInfo::parse(&mut kek_reader).unwrap(),
        RecipientInfo::Kek(kek)
    );
    kek_reader.expect_end().unwrap();

    // 8. RSASSA-PSS salt length exact boundaries (-1 Err, 4096 Ok, 4097/i64::MAX Err).
    let make_pss_alg = |salt: i64| {
        AlgorithmIdentifier::new(
            ObjectIdentifier::new(oid::OID_RSASSA_PSS).unwrap(),
            Some(der::sequence(&der::explicit(2, &der::integer_i64(salt)))),
        )
    };
    assert_eq!(
        SignatureAlgorithm::from_identifier(&make_pss_alg(4096)).unwrap(),
        SignatureAlgorithm::RsaPss {
            hash: Hash::Sha1,
            salt_len: 4096,
        }
    );
    for bad_salt in [-1i64, 4097, i64::MAX] {
        assert_eq!(
            SignatureAlgorithm::from_identifier(&make_pss_alg(bad_salt)).unwrap_err(),
            CryptoError::PkiError(crown::error::PkiError::InvalidSignatureAlgorithm)
        );
    }
}

fn collect_pki_fixtures() -> Vec<PathBuf> {
    let mut files = Vec::new();
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/data/pki");
    let mut stack = vec![root];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        let mut children: Vec<PathBuf> = entries.filter_map(|e| e.ok().map(|e| e.path())).collect();
        children.sort();
        for path in children {
            if path.is_dir() {
                stack.push(path);
            } else if matches!(
                path.extension().and_then(|s| s.to_str()),
                Some("der" | "pem" | "csr" | "p12")
            ) {
                files.push(path);
            }
        }
    }
    files
}

#[test]
fn mutated_pki_fixtures_never_panic() {
    let fixtures = collect_pki_fixtures();
    assert!(
        fixtures.len() >= 40,
        "expected >= 40 PKI fixtures, found {}",
        fixtures.len()
    );

    for path in &fixtures {
        let mut rng = DetRng::new(seed_for_fixture(path));
        let raw = std::fs::read(path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
        exercise_all(&raw);

        // If PEM, also extract and mutate the decoded DER payload directly.
        let mut payloads = vec![raw.clone()];
        if let Ok(text) = core::str::from_utf8(&raw) {
            if let Ok(blocks) = pem::parse(text) {
                for block in blocks {
                    payloads.push(block.into_data());
                }
            }
        }

        for base in &payloads {
            if base.is_empty() {
                continue;
            }
            // Prefix truncation mutations.
            for &cut in &[1usize, 2, 4, base.len() / 2, base.len().saturating_sub(1)] {
                if cut < base.len() {
                    exercise_all(&base[..cut]);
                }
            }
            // Deterministic random mutations: bit flips, byte overwrites,
            // ASN.1 long-length corruptions, insertions, and deletions.
            for _ in 0..8 {
                let mut mutated = base.clone();
                let edits = 1 + rng.next_usize(4);
                for _ in 0..edits {
                    if mutated.is_empty() {
                        break;
                    }
                    let pos = rng.next_usize(mutated.len());
                    match rng.next_usize(6) {
                        0 => mutated[pos] ^= 1u8 << rng.next_usize(8),
                        1 => mutated[pos] = (rng.next_u64() & 0xff) as u8,
                        2 => mutated[pos] = 0x80 | (rng.next_u64() as u8 & 0x07),
                        3 => mutated[pos] = 0xff,
                        4 => mutated.insert(pos, (rng.next_u64() & 0xff) as u8),
                        _ => {
                            mutated.remove(pos);
                        }
                    }
                }
                exercise_all(&mutated);
            }
        }
    }
}

#[test]
fn prng_arbitrary_buffers_never_panic() {
    const ASN1_TAGS: &[u8] = &[
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x0a, 0x0c, 0x13, 0x16, 0x17, 0x18, 0x1e, 0x1f,
        0x24, 0x30, 0x31, 0x80, 0x81, 0x82, 0x84, 0xa0, 0xa1, 0xa2, 0xa3, 0xff,
    ];

    let mut rng = DetRng::new(0xA5A1_0509_C350_0C59);
    for i in 0..1000usize {
        let len = rng.next_usize(256);
        let mut buf = vec![0u8; len];
        if i % 2 == 0 {
            rng.fill_bytes(&mut buf);
        } else {
            for b in &mut buf {
                if rng.next_usize(3) != 0 {
                    *b = ASN1_TAGS[rng.next_usize(ASN1_TAGS.len())];
                } else {
                    *b = (rng.next_u64() & 0x3f) as u8;
                }
            }
        }
        exercise_all(&buf);
    }
}
